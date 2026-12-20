// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo"
	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/supervisor"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/unavailable"
)

const (
	DefaultLogTail   = 500
	MaxLogTail       = 2000
	MaxLogCharacters = 512 * 1024
	MaxLogReadBytes  = 512 * 1024
)

type Paths struct {
	Config            string
	State             string
	Runtime           string
	RoutingServiceLog string
	SingBoxLog        string
	// UnavailablePage holds the page's certificate authority, root-only.
	UnavailablePage string
}

type Resolver interface {
	Mode() string
	PolicyState() string
	Apply(serviceconfig.Metadata) error
	Clear() error
	Ready(serviceconfig.Metadata) bool
}

// StaleResolver is implemented by resolvers whose Clear only undoes state this
// daemon applied. ClearStale also removes what an earlier daemon left after an
// unclean exit, from the persisted routing state, and runs once at start.
type StaleResolver interface {
	ClearStale(previous serviceconfig.Metadata) error
}

type ResolverError struct {
	Code        string
	Message     string
	Remediation string
	Cause       error
}

func (resolverError *ResolverError) Error() string {
	if resolverError.Cause != nil {
		return fmt.Sprintf("%s: %v", resolverError.Message, resolverError.Cause)
	}
	return resolverError.Message
}

type Engine struct {
	paths      Paths
	supervisor *supervisor.Manager
	resolver   Resolver
	owner      string
	page       *unavailable.Manager

	// operations counts Apply and Stop calls in progress or waiting for the
	// mutex; status answers from cachedStatus while it is non-zero instead of
	// waiting behind a long activation.
	operations   atomic.Int32
	cachedStatus atomic.Pointer[Status]

	mutex   sync.Mutex
	current state.RoutingState
	// readiness and policy cache the resolver checks status repeats on every
	// poll: on Windows each one starts PowerShell, on Linux resolvectl.
	readiness cachedReadiness
	policy    cachedPolicy
	// running is the metadata of the configuration sing-box runs now, so the
	// page can be restored when a stop fails and sing-box keeps routing.
	running     serviceconfig.Metadata
	lastError   string
	lastErrorAt time.Time
}

const (
	// readinessCacheTTL bounds how stale the resolver readiness in status may be.
	readinessCacheTTL = 5 * time.Second
	// policyCacheTTL bounds how stale the resolver policy state may be.
	policyCacheTTL = 30 * time.Second
)

type cachedReadiness struct {
	key   string
	at    time.Time
	ready bool
}

type cachedPolicy struct {
	at    time.Time
	state string
}

func readinessKey(metadata serviceconfig.Metadata) string {
	return metadata.SHA256 + "\x00" + metadata.ResolverAddress + "\x00" + metadata.InterfaceName + "\x00" + strings.Join(metadata.ResolverDomains, ",")
}

// resolverReadyLocked answers status from a short-lived cache. Apply and stop
// invalidate it, and activation always checks the resolver directly.
func (engine *Engine) resolverReadyLocked(metadata serviceconfig.Metadata) bool {
	key := readinessKey(metadata)
	now := time.Now()
	if engine.readiness.key == key && now.Sub(engine.readiness.at) < readinessCacheTTL {
		return engine.readiness.ready
	}
	ready := engine.resolver.Ready(metadata)
	engine.readiness = cachedReadiness{key: key, at: now, ready: ready}
	return ready
}

func (engine *Engine) resolverPolicyLocked() string {
	now := time.Now()
	if engine.policy.state != "" && now.Sub(engine.policy.at) < policyCacheTTL {
		return engine.policy.state
	}
	engine.policy = cachedPolicy{at: now, state: engine.resolver.PolicyState()}
	return engine.policy.state
}

func (engine *Engine) invalidateResolverCacheLocked() {
	engine.readiness = cachedReadiness{}
	engine.policy = cachedPolicy{}
}

type Status struct {
	InstallationState   string `json:"installation_state"`
	DaemonState         string `json:"daemon_state"`
	RoutingState        string `json:"routing_state"`
	SingBoxState        string `json:"sing_box_state"`
	ResolverState       string `json:"resolver_state"`
	ResolverMode        string `json:"resolver_mode"`
	ResolverPolicyState string `json:"resolver_policy_state"`
	ConfigSHA256        string `json:"config_sha256,omitempty"`
	TUNReady            bool   `json:"tun_ready"`
	ControllerReady     bool   `json:"controller_ready"`
	EndpointReady       bool   `json:"endpoint_ready"`
	LastExitCategory    string `json:"last_exit_category,omitempty"`
	LastError           string `json:"last_error,omitempty"`
	PID                 int    `json:"pid,omitempty"`
	UnavailablePage     string `json:"unavailable_page_state"`
	// OperationInProgress marks a status answered from the last snapshot while
	// an apply or stop is running; the application waits for its result.
	OperationInProgress bool `json:"operation_in_progress,omitempty"`
}

func New(paths Paths, manager *supervisor.Manager, resolver Resolver, owner string) *Engine {
	return NewWithPage(paths, manager, resolver, owner, unavailable.NewManager(paths.UnavailablePage, unavailable.NewHTTPController()))
}

// NewWithPage lets tests supply the unavailable-page manager.
func NewWithPage(paths Paths, manager *supervisor.Manager, resolver Resolver, owner string, page *unavailable.Manager) *Engine {
	return &Engine{paths: paths, supervisor: manager, resolver: resolver, owner: owner, page: page}
}

// Initialize starts the daemon with routing stopped. A routing intent left by an
// earlier daemon is never restored: after the machine or the service restarts,
// sing-box runs again only when TunnelBoard applies routing, so host routes never
// outlive the application that shows and explains them. Resolver state that
// survived a reboot is cleared, and the intent is recorded as stopped rather than
// failed.
func (engine *Engine) Initialize(_ context.Context) error {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	current, err := state.Read(engine.paths.State)
	if errors.Is(err, state.ErrCorrupt) {
		// A torn or damaged state file must not crash-loop the service. Routing
		// starts stopped anyway, so the state is treated as empty and rewritten.
		log.Printf("routing service: %v; starting with routing stopped", err)
		current = state.RoutingState{}
		if writeErr := state.Write(engine.paths.State, current); writeErr != nil {
			return errors.Join(err, writeErr)
		}
	} else if err != nil {
		return err
	}
	engine.current = current
	var resolverError error
	if stale, ok := engine.resolver.(StaleResolver); ok {
		resolverError = stale.ClearStale(serviceconfig.Metadata{
			ResolverDomains: current.ResolverDomains, ResolverAddress: current.ResolverAddress,
			Controller: current.Controller, InterfaceName: current.InterfaceName,
		})
	} else {
		resolverError = engine.resolver.Clear()
	}
	if !current.Enabled {
		return resolverError
	}
	engine.current.Enabled = false
	engine.current.LastExitCategory = ""
	return errors.Join(resolverError, state.Write(engine.paths.State, engine.current))
}

func (engine *Engine) disableSafely(category string) error {
	engine.invalidateResolverCacheLocked()
	engine.page.Deactivate()
	stopError := engine.supervisor.Stop()
	resolverError := engine.resolver.Clear()
	engine.running = serviceconfig.Metadata{}
	engine.current.Enabled = false
	engine.current.LastExitCategory = category
	return errors.Join(resolverError, stopError, state.Write(engine.paths.State, engine.current))
}

// stopRouting stops sing-box before anything it depends on is released. The
// page first returns every parked selector, keeping its listener bound; when the
// stop fails, sing-box keeps routing with its resolver and page intact. Only a
// confirmed stop clears the resolver, and the listener is closed unless keep is
// set, which Apply uses so the port stays owned until the next start.
func (engine *Engine) stopRouting(keepListener bool) (stopError, resolverError error) {
	engine.invalidateResolverCacheLocked()
	engine.page.Suspend()
	if err := engine.supervisor.Stop(); err != nil {
		if engine.supervisor.Running() {
			engine.page.Reactivate(engine.running)
		}
		return err, nil
	}
	engine.running = serviceconfig.Metadata{}
	if !keepListener {
		engine.page.Deactivate()
	}
	return nil, engine.resolver.Clear()
}

func (engine *Engine) Handle(ctx context.Context, request protocol.Request) protocol.Response {
	switch request.Action {
	case "ping":
		result := buildinfo.Current()
		return protocol.Success(struct {
			buildinfo.Info
			OwnerIdentityHint string `json:"owner_identity_hint"`
		}{result, engine.owner})
	case "status":
		return protocol.Success(engine.Status())
	case "apply":
		if len(request.Config) == 0 {
			return protocol.Failure("invalid_config", "apply requires one sing-box configuration document", "Regenerate the routing configuration and retry.")
		}
		status, err := engine.Apply(ctx, request.Config)
		if err != nil {
			engine.rememberError(err)
			return publicError(err)
		}
		return protocol.Success(status)
	case "stop":
		status, err := engine.Stop()
		if err != nil {
			engine.rememberError(err)
			return publicError(err)
		}
		return protocol.Success(status)
	case "logs":
		tail := DefaultLogTail
		if request.Tail != nil {
			tail = *request.Tail
		}
		logs, err := engine.Logs(tail)
		if err != nil {
			return publicError(err)
		}
		return protocol.Success(logs)
	case "unavailable-lease":
		if len(request.Lease) == 0 {
			return protocol.Failure("invalid_lease", "the unavailable-page lease is missing", "Update TunnelBoard if the service and application versions do not match.")
		}
		status, err := engine.page.UpdateLease(request.Lease)
		if err != nil {
			return protocol.Failure("invalid_lease", err.Error(), "Update TunnelBoard if the service and application versions do not match.")
		}
		return protocol.Success(status)
	case "unavailable-status":
		return protocol.Success(engine.page.Status())
	case "unavailable-certificate":
		result, err := engine.page.Authority(request.Operation)
		if err != nil {
			return protocol.Failure("unavailable_certificate", "the unavailable-page certificate could not be prepared", "Review routing-service logs and retry.")
		}
		return protocol.Success(result)
	default:
		return protocol.Failure("unsupported_action", "the routing service does not support this action", "Update TunnelBoard if the service and application versions do not match.")
	}
}

// beginOperation marks a state-changing operation before it waits for the
// engine mutex, so status never queues behind it.
func (engine *Engine) beginOperation() func() {
	engine.operations.Add(1)
	engine.mutex.Lock()
	return func() {
		engine.mutex.Unlock()
		engine.operations.Add(-1)
	}
}

func (engine *Engine) Apply(ctx context.Context, raw []byte) (Status, error) {
	defer engine.beginOperation()()
	metadata, err := serviceconfig.Validate(raw)
	if err != nil {
		return Status{}, err
	}
	candidate := engine.paths.Config + ".candidate"
	if err := state.AtomicWrite(candidate, raw, 0o600); err != nil {
		return Status{}, err
	}
	defer os.Remove(candidate)
	validationContext, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := engine.supervisor.Validate(validationContext, candidate); err != nil {
		return Status{}, &codedError{"sing_box_validation", "sing-box rejected the protected routing configuration", "Review the generated routes and retry.", err}
	}
	previousConfig, previousConfigError := os.ReadFile(engine.paths.Config)
	previousState := engine.current
	stopError, clearError := engine.stopRouting(true)
	if stopError != nil {
		engine.current.LastExitCategory = "sing_box_stop"
		persistError := state.Write(engine.paths.State, engine.current)
		return Status{}, &codedError{"sing_box_stop", "the previous routing process did not stop; its configuration was not replaced", "Review routing-service logs before retrying.", errors.Join(stopError, persistError)}
	}
	rollback := func(category, message, remediation string, cause error) (Status, error) {
		if stopError, _ := engine.stopRouting(false); stopError != nil {
			// The new configuration keeps running; never start a second child
			// or replace the configuration it runs.
			engine.current.LastExitCategory = category
			_ = state.Write(engine.paths.State, engine.current)
			return Status{}, &codedError{category, message, remediation, errors.Join(cause, stopError)}
		}
		if previousConfigError == nil {
			_ = state.AtomicWrite(engine.paths.Config, previousConfig, 0o600)
			if previousState.Enabled {
				if previousMetadata, validationError := serviceconfig.Validate(previousConfig); validationError == nil {
					engine.page.Prepare(previousMetadata)
					if startError := engine.supervisor.Start(previousMetadata.InterfaceName, previousMetadata.TUNAddress, previousMetadata.Controller); startError == nil {
						engine.running = previousMetadata
						engine.page.Activate(previousMetadata)
						_ = engine.resolver.Apply(previousMetadata)
					} else {
						engine.page.Deactivate()
					}
				}
			}
		} else {
			_ = os.Remove(engine.paths.Config)
		}
		engine.current = previousState
		if !engine.supervisor.Running() {
			engine.current.Enabled = false
		}
		engine.current.LastExitCategory = category
		_ = state.Write(engine.paths.State, engine.current)
		return Status{}, &codedError{category, message, remediation, cause}
	}
	if clearError != nil {
		return rollback("resolver_cleanup", "the routing service could not clear its resolver state", "Retry after the operating system resolver becomes available.", clearError)
	}
	if err := state.AtomicWrite(engine.paths.Config, raw, 0o600); err != nil {
		return rollback("config_write", "the routing configuration could not be installed and the previous safe state was restored", "Review routing-service logs and retry.", err)
	}
	// The listener is bound before sing-box can select it, and selectors are
	// reconciled as soon as it runs, because the cache file restores the
	// selection of the previous run.
	engine.page.Prepare(metadata)
	if err := engine.supervisor.Start(metadata.InterfaceName, metadata.TUNAddress, metadata.Controller); err != nil {
		return rollback("sing_box_start", "routing activation failed and the previous safe state was restored", "Review routing-service logs and retry.", err)
	}
	engine.running = metadata
	// The page never decides whether routing activates: a listener that cannot
	// bind leaves every selector on its connection, which is the previous behavior.
	engine.page.Activate(metadata)
	if err := engine.resolver.Apply(metadata); err != nil {
		var resolverError *ResolverError
		if errors.As(err, &resolverError) {
			return rollback(resolverError.Code, resolverError.Message, resolverError.Remediation, resolverError.Cause)
		}
		return rollback("resolver_apply", "routing activation failed and the previous safe state was restored", "Review routing-service logs and retry.", err)
	}
	if !engine.resolver.Ready(metadata) {
		return rollback("resolver_readiness", "routing activation failed and the previous safe state was restored", "Review routing-service logs and retry.", errors.New("resolver readiness check failed"))
	}
	engine.current = state.RoutingState{
		Enabled: true, ConfigSHA256: metadata.SHA256, ResolverDomains: metadata.ResolverDomains,
		ResolverAddress: metadata.ResolverAddress, Controller: metadata.Controller, InterfaceName: metadata.InterfaceName,
	}
	if err := state.Write(engine.paths.State, engine.current); err != nil {
		return rollback("state_commit", "routing activation failed and the previous safe state was restored", "Review routing-service logs and retry.", err)
	}
	engine.lastError = ""
	engine.lastErrorAt = time.Time{}
	engine.invalidateResolverCacheLocked()
	return engine.statusLocked(), nil
}

func (engine *Engine) Stop() (Status, error) {
	defer engine.beginOperation()()
	stopError, resolverError := engine.stopRouting(false)
	engine.current.Enabled = false
	engine.current.LastExitCategory = ""
	if err := state.Write(engine.paths.State, engine.current); err != nil {
		return Status{}, err
	}
	if stopError != nil {
		return Status{}, &codedError{"sing_box_stop", "the routing process did not stop cleanly", "Retry removal after reviewing service logs.", stopError}
	}
	if resolverError != nil {
		return Status{}, &codedError{"resolver_cleanup", "routing stopped but resolver cleanup failed", "Retry Stop routing after the operating system resolver becomes available.", resolverError}
	}
	return engine.statusLocked(), nil
}

// Shutdown releases resources owned by this daemon without changing the
// persisted routing intent, so the current sing-box child never outlives its
// supervisor during a service stop or update. The next daemon starts with routing
// stopped (see Initialize); TunnelBoard applies routing again after an update.
func (engine *Engine) Shutdown() error {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	stopError, resolverError := engine.stopRouting(false)
	if stopError != nil {
		// The daemon exits anyway; never leave the listener or resolver behind it.
		engine.page.Deactivate()
		resolverError = engine.resolver.Clear()
	}
	return errors.Join(resolverError, stopError)
}

func (engine *Engine) Status() Status {
	if engine.operations.Load() > 0 {
		status := Status{InstallationState: "ready", DaemonState: "ready", RoutingState: "inactive", SingBoxState: "stopped", ResolverState: "inactive", UnavailablePage: "inactive"}
		if cached := engine.cachedStatus.Load(); cached != nil {
			status = *cached
		}
		status.OperationInProgress = true
		return status
	}
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	return engine.statusLocked()
}

// Monitor releases resolver state after an unexpected child exit. The operating
// system owns crash cleanup of the process tree; this loop reconciles routing
// state without repeatedly restarting a broken configuration.
func (engine *Engine) Monitor(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			engine.reconcileChildExit()
			engine.page.Tick()
		}
	}
}

func (engine *Engine) reconcileChildExit() {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	if !engine.current.Enabled || engine.supervisor.Running() {
		return
	}
	err := engine.disableSafely("sing_box_exit")
	engine.lastError = "The supervised sing-box process exited unexpectedly; routing was disabled."
	if err != nil {
		engine.lastError += " Routing cleanup failed: " + err.Error()
	}
	engine.lastErrorAt = time.Now().UTC()
}

func (engine *Engine) rememberError(err error) {
	engine.mutex.Lock()
	defer engine.mutex.Unlock()
	engine.lastError = err.Error()
	engine.lastErrorAt = time.Now().UTC()
}

func (engine *Engine) statusLocked() Status {
	running := engine.supervisor.Running()
	resolverReady := false
	tunReady := false
	controllerReady := false
	if engine.current.Enabled {
		metadata := serviceconfig.Metadata{SHA256: engine.current.ConfigSHA256, ResolverDomains: engine.current.ResolverDomains, ResolverAddress: engine.current.ResolverAddress, Controller: engine.current.Controller, InterfaceName: engine.current.InterfaceName}
		resolverReady = engine.resolverReadyLocked(metadata)
		tunReady, controllerReady = engine.supervisor.Readiness()
	}
	active := engine.current.Enabled && running && resolverReady && tunReady && controllerReady
	status := Status{
		InstallationState: "ready", DaemonState: "ready", ResolverMode: engine.resolver.Mode(),
		ResolverPolicyState: engine.resolverPolicyLocked(),
		RoutingState:        choose(active, "active", "inactive"), SingBoxState: choose(running, "running", "stopped"),
		ResolverState: choose(resolverReady, "ready", "inactive"), ConfigSHA256: engine.current.ConfigSHA256,
		TUNReady: tunReady, ControllerReady: controllerReady, EndpointReady: active,
		LastExitCategory: engine.current.LastExitCategory, LastError: engine.lastError, PID: engine.supervisor.PID(),
		UnavailablePage: engine.page.Status().State,
	}
	if engine.current.Enabled && !running && status.LastExitCategory == "" {
		status.LastExitCategory = "sing_box_exit"
		status.LastError = "The supervised sing-box process exited unexpectedly. Review routing-service logs and apply routes again."
	}
	cached := status
	engine.cachedStatus.Store(&cached)
	return status
}

func choose(condition bool, yes, no string) string {
	if condition {
		return yes
	}
	return no
}

type Logs struct {
	Tail      int    `json:"tail"`
	Output    string `json:"output"`
	LastError string `json:"last_error,omitempty"`
}

var ansi = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
var sensitive = regexp.MustCompile(`(?i)(password|token|secret|authorization)(\s*[:=]\s*)\S+`)
var datedLogLine = regexp.MustCompile(`^\d{4}[-/]\d{2}[-/]\d{2}[T ]`)
var routineRoutingClosure = regexp.MustCompile(`(?i)connection: connection (upload|download) closed: raw-read tcp`)

func (engine *Engine) Logs(tail int) (Logs, error) {
	if tail < 1 || tail > MaxLogTail {
		return Logs{}, &codedError{"invalid_log_tail", "log tail is outside the supported range", "Request between 1 and 2000 lines.", nil}
	}
	routingServiceOutput, routingServiceError, err := readLog(engine.paths.RoutingServiceLog, tail, "service", true)
	if err != nil {
		return Logs{}, err
	}
	routingOutput, routingError, err := readLog(engine.paths.SingBoxLog, tail, "routing", false)
	if err != nil {
		return Logs{}, err
	}
	sections := make([]string, 0, 2)
	if routingServiceOutput != "" {
		sections = append(sections, routingServiceOutput)
	}
	if routingOutput != "" {
		sections = append(sections, routingOutput)
	}
	output := strings.Join(sections, "\n\n")
	if len(output) > MaxLogCharacters {
		output = "[Earlier routing log output omitted by TunnelBoard]\n" + output[len(output)-MaxLogCharacters:]
	}
	lastError := routingServiceError
	if routingError != "" {
		lastError = routingError
	}
	engine.mutex.Lock()
	recordedError := engine.lastError
	recordedErrorAt := engine.lastErrorAt
	engine.mutex.Unlock()
	if recordedError != "" {
		lastError = formatLogLine(
			"service",
			"ERROR "+sensitive.ReplaceAllString(recordedError, "$1$2[redacted]"),
			recordedErrorAt,
			true,
		)
	}
	return Logs{Tail: tail, Output: output, LastError: lastError}, nil
}

func readLog(path string, tail int, source string, addMissingTimestamp bool) (string, string, error) {
	if path == "" {
		return "", "", nil
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	metadata, err := file.Stat()
	if err != nil {
		return "", "", err
	}
	start := metadata.Size() - MaxLogReadBytes
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return "", "", err
	}
	raw, err := io.ReadAll(io.LimitReader(file, MaxLogReadBytes))
	if err != nil {
		return "", "", err
	}
	if start > 0 {
		// The window may begin inside a log line. Never display a fragment that
		// could evade redaction because its sensitive prefix was discarded.
		newline := bytes.IndexByte(raw, '\n')
		if newline < 0 {
			return "", "", nil
		}
		raw = raw[newline+1:]
	}
	normalized := strings.TrimRight(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if normalized == "" {
		return "", "", nil
	}
	lines := strings.Split(normalized, "\n")
	if len(lines) > tail {
		lines = lines[len(lines)-tail:]
	}
	formatted := make([]string, 0, len(lines))
	for _, line := range lines {
		clean := ansi.ReplaceAllString(line, "")
		clean = sensitive.ReplaceAllString(clean, "$1$2[redacted]")
		formatted = append(formatted, formatLogLine(source, clean, metadata.ModTime(), addMissingTimestamp))
	}
	output := strings.Join(formatted, "\n")
	lastError := ""
	for index := len(lines) - 1; index >= 0; index-- {
		upper := strings.ToUpper(lines[index])
		isError := strings.Contains(upper, "ERROR") || strings.Contains(upper, "FATAL")
		isRoutineClosure := source == "routing" &&
			!strings.Contains(upper, "FATAL") &&
			routineRoutingClosure.MatchString(lines[index])
		if isError && !isRoutineClosure {
			clean := ansi.ReplaceAllString(lines[index], "")
			clean = sensitive.ReplaceAllString(clean, "$1$2[redacted]")
			lastError = formatLogLine(source, clean, metadata.ModTime(), addMissingTimestamp)
			break
		}
	}
	return output, lastError, nil
}

func formatLogLine(source, line string, fallback time.Time, addMissingTimestamp bool) string {
	if addMissingTimestamp && !datedLogLine.MatchString(line) {
		line = fallback.UTC().Format(time.RFC3339) + " " + line
	}
	return "[" + source + "] " + line
}

type codedError struct {
	code, message, remediation string
	cause                      error
}

func (errorValue *codedError) Error() string {
	if errorValue.cause != nil {
		return fmt.Sprintf("%s: %v", errorValue.message, errorValue.cause)
	}
	return errorValue.message
}

func publicError(err error) protocol.Response {
	var validation *serviceconfig.ValidationError
	if errors.As(err, &validation) {
		return protocol.Failure(validation.Code, validation.Message, "Regenerate the routing configuration and retry.")
	}
	var coded *codedError
	if errors.As(err, &coded) {
		return protocol.Failure(coded.code, coded.message, coded.remediation)
	}
	return protocol.Failure("service_error", "the routing service could not complete the request", "Review routing-service logs and retry.")
}

func DecodeConfigString(value string) json.RawMessage {
	return json.RawMessage(bytes.TrimSpace([]byte(value)))
}
