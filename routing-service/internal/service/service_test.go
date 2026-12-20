// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/supervisor"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/unavailable"
)

type fakeResolver struct {
	applied    bool
	fail       bool
	applyError error
}

func (*fakeResolver) Mode() string        { return "test" }
func (*fakeResolver) PolicyState() string { return "available" }
func (resolver *fakeResolver) Apply(serviceconfig.Metadata) error {
	if resolver.applyError != nil {
		return resolver.applyError
	}
	if resolver.fail {
		return os.ErrPermission
	}
	resolver.applied = true
	return nil
}

func TestResolverPolicyFailureKeepsItsPublicCategoryAndRemediation(t *testing.T) {
	directory := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	child := &shutdownChild{}
	manager := supervisor.New(
		&shutdownRunner{child: child},
		filepath.Join(directory, "config.json"),
		filepath.Join(directory, "runtime"),
		filepath.Join(directory, "sing-box.log"),
		time.Second,
	)
	resolver := &fakeResolver{applyError: &ResolverError{
		Code:        "resolver_policy",
		Message:     "Windows DNS policy prevents domain-based routes",
		Remediation: "Use only IP and CIDR routes.",
		Cause:       os.ErrPermission,
	}}
	engine := New(
		Paths{
			Config:  filepath.Join(directory, "config.json"),
			State:   filepath.Join(directory, "state.json"),
			Runtime: filepath.Join(directory, "runtime"),
		},
		manager,
		resolver,
		"owner",
	)

	_, err = engine.Apply(context.Background(), raw)
	var coded *codedError
	if !errors.As(err, &coded) || coded.code != "resolver_policy" || !strings.Contains(coded.remediation, "IP and CIDR") {
		t.Fatalf("unexpected resolver failure: %#v", err)
	}
	response := publicError(err)
	if response.Error == nil || response.Error.Code != "resolver_policy" || !strings.Contains(response.Error.Remediation, "IP and CIDR") {
		t.Fatalf("unexpected public resolver failure: %#v", response)
	}
	engine.rememberError(err)
	logs, logErr := engine.Logs(10)
	if logErr != nil || !strings.Contains(logs.LastError, "Windows DNS policy") {
		t.Fatalf("resolver failure was not available through service logs: %#v, %v", logs, logErr)
	}
	persisted, err := state.Read(filepath.Join(directory, "state.json"))
	if err != nil || persisted.LastExitCategory != "resolver_policy" {
		t.Fatalf("resolver failure category was not persisted: %#v, %v", persisted, err)
	}
}
func (resolver *fakeResolver) Clear() error                      { resolver.applied = false; return nil }
func (resolver *fakeResolver) Ready(serviceconfig.Metadata) bool { return resolver.applied }

type shutdownChild struct {
	mutex     sync.Mutex
	running   bool
	stopped   bool
	stopError error
}

func (*shutdownChild) PID() int { return 42 }
func (child *shutdownChild) Running() bool {
	child.mutex.Lock()
	defer child.mutex.Unlock()
	return child.running
}
func (child *shutdownChild) Stop(time.Duration) error {
	child.mutex.Lock()
	defer child.mutex.Unlock()
	if child.stopError != nil {
		return child.stopError
	}
	child.running = false
	child.stopped = true
	return nil
}
func (*shutdownChild) Wait() error { return nil }

type shutdownRunner struct {
	child            *shutdownChild
	tunInterfaceName string
	tunAddress       string
	controller       string
}

func (*shutdownRunner) Check(context.Context, string) error { return nil }
func (runner *shutdownRunner) Start(string, string, string) (supervisor.Child, error) {
	runner.child.running = true
	return runner.child, nil
}
func (runner *shutdownRunner) TUNReady(interfaceName, address string) bool {
	runner.tunInterfaceName = interfaceName
	runner.tunAddress = address
	return runner.child.Running()
}
func (runner *shutdownRunner) ControllerReady(address string) bool {
	runner.controller = address
	return runner.child.Running()
}

func TestApplyUsesTheTunAddressWithoutChangingNamedInterfaceReadiness(t *testing.T) {
	for _, test := range []struct {
		name          string
		fixture       string
		interfaceName string
	}{
		{name: "dynamic-macos-interface", fixture: "generated-base.json"},
		{name: "named-windows-linux-interface", fixture: "generated-linux.json", interfaceName: "tunnelboard0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", test.fixture))
			if err != nil {
				t.Fatal(err)
			}
			child := &shutdownChild{}
			runner := &shutdownRunner{child: child}
			manager := supervisor.New(
				runner,
				filepath.Join(directory, "config.json"),
				filepath.Join(directory, "runtime"),
				filepath.Join(directory, "sing-box.log"),
				time.Second,
			)
			engine := New(
				Paths{
					Config: filepath.Join(directory, "config.json"),
					State:  filepath.Join(directory, "state.json"),
				},
				manager,
				&fakeResolver{},
				"owner",
			)

			if _, err := engine.Apply(context.Background(), raw); err != nil {
				t.Fatal(err)
			}
			if runner.tunAddress != "172.19.0.1" {
				t.Fatalf("readiness probed the wrong TUN address: %s", runner.tunAddress)
			}
			if runner.tunInterfaceName != test.interfaceName || runner.controller != "127.0.0.1:9090" {
				t.Fatalf("unexpected readiness targets: %#v", runner)
			}
			child.mutex.Lock()
			child.running = false
			child.mutex.Unlock()
			status := engine.Status()
			if status.RoutingState != "inactive" || status.LastExitCategory != "sing_box_exit" || status.LastError == "" {
				t.Fatalf("unexpected child exit was reported as an ordinary stop: %#v", status)
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			done := make(chan struct{})
			go func() {
				engine.Monitor(ctx)
				close(done)
			}()
			deadline := time.Now().Add(2 * time.Second)
			for engine.Status().ResolverState != "inactive" && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("the health monitor did not stop after cancellation")
			}
			if engine.resolver.Ready(serviceconfig.Metadata{}) || engine.current.Enabled {
				t.Fatal("unexpected child exit left resolver state or routing enabled")
			}
			persisted, err := state.Read(filepath.Join(directory, "state.json"))
			if err != nil || persisted.Enabled || persisted.LastExitCategory != "sing_box_exit" {
				t.Fatalf("unexpected exit did not persist the safe state: %#v, %v", persisted, err)
			}
			if _, err := engine.Stop(); err != nil {
				t.Fatal(err)
			}
			if status := engine.Status(); status.LastExitCategory != "" {
				t.Fatalf("an explicit stop retained the unexpected-exit category: %#v", status)
			}
		})
	}
}

func TestUnsupportedActionUsesStableSafeError(t *testing.T) {
	engine := &Engine{}
	response := engine.Handle(context.Background(), protocol.Request{Action: "shell"})
	if response.OK || response.Error == nil || response.Error.Code != "unsupported_action" {
		t.Fatalf("unexpected response: %#v", response)
	}
}

func TestApplyDoesNotReplaceConfigurationAfterAStopFailure(t *testing.T) {
	directory := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	paths := Paths{Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json")}
	child := &shutdownChild{}
	manager := supervisor.New(&shutdownRunner{child: child}, paths.Config, directory, filepath.Join(directory, "child.log"), time.Second)
	engine := New(paths, manager, &fakeResolver{}, "owner")
	if _, err := engine.Apply(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	child.stopError = errors.New("termination failed")
	_, err = engine.Apply(context.Background(), append(append([]byte(nil), raw...), ' '))
	var coded *codedError
	if !errors.As(err, &coded) || coded.code != "sing_box_stop" {
		t.Fatalf("a failed stop was accepted as an update: %v", err)
	}
	installed, err := os.ReadFile(paths.Config)
	if err != nil || string(installed) != string(raw) || !manager.Running() {
		t.Fatalf("a failed stop replaced configuration or discarded the child: %v", err)
	}
	child.stopError = nil
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestLogsAreBoundedAndRedacted(t *testing.T) {
	directory := t.TempDir()
	routingServiceLog := filepath.Join(directory, "routing-service.log")
	if err := os.WriteFile(routingServiceLog, []byte("INFO daemon ready\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	serviceTimestamp := time.Date(2026, time.August, 24, 12, 30, 0, 0, time.UTC)
	if err := os.Chtimes(routingServiceLog, serviceTimestamp, serviceTimestamp); err != nil {
		t.Fatal(err)
	}
	singBoxLog := filepath.Join(directory, "sing-box.log")
	if err := os.WriteFile(singBoxLog, []byte("INFO ready\nERROR token=unsafe-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{paths: Paths{RoutingServiceLog: routingServiceLog, SingBoxLog: singBoxLog}}
	logs, err := engine.Logs(2)
	if err != nil {
		t.Fatal(err)
	}
	if logs.LastError != "[routing] ERROR token=[redacted]" {
		t.Fatalf("secret was not redacted: %#v", logs)
	}
	if !strings.Contains(logs.Output, "[service] 2026-08-24T12:30:00Z INFO daemon ready") || !strings.Contains(logs.Output, "[routing] INFO ready") || strings.Contains(logs.Output, "sing-box") {
		t.Fatalf("both routing log sources were not returned: %#v", logs)
	}
	if _, err := engine.Logs(MaxLogTail + 1); err == nil {
		t.Fatal("invalid tail was accepted")
	}
}

func TestReadLogBoundsLargeFilesAndSkipsPartialSensitiveLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing.log")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("token=unsafe-value " + strings.Repeat("x", MaxLogReadBytes) + "\nERROR recent failure\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	output, lastError, err := readLog(path, 10, "routing", false)
	if err != nil {
		t.Fatal(err)
	}
	if output != "[routing] ERROR recent failure" || lastError != output {
		t.Fatalf("large log returned partial or stale content: %q, %q", output, lastError)
	}
}

func TestRecordedServiceErrorHasTimestampAndTakesPrecedence(t *testing.T) {
	directory := t.TempDir()
	routingLog := filepath.Join(directory, "routing.log")
	if err := os.WriteFile(routingLog, []byte("ERROR stale routing failure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{paths: Paths{SingBoxLog: routingLog}}
	engine.rememberError(errors.New("current native failure"))

	logs, err := engine.Logs(10)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(logs.LastError, "[service] 20") || !strings.Contains(logs.LastError, "Z ERROR current native failure") {
		t.Fatalf("native error was not identified and timestamped: %#v", logs)
	}
}

func TestRoutineRoutingConnectionClosuresAreNotPromotedToServiceFailures(t *testing.T) {
	directory := t.TempDir()
	routingLog := filepath.Join(directory, "routing.log")
	closure := "ERROR connection: connection download closed: raw-read tcp 192.0.2.10:443: connection reset by peer\n"
	if err := os.WriteFile(routingLog, []byte(closure), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{paths: Paths{SingBoxLog: routingLog}}

	logs, err := engine.Logs(10)
	if err != nil {
		t.Fatal(err)
	}
	if logs.LastError != "" {
		t.Fatalf("routine TCP closure became a service failure: %#v", logs)
	}
	if !strings.Contains(logs.Output, "[routing] "+strings.TrimSpace(closure)) {
		t.Fatalf("routine TCP closure disappeared from the log history: %#v", logs)
	}
}

func TestShutdownStopsChildWithoutDiscardingPersistedRoutingIntent(t *testing.T) {
	child := &shutdownChild{}
	manager := supervisor.New(
		&shutdownRunner{child: child}, "config", "runtime", "log", time.Second,
	)
	if err := manager.Start("", "172.19.0.1", "127.0.0.1:9090"); err != nil {
		t.Fatal(err)
	}
	resolver := &fakeResolver{applied: true}
	engine := New(Paths{}, manager, resolver, "501")
	engine.current = state.RoutingState{Enabled: true, ConfigSHA256: "current"}

	if err := engine.Shutdown(); err != nil {
		t.Fatal(err)
	}

	if !child.stopped || manager.Running() {
		t.Fatal("daemon shutdown left the sing-box child running")
	}
	if resolver.applied {
		t.Fatal("daemon shutdown left resolver state active")
	}
	if !engine.current.Enabled || engine.current.ConfigSHA256 != "current" {
		t.Fatalf("daemon shutdown changed persisted routing intent: %#v", engine.current)
	}
}

func TestInitializeNeverRestoresAnEarlierRoutingIntent(t *testing.T) {
	directory := t.TempDir()
	paths := Paths{
		Config: filepath.Join(directory, "config.json"),
		State:  filepath.Join(directory, "state.json"),
	}
	if err := os.WriteFile(paths.Config, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := state.RoutingState{
		Enabled:          true,
		ConfigSHA256:     "previous",
		LastExitCategory: "sing_box_exit",
	}
	if err := state.Write(paths.State, previous); err != nil {
		t.Fatal(err)
	}
	child := &shutdownChild{}
	manager := supervisor.New(
		&shutdownRunner{child: child}, paths.Config, directory, "log", time.Second,
	)
	resolver := &fakeResolver{applied: true}
	engine := New(paths, manager, resolver, "501")

	if err := engine.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}

	if manager.Running() || child.running {
		t.Fatal("a restarted daemon started sing-box without an apply request")
	}
	if resolver.applied {
		t.Fatal("a restarted daemon kept resolver state from before the restart")
	}
	stored, err := state.Read(paths.State)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Enabled || stored.LastExitCategory != "" || stored.ConfigSHA256 != "previous" {
		t.Fatalf("a restarted daemon did not record routing as stopped: %#v", stored)
	}
	if status := engine.Status(); status.RoutingState == "active" {
		t.Fatalf("a restarted daemon reports active routing: %#v", status)
	}
}

func TestInitializeKeepsAStoppedIntentStopped(t *testing.T) {
	directory := t.TempDir()
	paths := Paths{State: filepath.Join(directory, "state.json")}
	resolver := &fakeResolver{applied: true}
	engine := New(paths, supervisor.New(&shutdownRunner{child: &shutdownChild{}}, "config", directory, "log", time.Second), resolver, "501")

	if err := engine.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}

	if resolver.applied {
		t.Fatal("initialization left resolver state active")
	}
	if _, err := os.Stat(paths.State); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a stopped intent was rewritten: %v", err)
	}
}

type recordingController struct {
	mutex     sync.Mutex
	calls     []string
	positions map[string]string
}

func (controller *recordingController) Select(_ unavailable.Endpoint, selector, member string) error {
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	controller.calls = append(controller.calls, selector+"="+member)
	if controller.positions == nil {
		controller.positions = map[string]string{}
	}
	controller.positions[selector] = member
	return nil
}

func (controller *recordingController) Positions(unavailable.Endpoint) (map[string]string, error) {
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	positions := map[string]string{}
	for selector, member := range controller.positions {
		positions[selector] = member
	}
	return positions, nil
}

func (controller *recordingController) take() []string {
	controller.mutex.Lock()
	defer controller.mutex.Unlock()
	calls := controller.calls
	controller.calls = nil
	return calls
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestApplyActivatesTheUnavailablePageAndStopReleasesIt(t *testing.T) {
	directory := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-unavailable-page.json"))
	if err != nil {
		t.Fatal(err)
	}
	port := freeLoopbackPort(t)
	raw = []byte(strings.Replace(string(raw), `"server_port":9091`, `"server_port":`+strconv.Itoa(port), 1))
	child := &shutdownChild{}
	manager := supervisor.New(&shutdownRunner{child: child}, filepath.Join(directory, "config.json"), filepath.Join(directory, "runtime"), filepath.Join(directory, "sing-box.log"), time.Second)
	controller := &recordingController{}
	page := unavailable.NewManager(filepath.Join(directory, "unavailable-page"), controller)
	engine := NewWithPage(Paths{
		Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json"), Runtime: filepath.Join(directory, "runtime"),
	}, manager, &fakeResolver{}, "owner", page)

	status, err := engine.Apply(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if status.UnavailablePage != "listening" {
		t.Fatalf("the page did not start: %#v", status)
	}
	if calls := controller.take(); len(calls) != 2 {
		t.Fatalf("every selector must be reset after a start: %#v", calls)
	}
	lease := json.RawMessage(`{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-b":"stopped"}}`)
	response := engine.Handle(context.Background(), protocol.Request{Action: "unavailable-lease", Lease: lease})
	if !response.OK {
		t.Fatalf("lease rejected: %#v", response.Error)
	}
	if calls := controller.take(); len(calls) != 1 || calls[0] != "vpn-customer-b=tunnelboard-unavailable" {
		t.Fatalf("unexpected switch: %#v", calls)
	}
	if invalid := engine.Handle(context.Background(), protocol.Request{Action: "unavailable-lease", Lease: json.RawMessage(`{"parked":{}}`)}); invalid.OK {
		t.Fatal("an incomplete lease was accepted")
	}
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
	if engine.Status().UnavailablePage != "inactive" {
		t.Fatal("the page outlived routing")
	}
	if connection, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
		connection.Close()
		t.Fatal("the listener is still open after Stop")
	}
}

type countingResolver struct {
	fakeResolver
	clears int
}

func (resolver *countingResolver) Clear() error {
	resolver.clears++
	return resolver.fakeResolver.Clear()
}

func pageEngine(t *testing.T, directory string, child *shutdownChild, resolver Resolver) (*Engine, *recordingController, []byte, int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-unavailable-page.json"))
	if err != nil {
		t.Fatal(err)
	}
	port := freeLoopbackPort(t)
	raw = []byte(strings.Replace(string(raw), `"server_port":9091`, `"server_port":`+strconv.Itoa(port), 1))
	manager := supervisor.New(&shutdownRunner{child: child}, filepath.Join(directory, "config.json"), filepath.Join(directory, "runtime"), filepath.Join(directory, "sing-box.log"), time.Second)
	controller := &recordingController{}
	page := unavailable.NewManager(filepath.Join(directory, "unavailable-page"), controller)
	engine := NewWithPage(Paths{
		Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json"), Runtime: filepath.Join(directory, "runtime"),
	}, manager, resolver, "owner", page)
	return engine, controller, raw, port
}

func TestAFailedStopKeepsTheResolverAndThePage(t *testing.T) {
	child := &shutdownChild{}
	resolver := &countingResolver{}
	engine, controller, raw, _ := pageEngine(t, t.TempDir(), child, resolver)
	if _, err := engine.Apply(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	lease := json.RawMessage(`{"ttl_seconds":30,"locale":"en","https":false,"parked":{"vpn-customer-b":"stopped"}}`)
	if response := engine.Handle(context.Background(), protocol.Request{Action: "unavailable-lease", Lease: lease}); !response.OK {
		t.Fatalf("lease rejected: %#v", response.Error)
	}
	controller.take()
	child.stopError = errors.New("termination failed")
	clears := resolver.clears
	if _, err := engine.Stop(); err == nil {
		t.Fatal("a failed stop was reported as success")
	}
	if resolver.clears != clears || !resolver.applied {
		t.Fatal("the resolver was cleared while sing-box kept routing")
	}
	if state := engine.Status().UnavailablePage; state != "listening" {
		t.Fatalf("the page was not reactivated after a failed stop: %s", state)
	}
	if calls := controller.take(); len(calls) == 0 || calls[0] != "vpn-customer-b=socks-customer-b" {
		t.Fatalf("a parked selector was not returned before stopping: %#v", calls)
	}
	child.stopError = nil
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestAFailedApplyStopKeepsTheResolver(t *testing.T) {
	child := &shutdownChild{}
	resolver := &countingResolver{}
	engine, _, raw, _ := pageEngine(t, t.TempDir(), child, resolver)
	if _, err := engine.Apply(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	child.stopError = errors.New("termination failed")
	clears := resolver.clears
	if _, err := engine.Apply(context.Background(), append(append([]byte(nil), raw...), ' ')); err == nil {
		t.Fatal("a failed stop was accepted as an update")
	}
	if resolver.clears != clears || !resolver.applied {
		t.Fatal("the resolver was cleared before sing-box stopped")
	}
	if state := engine.Status().UnavailablePage; state != "listening" {
		t.Fatalf("the page was not reactivated after a failed stop: %s", state)
	}
	child.stopError = nil
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestAConfigurationWriteFailureRollsBack(t *testing.T) {
	directory := t.TempDir()
	child := &shutdownChild{}
	engine, _, raw, _ := pageEngine(t, directory, child, &fakeResolver{})
	if _, err := engine.Apply(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	// Turn the installed configuration into a directory nothing can be renamed onto.
	config := filepath.Join(directory, "config.json")
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(config, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(context.Background(), append(append([]byte(nil), raw...), ' ')); err == nil {
		t.Fatal("a configuration that could not be written was accepted")
	}
	persisted, err := state.Read(filepath.Join(directory, "state.json"))
	if err != nil || persisted.Enabled || engine.Status().RoutingState != "inactive" {
		t.Fatalf("a failed write left routing enabled: %#v %v", persisted, err)
	}
	if persisted.LastExitCategory != "config_write" {
		t.Fatalf("unexpected category: %q", persisted.LastExitCategory)
	}
}

type pageCheckingRunner struct {
	shutdownRunner
	page      string
	listening bool
}

func (runner *pageCheckingRunner) Start(config, runtime, log string) (supervisor.Child, error) {
	if connection, err := net.DialTimeout("tcp", runner.page, 200*time.Millisecond); err == nil {
		connection.Close()
		runner.listening = true
	}
	return runner.shutdownRunner.Start(config, runtime, log)
}

func TestThePageListensBeforeSingBoxStarts(t *testing.T) {
	directory := t.TempDir()
	child := &shutdownChild{}
	engine, _, raw, port := pageEngine(t, directory, child, &fakeResolver{})
	runner := &pageCheckingRunner{shutdownRunner: shutdownRunner{child: child}, page: "127.0.0.1:" + strconv.Itoa(port)}
	engine.supervisor = supervisor.New(runner, filepath.Join(directory, "config.json"), filepath.Join(directory, "runtime"), filepath.Join(directory, "sing-box.log"), time.Second)
	if _, err := engine.Apply(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if !runner.listening {
		t.Fatal("sing-box started while the page port was free")
	}
	runner.listening = false
	if _, err := engine.Apply(context.Background(), append(append([]byte(nil), raw...), ' ')); err != nil {
		t.Fatal(err)
	}
	if !runner.listening {
		t.Fatal("the page port was released across Apply")
	}
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
}

type blockingRunner struct {
	shutdownRunner
	release chan struct{}
	checked chan struct{}
}

func (runner *blockingRunner) Check(context.Context, string) error {
	close(runner.checked)
	<-runner.release
	return nil
}

func TestStatusAnswersWhileAnApplyIsRunning(t *testing.T) {
	directory := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	runner := &blockingRunner{shutdownRunner: shutdownRunner{child: &shutdownChild{}}, release: make(chan struct{}), checked: make(chan struct{})}
	manager := supervisor.New(runner, filepath.Join(directory, "config.json"), directory, filepath.Join(directory, "child.log"), time.Second)
	engine := New(Paths{Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json"), UnavailablePage: filepath.Join(directory, "page")}, manager, &fakeResolver{}, "owner")
	engine.Status()
	applied := make(chan error, 1)
	go func() {
		_, err := engine.Apply(context.Background(), raw)
		applied <- err
	}()
	<-runner.checked
	answered := make(chan Status, 1)
	go func() { answered <- engine.Status() }()
	select {
	case status := <-answered:
		if !status.OperationInProgress || status.DaemonState != "ready" {
			t.Fatalf("unexpected status during apply: %#v", status)
		}
	case <-time.After(time.Second):
		close(runner.release)
		<-applied
		t.Fatal("status waited for the apply")
	}
	close(runner.release)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if status := engine.Status(); status.OperationInProgress || status.RoutingState != "active" {
		t.Fatalf("unexpected status after apply: %#v", status)
	}
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
}

type staleResolver struct {
	fakeResolver
	stale []serviceconfig.Metadata
}

func (resolver *staleResolver) ClearStale(previous serviceconfig.Metadata) error {
	resolver.stale = append(resolver.stale, previous)
	return nil
}

func TestInitializeClearsResolverStateLeftByAnUncleanExit(t *testing.T) {
	directory := t.TempDir()
	paths := Paths{Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json")}
	if err := state.Write(paths.State, state.RoutingState{Enabled: true, ResolverAddress: "172.19.0.2", InterfaceName: "tunnelboard0", ResolverDomains: []string{"internal.example.org"}}); err != nil {
		t.Fatal(err)
	}
	resolver := &staleResolver{}
	engine := New(paths, supervisor.New(&shutdownRunner{child: &shutdownChild{}}, paths.Config, directory, filepath.Join(directory, "log"), time.Second), resolver, "owner")
	if err := engine.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(resolver.stale) != 1 || resolver.stale[0].InterfaceName != "tunnelboard0" || resolver.stale[0].ResolverAddress != "172.19.0.2" {
		t.Fatalf("stale resolver state was not cleared from the persisted intent: %#v", resolver.stale)
	}
}

type countingReadyResolver struct {
	fakeResolver
	readyCalls  int
	policyCalls int
}

func (resolver *countingReadyResolver) Ready(metadata serviceconfig.Metadata) bool {
	resolver.readyCalls++
	return resolver.fakeResolver.Ready(metadata)
}

func (resolver *countingReadyResolver) PolicyState() string {
	resolver.policyCalls++
	return "available"
}

func TestStatusPollsDoNotRepeatResolverChecks(t *testing.T) {
	directory := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "conformance", "accepted", "generated-linux.json"))
	if err != nil {
		t.Fatal(err)
	}
	resolver := &countingReadyResolver{}
	child := &shutdownChild{}
	manager := supervisor.New(&shutdownRunner{child: child}, filepath.Join(directory, "config.json"), directory, filepath.Join(directory, "child.log"), time.Second)
	engine := New(Paths{Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json"), UnavailablePage: filepath.Join(directory, "page")}, manager, resolver, "owner")
	if _, err := engine.Apply(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	ready, policy := resolver.readyCalls, resolver.policyCalls
	for range 10 {
		if status := engine.Status(); status.RoutingState != "active" {
			t.Fatalf("unexpected status: %#v", status)
		}
	}
	if resolver.readyCalls-ready > 1 || resolver.policyCalls-policy > 1 {
		t.Fatalf("ten polls ran %d readiness and %d policy checks", resolver.readyCalls-ready, resolver.policyCalls-policy)
	}
	if _, err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestInitializeRecoversFromAnUndecodableState(t *testing.T) {
	directory := t.TempDir()
	paths := Paths{Config: filepath.Join(directory, "config.json"), State: filepath.Join(directory, "state.json")}
	if err := os.WriteFile(paths.State, []byte("{\"enabled\": tr"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := New(paths, supervisor.New(&shutdownRunner{child: &shutdownChild{}}, paths.Config, directory, filepath.Join(directory, "log"), time.Second), &fakeResolver{}, "owner")
	if err := engine.Initialize(context.Background()); err != nil {
		t.Fatalf("a corrupt state file stopped the service: %v", err)
	}
	persisted, err := state.Read(paths.State)
	if err != nil || persisted.Enabled {
		t.Fatalf("the corrupt state was not replaced: %#v %v", persisted, err)
	}
}
