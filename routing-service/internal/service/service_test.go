package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	serviceconfig "github.com/tunnelboard/tunnelboard/routing-service/internal/config"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/protocol"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/state"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/supervisor"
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
	mutex   sync.Mutex
	running bool
	stopped bool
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
	child.running = false
	child.stopped = true
	return nil
}
func (*shutdownChild) Wait() error { return nil }

type shutdownRunner struct{ child *shutdownChild }

func (*shutdownRunner) Check(context.Context, string) error { return nil }
func (runner *shutdownRunner) Start(string, string, string) (supervisor.Child, error) {
	runner.child.running = true
	return runner.child, nil
}
func (*shutdownRunner) TUNReady(string, string) bool { return true }
func (*shutdownRunner) ControllerReady(string) bool  { return true }

func TestUnsupportedActionUsesStableSafeError(t *testing.T) {
	engine := &Engine{}
	response := engine.Handle(context.Background(), protocol.Request{Action: "shell"})
	if response.OK || response.Error == nil || response.Error.Code != "unsupported_action" {
		t.Fatalf("unexpected response: %#v", response)
	}
}

func TestLogsAreBoundedAndRedacted(t *testing.T) {
	directory := t.TempDir()
	routingServiceLog := filepath.Join(directory, "routing-service.log")
	if err := os.WriteFile(routingServiceLog, []byte("INFO daemon ready\n"), 0o600); err != nil {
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
	if logs.LastError != "ERROR token=[redacted]" {
		t.Fatalf("secret was not redacted: %#v", logs)
	}
	if !strings.Contains(logs.Output, "INFO daemon ready") || !strings.Contains(logs.Output, "INFO ready") || strings.Contains(logs.Output, "[sing-box]") {
		t.Fatalf("both routing log sources were not returned: %#v", logs)
	}
	if _, err := engine.Logs(MaxLogTail + 1); err == nil {
		t.Fatal("invalid tail was accepted")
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
