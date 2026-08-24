package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	serviceconfig "github.com/tunnelboard/tunnelboard/routing-service/internal/config"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/protocol"
)

type fakeResolver struct {
	applied bool
	fail    bool
}

func (*fakeResolver) Mode() string { return "test" }
func (resolver *fakeResolver) Apply(serviceconfig.Metadata) error {
	if resolver.fail {
		return os.ErrPermission
	}
	resolver.applied = true
	return nil
}
func (resolver *fakeResolver) Clear() error                      { resolver.applied = false; return nil }
func (resolver *fakeResolver) Ready(serviceconfig.Metadata) bool { return resolver.applied }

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
	if !strings.Contains(logs.Output, "[routing-service]\nINFO daemon ready") || !strings.Contains(logs.Output, "[sing-box]\nINFO ready") {
		t.Fatalf("both routing log sources were not returned: %#v", logs)
	}
	if _, err := engine.Logs(MaxLogTail + 1); err == nil {
		t.Fatal("invalid tail was accepted")
	}
}
