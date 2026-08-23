package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tunnelboard/tunnelboard/routing-service/internal/buildinfo"
)

func TestLayoutUsesOnlyRoutingServiceIdentity(t *testing.T) {
	layout := DefaultLayout()
	joined := strings.Join([]string{layout.ServiceExecutable, layout.SingBoxExecutable, layout.Config, layout.State, layout.Runtime, layout.Marker, layout.Endpoint}, "\n")
	if !strings.Contains(joined, "routing-service") && !strings.Contains(joined, "RoutingService") {
		t.Fatal("layout does not use the routing-service identity")
	}
}

func TestReadMarkerRequiresCurrentProtocolAndRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "installation.json")
	marker := Marker{SchemaVersion: 1, Owner: "501", ServiceProtocolVersion: buildinfo.ProtocolVersion, ServiceVersion: "1", SingBoxVersion: "1", Target: "darwin/arm64"}
	raw, _ := json.Marshal(marker)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMarker(path); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMarker(link); err == nil {
		t.Fatal("symlinked marker was accepted")
	}
}
