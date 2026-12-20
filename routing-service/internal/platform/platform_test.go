// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo"
)

func TestServiceInstallationWaitsForTheAuthenticatedEndpointNotActiveRouting(t *testing.T) {
	expected := Marker{Owner: "owner", ServiceVersion: "20"}
	probes := 0
	err := waitForServiceEndpoint("endpoint", expected, time.Second, func(endpoint string, marker Marker) error {
		probes++
		if endpoint != "endpoint" || marker != expected {
			return errors.New("unexpected endpoint probe")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if probes != 1 {
		t.Fatalf("unexpected readiness probes: %d", probes)
	}
}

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

func TestWindowsOwnerSessionZeroIsRefusedAndNeverMatches(t *testing.T) {
	if err := ValidateWindowsOwnerSession(0); err == nil {
		t.Fatal("session 0 must be refused as the installation owner session")
	}
	if err := ValidateWindowsOwnerSession(1); err != nil {
		t.Fatalf("an interactive session must be accepted: %v", err)
	}
	cases := []struct {
		owner, client uint32
		allowed       bool
	}{
		{owner: 2, client: 2, allowed: true},
		{owner: 2, client: 3, allowed: false},
		// A legacy marker without a session no longer disables the check.
		{owner: 0, client: 0, allowed: false},
		{owner: 0, client: 2, allowed: false},
	}
	for _, item := range cases {
		if got := WindowsPipeSessionAllowed(item.owner, item.client); got != item.allowed {
			t.Fatalf("WindowsPipeSessionAllowed(%d, %d) = %v", item.owner, item.client, got)
		}
	}
}

func TestUninstallRemovesOnlyEmptyProductDirectories(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	bin := filepath.Join(root, "libexec")
	kept := filepath.Join(root, "shared")
	for _, directory := range []string{logs, bin, kept} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	layout := Layout{SingBoxLog: filepath.Join(logs, "sing-box.log"), ServiceLog: filepath.Join(logs, "routing-service.log")}
	for _, path := range uninstalledLogs(layout) {
		if err := os.WriteFile(path, []byte("log"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(uninstalledLogs(layout)); got != 4 {
		t.Fatalf("expected both logs and their previous generations, got %d", got)
	}
	if err := os.WriteFile(filepath.Join(kept, "other"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	removeEmptyDirectories(logs, bin, kept, filepath.Join(root, "missing"))
	for _, directory := range []string{logs, bin} {
		if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty product directory %s was not removed: %v", directory, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(kept, "other")); err != nil {
		t.Fatalf("a non-empty directory must stay with its content: %v", err)
	}
}
