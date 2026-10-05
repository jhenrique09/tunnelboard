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
	expected := Marker{Owner: "owner", ServiceVersion: "16"}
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
