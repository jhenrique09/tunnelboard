// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/logfile"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/service"
)

type Layout struct {
	ServiceExecutable string
	SingBoxExecutable string
	Config            string
	State             string
	Runtime           string
	SingBoxLog        string
	ServiceLog        string
	Marker            string
	Endpoint          string
}

func (layout Layout) ServicePaths() service.Paths {
	return service.Paths{
		Config:            layout.Config,
		State:             layout.State,
		Runtime:           layout.Runtime,
		RoutingServiceLog: layout.ServiceLog,
		SingBoxLog:        layout.SingBoxLog,
		UnavailablePage:   filepath.Join(filepath.Dir(layout.State), "unavailable-page"),
	}
}

type Marker struct {
	SchemaVersion          int    `json:"schema_version"`
	Owner                  string `json:"owner"`
	OwnerSessionID         uint32 `json:"owner_session_id,omitempty"`
	ServiceProtocolVersion int    `json:"service_protocol_version"`
	ServiceVersion         string `json:"service_version"`
	SingBoxVersion         string `json:"sing_box_version"`
	Target                 string `json:"target"`
}

type InstallOptions struct {
	Owner          string
	OwnerSessionID uint32
	SourceService  string
	SourceSingBox  string
	CataloguePath  string
}

// ValidateWindowsOwnerSession refuses session 0 as a Windows installation owner
// session (owner decision D19). Session 0 is where services run; an interactive
// desktop user never logs on there, so 0 can only mean the caller failed to
// resolve its session, and accepting it would leave the named pipe open to the
// owner's processes in every session.
func ValidateWindowsOwnerSession(sessionID uint32) error {
	if sessionID == 0 {
		return errors.New("the installation owner's desktop session is required")
	}
	return nil
}

// WindowsPipeSessionAllowed reports whether a named-pipe client's session is the
// installation owner's. A marker without a session, written by an older
// release, matches no client: the operator updates the service, which records it.
func WindowsPipeSessionAllowed(ownerSessionID, clientSessionID uint32) bool {
	return ownerSessionID != 0 && clientSessionID == ownerSessionID
}

// uninstalledLogs lists the service log files, with their previous generation,
// that uninstall removes.
func uninstalledLogs(layout Layout) []string {
	return []string{layout.SingBoxLog, logfile.Previous(layout.SingBoxLog), layout.ServiceLog, logfile.Previous(layout.ServiceLog)}
}

// removeEmptyDirectories removes the product's own service and log directories
// after uninstall (owner decision D17), in the given order, each only while it is
// empty: anything another program or an administrator put there stays, and so
// does the directory holding it. User application data is never listed here.
func removeEmptyDirectories(directories ...string) {
	for _, directory := range directories {
		if info, err := os.Lstat(directory); err != nil || !info.IsDir() {
			continue
		}
		_ = os.Remove(directory)
	}
}

func ValidateInstallOptions(options InstallOptions) (install.Catalogue, error) {
	if options.Owner == "" {
		return install.Catalogue{}, errors.New("installation owner is required")
	}
	// Digest verification alone cannot answer this: the catalogue arrives from
	// the same directory as the files it describes, so a caller who can rewrite
	// one can rewrite all three consistently. Where the sources are supposed to
	// be out of an unprivileged caller's reach, check that they actually are.
	if err := install.RequireTrustedSource(options.CataloguePath, options.SourceService, options.SourceSingBox); err != nil {
		return install.Catalogue{}, err
	}
	catalogue, err := install.ReadCatalogue(options.CataloguePath)
	if err != nil {
		return install.Catalogue{}, err
	}
	if err := install.Verify(options.SourceService, catalogue.RoutingService); err != nil {
		return install.Catalogue{}, err
	}
	if err := install.Verify(options.SourceSingBox, catalogue.SingBox); err != nil {
		return install.Catalogue{}, err
	}
	if catalogue.RoutingService.Version != buildinfo.ServiceVersion || catalogue.SingBox.Version != buildinfo.SingBoxVersion {
		return install.Catalogue{}, errors.New("staged resource versions do not match this routing service")
	}
	return catalogue, nil
}

func ReadMarker(path string) (Marker, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Marker{}, errors.New("routing service installation marker is missing or unsafe")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Marker{}, errors.New("routing service installation marker could not be read")
	}
	var marker Marker
	if err := json.Unmarshal(raw, &marker); err != nil || marker.SchemaVersion != 1 || marker.Owner == "" || marker.ServiceProtocolVersion != buildinfo.ProtocolVersion {
		return Marker{}, errors.New("routing service installation marker is invalid")
	}
	return marker, nil
}

func ownerUID(owner string) (int, error) {
	uid, err := strconv.Atoi(owner)
	if err != nil || uid <= 0 {
		return 0, errors.New("routing service owner UID is invalid")
	}
	return uid, nil
}

func pingEndpoint(endpoint string, expected Marker) error {
	response, err := requestEndpoint(endpoint, protocol.Request{Action: "ping"})
	if err != nil {
		return err
	}
	if !response.OK {
		return errors.New("routing service rejected readiness ping")
	}
	raw, err := json.Marshal(response.Result)
	if err != nil {
		return err
	}
	var result struct {
		ServiceProtocolVersion int    `json:"service_protocol_version"`
		ServiceVersion         string `json:"service_version"`
		Platform               string `json:"platform"`
		Architecture           string `json:"architecture"`
		OwnerIdentityHint      string `json:"owner_identity_hint"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return err
	}
	targetParts := strings.Split(expected.Target, "/")
	if len(targetParts) != 2 ||
		result.ServiceProtocolVersion != expected.ServiceProtocolVersion ||
		result.ServiceVersion != expected.ServiceVersion ||
		result.Platform != targetParts[0] || result.Architecture != targetParts[1] ||
		result.OwnerIdentityHint != ownerIdentityHint(expected.Owner) {
		return fmt.Errorf("routing service readiness response does not match the staged build")
	}
	return nil
}

func ownerIdentityHint(owner string) string {
	if len(owner) <= 8 {
		return owner
	}
	return owner[:4] + "..." + owner[len(owner)-4:]
}

func waitForService(layout Layout, expected Marker, timeout time.Duration) error {
	return waitForServiceEndpoint(layout.Endpoint, expected, timeout, pingEndpoint)
}

func waitForServiceEndpoint(endpoint string, expected Marker, timeout time.Duration, probe func(string, Marker) error) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if probe(endpoint, expected) == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the routing service endpoint did not become ready")
}

func refuseUnownedTargets(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("routing service target is occupied: %s", filepathBase(path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func filepathBase(path string) string {
	parts := strings.FieldsFunc(path, func(character rune) bool { return character == '/' || character == '\\' })
	if len(parts) == 0 {
		return "target"
	}
	return parts[len(parts)-1]
}

func currentMarker(owner string, ownerSessionID uint32, catalogue install.Catalogue) Marker {
	return Marker{
		SchemaVersion: 1, Owner: owner, OwnerSessionID: ownerSessionID,
		ServiceProtocolVersion: buildinfo.ProtocolVersion,
		ServiceVersion:         catalogue.RoutingService.Version,
		SingBoxVersion:         catalogue.SingBox.Version,
		Target:                 runtime.GOOS + "/" + runtime.GOARCH,
	}
}

func ServeUntilCancelled(ctx context.Context, owner string, engine *service.Engine) error {
	return serveEndpoint(ctx, owner, engine)
}

func RequireElevated() error { return requireRoot() }
