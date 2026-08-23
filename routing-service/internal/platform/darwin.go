//go:build darwin

package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tunnelboard/tunnelboard/routing-service/internal/buildinfo"
	serviceconfig "github.com/tunnelboard/tunnelboard/routing-service/internal/config"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/install"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/protocol"
	"github.com/tunnelboard/tunnelboard/routing-service/internal/state"
)

const (
	darwinRoot              = "/Library/Application Support/TunnelBoard/Service"
	darwinPlist             = "/Library/LaunchDaemons/com.tunnelboard.routing-service.plist"
	darwinResolverDirectory = "/etc/resolver"
	darwinResolverMarker    = "# Managed by TunnelBoard Routing Service"
)

func DefaultLayout() Layout {
	return Layout{
		ServiceExecutable: darwinRoot + "/bin/tunnelboard-routing-service",
		SingBoxExecutable: darwinRoot + "/bin/sing-box",
		Config:            darwinRoot + "/config.json", State: darwinRoot + "/state.json", Runtime: darwinRoot + "/runtime",
		SingBoxLog: "/Library/Logs/TunnelBoard/sing-box.log", ServiceLog: "/Library/Logs/TunnelBoard/routing-service.log",
		Marker: darwinRoot + "/installation.json", Endpoint: "/var/run/tunnelboard-routing-service.sock",
	}
}

type darwinResolver struct {
	mutex   sync.Mutex
	domains []string
}

func NewResolver() *darwinResolver   { return &darwinResolver{} }
func (*darwinResolver) Mode() string { return "darwin-resolver-files" }

func (resolver *darwinResolver) Apply(metadata serviceconfig.Metadata) error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if len(metadata.ResolverDomains) > 0 {
		if err := os.MkdirAll(darwinResolverDirectory, 0o755); err != nil {
			return err
		}
	}
	if err := resolver.clearLocked(); err != nil {
		return err
	}
	for _, domain := range metadata.ResolverDomains {
		path := filepath.Join(darwinResolverDirectory, domain)
		content := []byte(darwinResolverMarker + "\nnameserver " + metadata.ResolverAddress + "\n")
		if err := state.AtomicWrite(path, content, 0o644); err != nil {
			_ = resolver.clearLocked()
			return err
		}
		resolver.domains = append(resolver.domains, domain)
	}
	flushDarwinDNS()
	return nil
}

func (resolver *darwinResolver) Clear() error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	return resolver.clearLocked()
}

func (resolver *darwinResolver) clearLocked() error {
	entries, err := os.ReadDir(darwinResolverDirectory)
	if errors.Is(err, os.ErrNotExist) {
		resolver.domains = nil
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(darwinResolverDirectory, entry.Name())
		raw, readErr := os.ReadFile(path)
		if readErr == nil && strings.HasPrefix(string(raw), darwinResolverMarker+"\n") {
			if removeErr := os.Remove(path); removeErr != nil {
				return removeErr
			}
		}
	}
	resolver.domains = nil
	flushDarwinDNS()
	return nil
}

func (resolver *darwinResolver) Ready(metadata serviceconfig.Metadata) bool {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if len(metadata.ResolverDomains) == 0 {
		return true
	}
	wanted := append([]string(nil), metadata.ResolverDomains...)
	sort.Strings(wanted)
	for _, domain := range wanted {
		raw, err := os.ReadFile(filepath.Join(darwinResolverDirectory, domain))
		if err != nil || string(raw) != darwinResolverMarker+"\nnameserver "+metadata.ResolverAddress+"\n" {
			return false
		}
	}
	return true
}

func flushDarwinDNS() {
	for _, arguments := range [][]string{{"/usr/bin/dscacheutil", "-flushcache"}, {"/usr/bin/killall", "-HUP", "mDNSResponder"}} {
		command := exec.Command(arguments[0], arguments[1:]...)
		command.Stdin = nil
		command.Stdout = nil
		command.Stderr = nil
		_ = command.Run()
	}
}

func InstallService(options InstallOptions) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if _, err := ownerUID(options.Owner); err != nil {
		return err
	}
	catalogue, err := ValidateInstallOptions(options)
	if err != nil {
		return err
	}
	layout := DefaultLayout()
	if _, markerErr := os.Lstat(layout.Marker); markerErr == nil {
		marker, readErr := ReadMarker(layout.Marker)
		if readErr != nil {
			return errors.New("the routing service target is occupied without a valid ownership marker")
		}
		if marker.Owner != options.Owner {
			return errors.New("the routing service is owned by another desktop user")
		}
		_ = runCommand("/bin/launchctl", "bootout", "system/"+install.MacOSLabel)
	} else if !errors.Is(markerErr, os.ErrNotExist) {
		return markerErr
	}
	if err := install.CopyProtected(options.SourceService, layout.ServiceExecutable); err != nil {
		return err
	}
	if err := install.CopyProtected(options.SourceSingBox, layout.SingBoxExecutable); err != nil {
		return err
	}
	for _, directory := range []string{filepath.Dir(layout.Config), layout.Runtime, filepath.Dir(layout.SingBoxLog)} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return err
		}
	}
	marker := Marker{SchemaVersion: 1, Owner: options.Owner, ServiceProtocolVersion: buildinfo.ProtocolVersion, ServiceVersion: catalogue.RoutingService.Version, SingBoxVersion: catalogue.SingBox.Version, Target: install.Target()}
	rawMarker, _ := json.Marshal(marker)
	if err := state.AtomicWrite(layout.Marker, append(rawMarker, '\n'), 0o600); err != nil {
		return err
	}
	if err := state.AtomicWrite(darwinPlist, install.LaunchDaemon(layout.ServiceExecutable, options.Owner), 0o644); err != nil {
		return err
	}
	if err := runChecked("/bin/launchctl", "bootstrap", "system", darwinPlist); err != nil {
		return err
	}
	if err := runChecked("/bin/launchctl", "enable", "system/"+install.MacOSLabel); err != nil {
		return err
	}
	if err := runChecked("/bin/launchctl", "kickstart", "-k", "system/"+install.MacOSLabel); err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if pingEndpoint(layout.Endpoint) == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the routing service was registered but did not become ready")
}

func UninstallService(owner string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	layout := DefaultLayout()
	marker, err := ReadMarker(layout.Marker)
	if err != nil {
		return err
	}
	if marker.Owner != owner {
		return errors.New("the routing service is owned by another desktop user")
	}
	_, _ = requestEndpoint(layout.Endpoint, protocol.Request{Action: "stop"})
	_ = runCommand("/bin/launchctl", "bootout", "system/"+install.MacOSLabel)
	if err := NewResolver().Clear(); err != nil {
		return err
	}
	if err := os.Remove(darwinPlist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(darwinRoot); err != nil {
		return err
	}
	for _, path := range []string{layout.SingBoxLog, layout.ServiceLog, layout.Endpoint} {
		_ = os.Remove(path)
	}
	return nil
}

func runChecked(executable string, arguments ...string) error {
	result := exec.Command(executable, arguments...)
	result.Stdin = nil
	output, err := result.CombinedOutput()
	if err != nil {
		return fmt.Errorf("native service operation failed: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func runCommand(executable string, arguments ...string) error {
	command := exec.Command(executable, arguments...)
	command.Stdin = nil
	command.Stdout = nil
	command.Stderr = nil
	return command.Run()
}
