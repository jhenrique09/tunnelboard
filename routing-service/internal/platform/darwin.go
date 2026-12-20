// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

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

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
)

const (
	darwinRoot              = "/Library/Application Support/TunnelBoard/Service"
	darwinPlist             = "/Library/LaunchDaemons/app.tunnelboard.routing-service.plist"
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
	mutex     sync.Mutex
	directory string
	flush     func()
}

func NewResolver() *darwinResolver {
	return &darwinResolver{directory: darwinResolverDirectory, flush: flushDarwinDNS}
}
func (*darwinResolver) Mode() string        { return "darwin-resolver-files" }
func (*darwinResolver) PolicyState() string { return "available" }

func (resolver *darwinResolver) Apply(metadata serviceconfig.Metadata) error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if len(metadata.ResolverDomains) > 0 {
		if err := os.MkdirAll(resolver.directory, 0o755); err != nil {
			return err
		}
	}
	changed, err := resolver.clearLocked()
	if err != nil {
		return err
	}
	for _, domain := range metadata.ResolverDomains {
		path := filepath.Join(resolver.directory, domain)
		content := []byte(darwinResolverMarker + "\nnameserver " + metadata.ResolverAddress + "\n")
		if err := state.AtomicWrite(path, content, 0o644); err != nil {
			_, _ = resolver.clearLocked()
			resolver.flush()
			return err
		}
		changed = true
	}
	// One flush per apply, and none when nothing changed.
	if changed {
		resolver.flush()
	}
	return nil
}

func (resolver *darwinResolver) Clear() error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	removed, err := resolver.clearLocked()
	if removed {
		resolver.flush()
	}
	return err
}

// clearLocked removes every resolver file this service owns and reports
// whether it removed any; the caller flushes the DNS cache only then.
func (resolver *darwinResolver) clearLocked() (bool, error) {
	entries, err := os.ReadDir(resolver.directory)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	removed := false
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(resolver.directory, entry.Name())
		raw, readErr := os.ReadFile(path)
		if readErr == nil && strings.HasPrefix(string(raw), darwinResolverMarker+"\n") {
			if removeErr := os.Remove(path); removeErr != nil {
				return removed, removeErr
			}
			removed = true
		}
	}
	return removed, nil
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
		raw, err := os.ReadFile(filepath.Join(resolver.directory, domain))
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

func InstallService(options InstallOptions) (resultErr error) {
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
	installed := false
	if _, markerErr := os.Lstat(layout.Marker); markerErr == nil {
		marker, readErr := ReadMarker(layout.Marker)
		if readErr != nil {
			return errors.New("the routing service target is occupied without a valid ownership marker")
		}
		if marker.Owner != options.Owner {
			return errors.New("the routing service is owned by another desktop user")
		}
		installed = true
	} else if !errors.Is(markerErr, os.ErrNotExist) {
		return markerErr
	} else if err := refuseUnownedTargets(layout.ServiceExecutable, layout.SingBoxExecutable, darwinPlist); err != nil {
		return err
	}
	transaction, err := install.BeginFileTransaction(
		filepath.Join(darwinRoot, ".transactions"),
		layout.ServiceExecutable,
		layout.SingBoxExecutable,
		layout.Marker,
		darwinPlist,
	)
	if err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			resultErr = transaction.Commit()
			return
		}
		_ = runCommand("/bin/launchctl", "bootout", "system/"+install.MacOSLabel)
		rollbackErr := transaction.Abort()
		if installed {
			rollbackErr = errors.Join(
				rollbackErr,
				runChecked("/bin/launchctl", "bootstrap", "system", darwinPlist),
				runChecked("/bin/launchctl", "enable", "system/"+install.MacOSLabel),
				runChecked("/bin/launchctl", "kickstart", "-k", "system/"+install.MacOSLabel),
			)
			if previous, markerErr := ReadMarker(layout.Marker); markerErr == nil {
				rollbackErr = errors.Join(rollbackErr, waitForService(layout, previous, 15*time.Second))
			} else {
				rollbackErr = errors.Join(rollbackErr, markerErr)
			}
		}
		resultErr = errors.Join(resultErr, rollbackErr)
	}()
	if installed {
		if err := bootoutDarwinService(runChecked); err != nil {
			return fmt.Errorf("stop the previous routing service before replacing its binaries: %w", err)
		}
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
	marker := currentMarker(options.Owner, 0, catalogue)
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
	return waitForService(layout, marker, 15*time.Second)
}

func UninstallService(owner string) error {
	return uninstallService(owner, true)
}

// UninstallPackage removes only an installation with a valid protected marker.
func UninstallPackage() error {
	layout := DefaultLayout()
	if _, err := os.Lstat(layout.Marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return uninstallService("", false)
}

func uninstallService(owner string, enforceOwner bool) error {
	if err := requireRoot(); err != nil {
		return err
	}
	layout := DefaultLayout()
	marker, err := ReadMarker(layout.Marker)
	if err != nil {
		return err
	}
	if enforceOwner && marker.Owner != owner {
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
	for _, path := range append([]string{layout.Endpoint}, uninstalledLogs(layout)...) {
		_ = os.Remove(path)
	}
	// The system-wide /Library/Application Support/TunnelBoard holds only the
	// service; the user's data lives under the home directory and stays.
	removeEmptyDirectories(filepath.Dir(layout.SingBoxLog), filepath.Dir(darwinRoot))
	return nil
}

// bootoutDarwinService unloads the routing service job. A job that is not
// loaded, for example after a crash loop or a manual bootout, is already
// stopped, so a repair continues instead of aborting.
func bootoutDarwinService(run func(string, ...string) error) error {
	target := "system/" + install.MacOSLabel
	bootoutErr := run("/bin/launchctl", "bootout", target)
	if bootoutErr == nil {
		return nil
	}
	if printErr := run("/bin/launchctl", "print", target); printErr != nil {
		return nil
	}
	return bootoutErr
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
