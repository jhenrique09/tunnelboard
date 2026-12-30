// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	serviceconfig "github.com/jhenrique09/tunnelboard/routing-service/internal/config"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
)

const (
	linuxRoot      = "/var/lib/tunnelboard/routing-service"
	linuxBin       = "/usr/local/libexec/tunnelboard"
	linuxUnitPath  = "/etc/systemd/system/tunnelboard-routing.service"
	systemctlPath  = "/usr/bin/systemctl"
	resolvectlPath = "/usr/bin/resolvectl"
)

func DefaultLayout() Layout {
	return Layout{
		ServiceExecutable: linuxBin + "/tunnelboard-routing-service", SingBoxExecutable: linuxBin + "/sing-box",
		Config: linuxRoot + "/config.json", State: linuxRoot + "/state.json", Runtime: linuxRoot + "/runtime",
		SingBoxLog: "/var/log/tunnelboard/sing-box.log", ServiceLog: "/var/log/tunnelboard/routing-service.log",
		Marker: linuxRoot + "/installation.json", Endpoint: "/run/tunnelboard/routing-service.sock",
	}
}

type linuxResolver struct {
	mutex  sync.Mutex
	active bool
	run    func(executable string, arguments ...string) error
}

func NewResolver() *linuxResolver          { return &linuxResolver{run: linuxCommand} }
func (*linuxResolver) Mode() string        { return "systemd-resolved" }
func (*linuxResolver) PolicyState() string { return "available" }

func (resolver *linuxResolver) Apply(metadata serviceconfig.Metadata) error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if len(metadata.ResolverDomains) == 0 {
		resolver.active = true
		return nil
	}
	if metadata.InterfaceName != "tunnelboard0" {
		return errors.New("routed domains require the owned tunnelboard0 interface")
	}
	if _, err := os.Stat(resolvectlPath); err != nil {
		return errors.New("systemd-resolved integration is unavailable")
	}
	if err := linuxChecked(resolvectlPath, "dns", metadata.InterfaceName, metadata.ResolverAddress); err != nil {
		return err
	}
	arguments := []string{"domain", metadata.InterfaceName}
	for _, domain := range metadata.ResolverDomains {
		arguments = append(arguments, "~"+domain)
	}
	if err := linuxChecked(resolvectlPath, arguments...); err != nil {
		_ = linuxCommand(resolvectlPath, "revert", metadata.InterfaceName)
		return err
	}
	resolver.active = true
	return nil
}

func (resolver *linuxResolver) Clear() error {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	err := resolver.run(resolvectlPath, "revert", "tunnelboard0")
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() != 0 {
		err = nil
	}
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	resolver.active = false
	// sing-box answers every DNS query while it runs, also the ones sent to the
	// server of another VPN client's link. systemd-resolved caches those answers
	// under that link, which outlives tunnelboard0, so names kept resolving to
	// addresses only sing-box understood until the other client was restarted.
	// Routing is already stopped here, so a failed flush is not a failed cleanup.
	_ = resolver.run(resolvectlPath, "flush-caches")
	return err
}

func (resolver *linuxResolver) Ready(metadata serviceconfig.Metadata) bool {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	if !resolver.active {
		return false
	}
	if len(metadata.ResolverDomains) == 0 {
		return true
	}
	command := exec.Command(resolvectlPath, "status", metadata.InterfaceName)
	command.Stdin = nil
	output, err := command.Output()
	if err != nil || !strings.Contains(string(output), metadata.ResolverAddress) {
		return false
	}
	for _, domain := range metadata.ResolverDomains {
		if !strings.Contains(string(output), "~"+domain) {
			return false
		}
	}
	return true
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
	} else if err := refuseUnownedTargets(layout.ServiceExecutable, layout.SingBoxExecutable, linuxUnitPath); err != nil {
		return err
	}
	transaction, err := install.BeginFileTransaction(
		filepath.Join(linuxRoot, ".transactions"),
		layout.ServiceExecutable,
		layout.SingBoxExecutable,
		layout.Marker,
		linuxUnitPath,
	)
	if err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			resultErr = transaction.Commit()
			return
		}
		_ = linuxCommand(systemctlPath, "stop", install.LinuxUnit)
		rollbackErr := transaction.Abort()
		if installed {
			rollbackErr = errors.Join(
				rollbackErr,
				linuxChecked(systemctlPath, "daemon-reload"),
				linuxChecked(systemctlPath, "enable", install.LinuxUnit),
				linuxChecked(systemctlPath, "start", install.LinuxUnit),
			)
			if previous, markerErr := ReadMarker(layout.Marker); markerErr == nil {
				rollbackErr = errors.Join(rollbackErr, waitForService(layout, previous, 15*time.Second))
			} else {
				rollbackErr = errors.Join(rollbackErr, markerErr)
			}
		} else {
			_ = linuxCommand(systemctlPath, "disable", install.LinuxUnit)
			rollbackErr = errors.Join(rollbackErr, linuxChecked(systemctlPath, "daemon-reload"))
		}
		resultErr = errors.Join(resultErr, rollbackErr)
	}()
	if installed {
		if err := linuxChecked(systemctlPath, "stop", install.LinuxUnit); err != nil {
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
	if err := state.AtomicWrite(linuxUnitPath, install.SystemdUnit(layout.ServiceExecutable, options.Owner), 0o644); err != nil {
		return err
	}
	for _, arguments := range [][]string{{"daemon-reload"}, {"enable", install.LinuxUnit}, {"start", install.LinuxUnit}} {
		if err := linuxChecked(systemctlPath, arguments...); err != nil {
			return err
		}
	}
	if err := waitForService(layout, marker, 15*time.Second); err != nil {
		return err
	}
	// Routing works without the certificate, so a failure here must not undo it.
	if err := trustPageAuthority(layout.Endpoint); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: the help page certificate was not added to the system:", err)
	}
	return nil
}

func UninstallService(owner string) error {
	return uninstallService(owner, true)
}

// UninstallPackage removes only an installation with a valid protected marker.
// Package managers already run with machine-administrator authorization and may be
// invoked by an administrator other than the user who originally installed it.
//
// The rootful Podman service goes with the package, with or without a routing
// service: it can be set up on its own. Removing only the routing service keeps
// it, because connections may be running there.
func UninstallPackage() error {
	podmanErr := RemoveRootfulPodman()
	layout := DefaultLayout()
	if _, err := os.Lstat(layout.Marker); errors.Is(err, os.ErrNotExist) {
		return podmanErr
	} else if err != nil {
		return errors.Join(err, podmanErr)
	}
	return errors.Join(uninstallService("", false), podmanErr)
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
	_ = linuxCommand(systemctlPath, "stop", install.LinuxUnit)
	_ = linuxCommand(systemctlPath, "disable", install.LinuxUnit)
	if err := os.Remove(linuxUnitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := linuxChecked(systemctlPath, "daemon-reload"); err != nil {
		return err
	}
	if err := NewResolver().Clear(); err != nil {
		return err
	}
	if err := removeSystemAuthority(systemTrustStores); err != nil {
		fmt.Fprintln(os.Stderr, "Warning: the help page certificate may still be trusted by the system:", err)
	}
	if err := os.RemoveAll(linuxRoot); err != nil {
		return err
	}
	for _, path := range append([]string{layout.ServiceExecutable, layout.SingBoxExecutable, layout.Endpoint}, uninstalledLogs(layout)...) {
		_ = os.Remove(path)
	}
	removeEmptyDirectories(linuxBin, filepath.Dir(layout.SingBoxLog), filepath.Dir(linuxRoot), filepath.Dir(layout.Endpoint))
	return nil
}

func linuxChecked(executable string, arguments ...string) error {
	command := exec.Command(executable, arguments...)
	command.Stdin = nil
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("native service operation failed: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func linuxCommand(executable string, arguments ...string) error {
	command := exec.Command(executable, arguments...)
	command.Stdin = nil
	command.Stdout = nil
	command.Stderr = nil
	return command.Run()
}
