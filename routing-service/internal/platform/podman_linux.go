// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package platform

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
)

const (
	podmanExecutable      = "/usr/bin/podman"
	podmanSocketUnitPath  = "/etc/systemd/system/" + install.LinuxPodmanSocket
	podmanServiceUnitPath = "/etc/systemd/system/" + install.LinuxPodmanService
)

// EnableRootfulPodman gives one desktop user a Podman API socket that root
// serves. A rootless Podman cannot grant the device access some tunnel drivers
// need, and on Linux there is no machine whose mode could be changed instead.
//
// Whoever can open that socket controls containers as root, so it belongs to the
// user who authorised this command and to nobody else. The system's own
// podman.socket and the user's rootless containers are left as they are.
func EnableRootfulPodman(owner string) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if _, err := ownerUID(owner); err != nil {
		return err
	}
	if info, err := os.Stat(podmanExecutable); err != nil || !info.Mode().IsRegular() {
		return errors.New("Podman is not installed at " + podmanExecutable)
	}
	existing, err := os.ReadFile(podmanSocketUnitPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	installed := err == nil
	if installed && install.PodmanSocketOwner(existing) != owner {
		return errors.New("rootful Podman is already set up for another desktop user")
	}
	if err := enableRootfulPodman(owner); err != nil {
		if !installed {
			_, removeErr := removePodmanUnits()
			err = errors.Join(err, removeErr, linuxChecked(systemctlPath, "daemon-reload"))
		}
		return err
	}
	return nil
}

func enableRootfulPodman(owner string) error {
	if err := state.AtomicWrite(podmanServiceUnitPath, install.PodmanServiceUnit(podmanExecutable), 0o644); err != nil {
		return err
	}
	if err := state.AtomicWrite(podmanSocketUnitPath, install.PodmanSocketUnit(owner), 0o644); err != nil {
		return err
	}
	if err := linuxChecked(systemctlPath, "daemon-reload"); err != nil {
		return err
	}
	// systemd refuses to start a socket whose service is running. Stopping the
	// service leaves the containers alone.
	_ = linuxCommand(systemctlPath, "stop", install.LinuxPodmanService)
	for _, arguments := range [][]string{{"enable", install.LinuxPodmanSocket}, {"restart", install.LinuxPodmanSocket}} {
		if err := linuxChecked(systemctlPath, arguments...); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(install.LinuxPodmanSocketPath); err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.New("the rootful Podman socket was not created")
	}
	return nil
}

// RemoveRootfulPodman undoes EnableRootfulPodman. Containers it started keep
// running until they are removed; the application removes its own beforehand.
func RemoveRootfulPodman() error {
	removed, err := removePodmanUnits()
	if removed {
		err = errors.Join(err, linuxChecked(systemctlPath, "daemon-reload"))
	}
	return err
}

func removePodmanUnits() (bool, error) {
	present := false
	for _, path := range []string{podmanSocketUnitPath, podmanServiceUnitPath} {
		if _, err := os.Lstat(path); err == nil {
			present = true
		}
	}
	if !present {
		return false, nil
	}
	if err := requireRoot(); err != nil {
		return false, err
	}
	_ = linuxCommand(systemctlPath, "disable", "--now", install.LinuxPodmanSocket)
	_ = linuxCommand(systemctlPath, "stop", install.LinuxPodmanService)
	var failures []error
	for _, path := range []string{podmanSocketUnitPath, podmanServiceUnitPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, err)
		}
	}
	removeEmptyDirectories(filepath.Dir(install.LinuxPodmanSocketPath))
	return true, errors.Join(failures...)
}
