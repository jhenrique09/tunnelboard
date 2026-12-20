// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package state

import (
	"errors"
	"os"
	"syscall"
)

// ProtectDirectory creates path when needed and makes it private to the owner.
func ProtectDirectory(path string, _ Access) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

// RequireTrustedOwner refuses a file this process does not own.
func RequireTrustedOwner(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	status, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(status.Uid) != os.Geteuid() {
		return errors.New("a protected file is owned by another account")
	}
	return nil
}
