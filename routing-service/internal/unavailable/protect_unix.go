// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package unavailable

import "os"

// protectDirectory makes the authority directory private to the service.
func protectDirectory(path string) error {
	return os.Chmod(path, 0o700)
}
