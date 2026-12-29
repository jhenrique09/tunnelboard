// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package platform

import "errors"

// EnableRootfulPodman exists only on Linux. Elsewhere Podman runs in a machine,
// whose mode the desktop application changes without elevation.
func EnableRootfulPodman(string) error {
	return errors.New("rootful Podman setup is available only on Linux")
}
