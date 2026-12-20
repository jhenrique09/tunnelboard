// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package unavailable

// protectDirectory is replaced by the protected DACL in a later change.
func protectDirectory(string) error { return nil }
