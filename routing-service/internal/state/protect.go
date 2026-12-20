// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package state

import "strings"

// ServiceAccount is the virtual account of the routing service on Windows.
// install.WindowsService names the same service; a platform test keeps them equal.
const ServiceAccount = `NT SERVICE\TunnelBoardRoutingService`

// Access selects who besides the operating system may use a protected directory.
type Access int

const (
	// AdministratorsAndService lets elevated administrators (the installer and
	// the uninstaller) and the service account use the directory.
	AdministratorsAndService Access = iota
	// ServiceOnly keeps the directory to the operating system and the service,
	// as for the unavailable-page authority key.
	ServiceOnly
)

// ProtectedDescriptor returns the SDDL of a protected directory: owned by
// Administrators, with a DACL that does not inherit from ProgramData and grants
// full control only to SYSTEM, the service SID when known, and, for
// AdministratorsAndService, Administrators. Standard users receive nothing.
func ProtectedDescriptor(access Access, serviceSID string) string {
	var descriptor strings.Builder
	descriptor.WriteString("O:BAG:SYD:PAI(A;OICI;FA;;;SY)")
	if access == AdministratorsAndService {
		descriptor.WriteString("(A;OICI;FA;;;BA)")
	}
	if serviceSID != "" {
		descriptor.WriteString("(A;OICI;FA;;;" + serviceSID + ")")
	}
	return descriptor.String()
}
