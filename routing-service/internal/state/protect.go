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
//
// A ServiceOnly directory is created only by the routing service process, so
// processSID, the user of that process, is the service identity and is granted
// too. The service runs as LocalSystem, whose SYSTEM entry is already present;
// naming the process keeps the directory usable by the process that protects
// it instead of assuming that process is SYSTEM. AdministratorsAndService never
// grants the process user: the elevated installer reaches the directory through
// Administrators, and granting its user SID would also admit that user's
// non-elevated sessions.
func ProtectedDescriptor(access Access, serviceSID, processSID string) string {
	var descriptor strings.Builder
	descriptor.WriteString("O:BAG:SYD:PAI(A;OICI;FA;;;SY)")
	if access == AdministratorsAndService {
		descriptor.WriteString("(A;OICI;FA;;;BA)")
	}
	if serviceSID != "" {
		descriptor.WriteString("(A;OICI;FA;;;" + serviceSID + ")")
	}
	if access == ServiceOnly && processSID != "" && processSID != systemSID && processSID != serviceSID {
		descriptor.WriteString("(A;OICI;FA;;;" + processSID + ")")
	}
	return descriptor.String()
}

// systemSID is LocalSystem, the account the routing service runs as.
const systemSID = "S-1-5-18"
