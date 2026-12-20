// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package state

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// serviceSID resolves the routing service SID, or returns empty before the
// service is registered; SYSTEM, which the service runs as, is granted anyway.
func serviceSID() string {
	sid, _, _, err := windows.LookupSID("", ServiceAccount)
	if err != nil {
		return ""
	}
	return sid.String()
}

// processSID returns the user of this process: LocalSystem when the service
// runs under the service control manager.
func processSID() string {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return ""
	}
	return user.User.Sid.String()
}

// ProtectDirectory creates path when needed and replaces its security: owner
// Administrators, a protected DACL that no longer inherits the ProgramData
// entries that let every user read and create files, and full control only for
// SYSTEM, the service (for ServiceOnly, also the process user, which is the
// service identity; see ProtectedDescriptor), and for AdministratorsAndService,
// Administrators. A directory a standard user created in advance loses that
// user's ownership and access. Inheritable entries propagate to existing
// children.
func ProtectDirectory(path string, access Access) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("protected directory is not a plain directory: %s", path)
	}
	descriptor, err := windows.SecurityDescriptorFromString(ProtectedDescriptor(access, serviceSID(), processSID()))
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil,
	)
}

// RequireTrustedOwner refuses a file whose owner is not SYSTEM, Administrators
// or the service identity (the service SID or the user of this service
// process), such as one a standard user planted before the directory was
// protected.
func RequireTrustedOwner(path string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	if !trustedOwner(owner.String(), serviceSID(), processSID()) {
		return errors.New("a protected file is owned by another account")
	}
	return nil
}

func trustedOwner(owner, service, process string) bool {
	if owner == "" {
		return false
	}
	return owner == systemSID || owner == "S-1-5-32-544" || owner == service || owner == process
}
