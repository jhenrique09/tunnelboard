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

// ProtectDirectory creates path when needed and replaces its security: owner
// Administrators, a protected DACL that no longer inherits the ProgramData
// entries that let every user read and create files, and full control only for
// SYSTEM, the service, and for AdministratorsAndService, Administrators. A
// directory a standard user created in advance loses that user's ownership and
// access. Inheritable entries propagate to existing children.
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
	descriptor, err := windows.SecurityDescriptorFromString(ProtectedDescriptor(access, serviceSID()))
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
// or the service, such as one a standard user planted before the directory was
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
	if !trustedOwner(owner.String(), serviceSID()) {
		return errors.New("a protected file is owned by another account")
	}
	return nil
}

func trustedOwner(owner, service string) bool {
	return owner == "S-1-5-18" || owner == "S-1-5-32-544" || (service != "" && owner == service)
}
