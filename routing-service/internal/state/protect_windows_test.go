// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package state

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestTrustedOwnersAreTheSystemAdministratorsAndTheService(t *testing.T) {
	for _, owner := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-80-1"} {
		if !trustedOwner(owner, "S-1-5-80-1") {
			t.Fatalf("%s refused", owner)
		}
	}
	for _, owner := range []string{"S-1-5-21-1-2-3-1001", "S-1-5-32-545", "S-1-1-0", ""} {
		if trustedOwner(owner, "S-1-5-80-1") {
			t.Fatalf("%s accepted", owner)
		}
	}
}

// Running this test needs an elevated Windows session, because the owner is set
// to Administrators.
func TestProtectDirectoryReplacesTheInheritedDACL(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an elevated process")
	}
	path := filepath.Join(t.TempDir(), "protected")
	if err := ProtectDirectory(path, ServiceOnly); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the DACL still inherits: %v %v", control, err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner.String() != "S-1-5-32-544" {
		t.Fatalf("unexpected owner: %v %v", owner, err)
	}
}
