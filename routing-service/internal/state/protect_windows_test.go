// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package state

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestTrustedOwnersAreTheSystemAdministratorsAndTheService(t *testing.T) {
	for _, owner := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-80-1"} {
		if !trustedOwner(owner, "S-1-5-80-1", "S-1-5-18") {
			t.Fatalf("%s refused", owner)
		}
	}
	for _, owner := range []string{"S-1-5-21-1-2-3-1001", "S-1-5-32-545", "S-1-1-0", ""} {
		if trustedOwner(owner, "S-1-5-80-1", "S-1-5-18") {
			t.Fatalf("%s accepted", owner)
		}
	}
	if trustedOwner("", "", "") {
		t.Fatal("an unknown owner was accepted with no service or process identity")
	}
	if !trustedOwner("S-1-5-21-1-2-3-1001", "", "S-1-5-21-1-2-3-1001") {
		t.Fatal("a file owned by the service process user was refused")
	}
}

// The test process stands in for the service: the directory must stay usable
// by the identity that protected it, and admit no broad principal.
func TestAServiceOnlyDirectoryAdmitsTheProcessThatProtectedIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protected")
	if err := ProtectDirectory(path, ServiceOnly); err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := windows.SecurityDescriptorFromString(ProtectedDescriptor(ServiceOnly, serviceSID(), processSID()))
	if err != nil {
		t.Fatal(err)
	}
	// Both sides go through the same SDDL rendering, so a SID that renders as
	// an alias compares equal. Only the entries are compared; the protection
	// flag is checked by TestProtectDirectoryReplacesTheInheritedDACL.
	sddl, want := descriptor.String(), expected.String()
	if got, wanted := daclEntries(sddl), daclEntries(want); got == "" || got != wanted {
		t.Fatalf("unexpected DACL: got %s, want the entries of %s", sddl, want)
	}
	for _, broad := range []string{";BU)", ";WD)", ";AU)", ";IU)", ";CO)", ";BA)"} {
		if strings.Contains(sddl, broad) {
			t.Fatalf("the DACL grants a broad principal: %s", sddl)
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

// daclEntries returns the access control entries of the DACL in an SDDL string.
func daclEntries(sddl string) string {
	index := strings.Index(sddl, "D:")
	if index < 0 {
		return ""
	}
	dacl := sddl[index:]
	start := strings.Index(dacl, "(")
	if start < 0 {
		return ""
	}
	if end := strings.Index(dacl, "S:"); end > start {
		dacl = dacl[:end]
	}
	return dacl[start:]
}
