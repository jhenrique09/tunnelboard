// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package state

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProtectedDescriptorGrantsNoStandardUser(t *testing.T) {
	shared := ProtectedDescriptor(AdministratorsAndService, "S-1-5-80-1", "S-1-5-18")
	if shared != "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-80-1)" {
		t.Fatalf("unexpected descriptor: %s", shared)
	}
	private := ProtectedDescriptor(ServiceOnly, "S-1-5-80-1", "S-1-5-18")
	if private != "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-80-1)" {
		t.Fatalf("the authority descriptor must be protected and exclude administrators: %s", private)
	}
	for _, descriptor := range []string{shared, private, ProtectedDescriptor(ServiceOnly, "", "")} {
		for _, broad := range []string{";BU)", ";WD)", ";AU)", ";IU)", ";CO)"} {
			if strings.Contains(descriptor, broad) {
				t.Fatalf("descriptor grants a broad principal: %s", descriptor)
			}
		}
	}
}

func TestOnlyAServiceOnlyDescriptorGrantsTheProcessUser(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	private := ProtectedDescriptor(ServiceOnly, "S-1-5-80-1", user)
	if private != "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-80-1)(A;OICI;FA;;;"+user+")" {
		t.Fatalf("the process that protects the authority directory was not granted: %s", private)
	}
	// The elevated installer reaches shared directories as Administrators; its
	// user SID would also admit that user's non-elevated sessions.
	if shared := ProtectedDescriptor(AdministratorsAndService, "S-1-5-80-1", user); strings.Contains(shared, user) {
		t.Fatalf("the shared descriptor grants the process user: %s", shared)
	}
	if repeated := ProtectedDescriptor(ServiceOnly, "S-1-5-80-1", "S-1-5-80-1"); strings.Count(repeated, "S-1-5-80-1") != 1 {
		t.Fatalf("the service identity is granted twice: %s", repeated)
	}
}

func TestProtectDirectoryCreatesAPrivateDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "protected")
	if err := ProtectDirectory(path, ServiceOnly); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		t.Fatalf("directory was not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("directory is not private: %v", info.Mode())
	}
	file := filepath.Join(path, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequireTrustedOwner(file); err != nil {
		t.Fatalf("a file this process created was refused: %v", err)
	}
}
