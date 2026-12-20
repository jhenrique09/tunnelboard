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
	shared := ProtectedDescriptor(AdministratorsAndService, "S-1-5-80-1")
	if shared != "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-80-1)" {
		t.Fatalf("unexpected descriptor: %s", shared)
	}
	private := ProtectedDescriptor(ServiceOnly, "S-1-5-80-1")
	if strings.Contains(private, ";BA)") || !strings.Contains(private, "D:PAI") {
		t.Fatalf("the authority descriptor must be protected and exclude administrators: %s", private)
	}
	for _, descriptor := range []string{shared, private, ProtectedDescriptor(ServiceOnly, "")} {
		for _, broad := range []string{";BU)", ";WD)", ";AU)", ";IU)", ";CO)"} {
			if strings.Contains(descriptor, broad) {
				t.Fatalf("descriptor grants a broad principal: %s", descriptor)
			}
		}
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
