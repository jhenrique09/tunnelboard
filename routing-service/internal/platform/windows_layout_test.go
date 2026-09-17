// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package platform

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The installer runs elevated from an unprivileged caller, so every path in the
// layout decides where a LocalSystem service executable is installed from and
// which directory an uninstall removes. None of them may come from the
// environment that caller controls.
func TestDefaultLayoutIgnoresCallerSuppliedProgramDirectories(t *testing.T) {
	poisoned := `C:\Users\SECURITY_TEST_SENTINEL\AppData\Local\Temp`
	t.Setenv("ProgramFiles", poisoned)
	t.Setenv("ProgramData", poisoned)

	layout := DefaultLayout()
	for name, path := range map[string]string{
		"ServiceExecutable": layout.ServiceExecutable,
		"SingBoxExecutable": layout.SingBoxExecutable,
		"Config":            layout.Config,
		"State":             layout.State,
		"Runtime":           layout.Runtime,
		"Marker":            layout.Marker,
		"SingBoxLog":        layout.SingBoxLog,
		"ServiceLog":        layout.ServiceLog,
	} {
		if strings.Contains(path, "SECURITY_TEST_SENTINEL") {
			t.Fatalf("%s was taken from the caller environment: %s", name, path)
		}
		if !filepath.IsAbs(path) {
			t.Fatalf("%s is not an absolute protected path: %s", name, path)
		}
	}

	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		t.Fatalf("resolve the Program Files known folder: %v", err)
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		t.Fatalf("resolve the ProgramData known folder: %v", err)
	}
	for name, expected := range map[string][2]string{
		"ServiceExecutable": {layout.ServiceExecutable, programFiles},
		"SingBoxExecutable": {layout.SingBoxExecutable, programFiles},
		"Marker":            {layout.Marker, programData},
		"Config":            {layout.Config, programData},
		"ServiceLog":        {layout.ServiceLog, programData},
	} {
		if !strings.HasPrefix(expected[0], expected[1]+string(filepath.Separator)) {
			t.Fatalf("%s is outside its machine-wide known folder: %s", name, expected[0])
		}
	}
}
