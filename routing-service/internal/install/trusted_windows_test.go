// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package install

import "testing"

func TestContainedInAcceptsOnlyPathsBelowTheProgramFilesRoot(t *testing.T) {
	const root = `C:\Program Files`
	cases := []struct {
		name     string
		path     string
		expected bool
	}{
		{"installed service", root + `\TunnelBoard\Application\native\routing-service\tunnelboard-routing-service.exe`, true},
		{"the root itself", root, true},
		{"different case", `c:\program files\TunnelBoard\Application\sing-box.exe`, true},
		{"sibling directory", `C:\Program Files (x86)\TunnelBoard\sing-box.exe`, false},
		{"operator temporary directory", `C:\Users\operator\AppData\Local\Temp\tb\sing-box.exe`, false},
		{"climbing out of the root", root + `\..\ProgramData\sing-box.exe`, false},
		{"another volume", `D:\Program Files\TunnelBoard\sing-box.exe`, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if containedIn(testCase.path, root) != testCase.expected {
				t.Fatalf("unexpected verdict for %s", testCase.path)
			}
		})
	}
}

func TestRequireTrustedSourceStandsDownWhenTheRunningBinaryIsUntrusted(t *testing.T) {
	staging := `C:\Users\operator\AppData\Local\Temp\tb\sing-box.exe`
	if err := requireTrustedSource(false, staging); err != nil {
		t.Fatalf("an untrusted service refused its own sources: %v", err)
	}
	if err := requireTrustedSource(true, staging); err == nil {
		t.Fatal("a trusted service accepted an operator-owned source")
	}
}
