// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package state

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStateRoundTripUsesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "state.json")
	want := RoutingState{Enabled: true, ConfigSHA256: "abc", ResolverDomains: []string{"internal.example"}}
	if err := Write(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.ConfigSHA256 != want.ConfigSHA256 || len(got.ResolverDomains) != 1 {
		t.Fatalf("unexpected state: %#v", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows reports synthesized POSIX mode bits; access is governed by the
	// protected installation directory ACL inherited by this file.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected mode: %o", info.Mode().Perm())
	}
}

func TestAtomicWriteReplacesContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := AtomicWrite(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWrite(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "new" {
		t.Fatalf("got %q, %v", raw, err)
	}
}
