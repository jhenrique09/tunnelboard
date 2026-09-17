// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestTrustedMetadataAcceptsOnlyRootOwnedUnwritablePaths(t *testing.T) {
	cases := []struct {
		name     string
		uid      uint32
		mode     fs.FileMode
		expected bool
	}{
		{"root owned and private", 0, 0o755, true},
		{"root owned and read only", 0, 0o400, true},
		{"owned by the operator", 501, 0o755, false},
		{"owned by another service account", 1, 0o755, false},
		{"group writable", 0, 0o775, false},
		{"other writable", 0, 0o757, false},
		{"world writable and sticky", 0, fs.ModeSticky | 0o777, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if trustedMetadata(testCase.uid, testCase.mode) != testCase.expected {
				t.Fatalf("unexpected verdict for uid %d mode %v", testCase.uid, testCase.mode)
			}
		})
	}
}

func TestTrustedOriginWalksEveryAncestor(t *testing.T) {
	// /var/tmp is root owned on both supported platforms but world writable, so
	// it proves that a trusted owner on its own is not enough.
	worldWritable := "/var/tmp"
	info, err := os.Stat(worldWritable)
	if err != nil || info.Mode().Perm()&0o022 == 0 {
		t.Skipf("%s is not the expected world-writable system directory", worldWritable)
	}
	trusted, err := trustedOrigin(worldWritable)
	if err != nil {
		t.Fatal(err)
	}
	if trusted {
		t.Fatalf("%s was accepted as a trusted origin", worldWritable)
	}

	// A file the test user owns fails on the leaf, and a file below it fails on
	// the ancestor even though the leaf itself looks unremarkable.
	directory := t.TempDir()
	leaf := filepath.Join(directory, "tunnelboard-routing-service")
	if err := os.WriteFile(leaf, []byte("payload"), 0o500); err != nil {
		t.Fatal(err)
	}
	if trusted, err := trustedOrigin(leaf); err != nil || trusted {
		t.Fatalf("an operator-owned staging file was accepted: %v %v", trusted, err)
	}

	// A symlink pointing out of a trusted chain must be judged by its target.
	systemBinary := "/usr/bin/env"
	systemInfo, err := os.Lstat(systemBinary)
	if err != nil {
		t.Skipf("%s is unavailable", systemBinary)
	}
	metadata, ok := systemInfo.Sys().(*syscall.Stat_t)
	if !ok || metadata.Uid != 0 {
		t.Skipf("%s is not root owned on this host", systemBinary)
	}
	if trusted, err := trustedOrigin(systemBinary); err != nil || !trusted {
		t.Fatalf("%s was rejected as a trusted origin: %v %v", systemBinary, trusted, err)
	}
	escape := filepath.Join(directory, "escape")
	if err := os.Symlink(leaf, escape); err != nil {
		t.Fatal(err)
	}
	if trusted, err := trustedOrigin(escape); err != nil || trusted {
		t.Fatalf("a symlink into operator-owned storage was accepted: %v %v", trusted, err)
	}
}

func TestRequireTrustedSourceStandsDownWhenTheRunningBinaryIsUntrusted(t *testing.T) {
	staging := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(staging, []byte("payload"), 0o500); err != nil {
		t.Fatal(err)
	}

	if err := requireTrustedSource(false, staging); err != nil {
		t.Fatalf("an untrusted service refused its own sources: %v", err)
	}

	err := requireTrustedSource(true, staging)
	if err == nil {
		t.Fatal("a trusted service accepted an operator-owned source")
	}
	if !strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("the refusal does not name the offending source: %v", err)
	}
	if strings.Contains(err.Error(), staging) {
		t.Fatalf("the refusal leaks the full staging path: %v", err)
	}

	if err := requireTrustedSource(true, "/usr/bin/env"); err != nil {
		t.Skipf("/usr/bin/env is not a trusted origin on this host: %v", err)
	}
}

func TestVerifyRejectsAResourceOthersCanRewriteInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service")
	raw := []byte("native executable")
	if err := os.WriteFile(path, raw, 0o500); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	entry := Resource{
		Name: "routing service", Version: "1", Target: Target(),
		Size: int64(len(raw)), SHA256: hex.EncodeToString(digest[:]),
	}
	if err := Verify(path, entry); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []fs.FileMode{0o520, 0o502, 0o777} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := Verify(path, entry); err == nil {
			t.Fatalf("a resource with mode %v was accepted", mode)
		}
	}
}
