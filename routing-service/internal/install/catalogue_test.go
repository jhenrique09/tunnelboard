// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyChecksTargetSizeAndDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service")
	raw := []byte("native executable")
	if err := os.WriteFile(path, raw, 0o500); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	entry := Resource{Name: "routing service", Version: "1", Target: Target(), Size: int64(len(raw)), SHA256: hex.EncodeToString(digest[:])}
	if err := Verify(path, entry); err != nil {
		t.Fatal(err)
	}
	entry.Size++
	if err := Verify(path, entry); err == nil {
		t.Fatal("size mismatch was accepted")
	}
}

func TestVerifyRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "link")
	if err := os.WriteFile(target, []byte("x"), 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := Verify(link, Resource{Name: "service", Target: Target(), Size: 1, SHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("symlink was accepted")
	}
}
