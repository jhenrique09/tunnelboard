// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileTransactionRestoresExistingAndRemovesNewFiles(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "bin", "service")
	created := filepath.Join(root, "registration")
	if err := os.MkdirAll(filepath.Dir(existing), 0o700); err != nil {
		t.Fatal(err)
	}
	existingMode := portableTestMode(0o500)
	if err := os.WriteFile(existing, []byte("last-known-good"), existingMode); err != nil {
		t.Fatal(err)
	}
	transaction, err := BeginFileTransaction(filepath.Join(root, "transactions"), existing, created)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceTestFile(existing, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(created, []byte("candidate registration"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := transaction.Abort(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "last-known-good" {
		t.Fatalf("restored content = %q", raw)
	}
	info, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o500 {
		t.Fatalf("restored mode = %v", info.Mode().Perm())
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("new file survived rollback: %v", err)
	}
}

func TestFileTransactionCommitKeepsCandidateAndDeletesBackups(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "service")
	mode := portableTestMode(0o500)
	if err := os.WriteFile(target, []byte("old"), mode); err != nil {
		t.Fatal(err)
	}
	backupParent := filepath.Join(root, "transactions")
	transaction, err := BeginFileTransaction(backupParent, target)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceTestFile(target, []byte("new"), mode); err != nil {
		t.Fatal(err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(target)
	if err != nil || string(raw) != "new" {
		t.Fatalf("committed content = %q, error = %v", raw, err)
	}
	entries, err := os.ReadDir(backupParent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("transaction backups remain: %v, error = %v", entries, err)
	}
}

func TestFileTransactionRejectsSymlinkTargets(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "link")
	if err := os.WriteFile(target, []byte("owned elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := BeginFileTransaction(filepath.Join(root, "transactions"), link); err == nil {
		t.Fatal("symlink target was accepted")
	}
}

func replaceTestFile(path string, contents []byte, mode os.FileMode) error {
	candidate := path + ".candidate"
	if err := os.WriteFile(candidate, contents, mode); err != nil {
		return err
	}
	return os.Rename(candidate, path)
}

func portableTestMode(mode os.FileMode) os.FileMode {
	if runtime.GOOS == "windows" {
		// Windows maps files without a write bit to the read-only attribute,
		// which prevents the replacement this test is intended to exercise.
		return mode | 0o200
	}
	return mode
}
