package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileTransactionRestoresExistingAndRemovesNewFiles(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "bin", "service")
	created := filepath.Join(root, "registration")
	if err := os.MkdirAll(filepath.Dir(existing), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing, []byte("last-known-good"), 0o500); err != nil {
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
	if info, err := os.Stat(existing); err != nil || info.Mode().Perm() != 0o500 {
		t.Fatalf("restored mode = %v, error = %v", info.Mode().Perm(), err)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("new file survived rollback: %v", err)
	}
}

func TestFileTransactionCommitKeepsCandidateAndDeletesBackups(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "service")
	if err := os.WriteFile(target, []byte("old"), 0o500); err != nil {
		t.Fatal(err)
	}
	backupParent := filepath.Join(root, "transactions")
	transaction, err := BeginFileTransaction(backupParent, target)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceTestFile(target, []byte("new"), 0o500); err != nil {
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
