// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type fileSnapshot struct {
	path       string
	backupPath string
	mode       os.FileMode
	existed    bool
}

// FileTransaction preserves the exact protected files replaced by an install or
// update until the new daemon has answered its readiness probe.
type FileTransaction struct {
	backupDirectory string
	snapshots       []fileSnapshot
	finished        bool
}

func BeginFileTransaction(backupParent string, paths ...string) (*FileTransaction, error) {
	if err := os.MkdirAll(backupParent, 0o700); err != nil {
		return nil, fmt.Errorf("create update transaction directory: %w", err)
	}
	backupDirectory, err := os.MkdirTemp(backupParent, ".routing-update-")
	if err != nil {
		return nil, fmt.Errorf("create update transaction: %w", err)
	}
	if err := os.Chmod(backupDirectory, 0o700); err != nil {
		_ = os.RemoveAll(backupDirectory)
		return nil, fmt.Errorf("protect update transaction: %w", err)
	}
	transaction := &FileTransaction{backupDirectory: backupDirectory}
	for index, path := range paths {
		snapshot := fileSnapshot{path: path}
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			transaction.snapshots = append(transaction.snapshots, snapshot)
			continue
		}
		if statErr != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			_ = transaction.Abort()
			return nil, fmt.Errorf("protected install target is unsafe: %s", filepath.Base(path))
		}
		snapshot.existed = true
		snapshot.mode = info.Mode().Perm()
		snapshot.backupPath = filepath.Join(backupDirectory, fmt.Sprintf("%d.backup", index))
		if err := copyFile(snapshot.path, snapshot.backupPath, 0o600); err != nil {
			_ = transaction.Abort()
			return nil, fmt.Errorf("preserve installed file: %w", err)
		}
		transaction.snapshots = append(transaction.snapshots, snapshot)
	}
	return transaction, nil
}

func (transaction *FileTransaction) Commit() error {
	if transaction.finished {
		return nil
	}
	transaction.finished = true
	return os.RemoveAll(transaction.backupDirectory)
}

func (transaction *FileTransaction) Abort() error {
	if transaction.finished {
		return nil
	}
	transaction.finished = true
	var rollbackErrors []error
	for index := len(transaction.snapshots) - 1; index >= 0; index-- {
		snapshot := transaction.snapshots[index]
		if snapshot.existed {
			if err := copyFile(snapshot.backupPath, snapshot.path, snapshot.mode); err != nil {
				rollbackErrors = append(rollbackErrors, err)
			}
			continue
		}
		if err := os.Remove(snapshot.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackErrors = append(rollbackErrors, err)
		}
	}
	if err := os.RemoveAll(transaction.backupDirectory); err != nil {
		rollbackErrors = append(rollbackErrors, err)
	}
	return errors.Join(rollbackErrors...)
}

func copyFile(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".routing-copy-")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := io.Copy(temporary, input); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, destination)
}
