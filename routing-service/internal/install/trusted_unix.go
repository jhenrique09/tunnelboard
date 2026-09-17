// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package install

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// trustedOrigin reports whether every directory on the way to path, and path
// itself, can only be replaced by root. A file is no safer than the weakest
// directory above it: a group-writable ancestor is enough to unlink the file and
// put another one in its place.
func trustedOrigin(path string) (bool, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false, err
	}
	current := filepath.Clean(resolved)
	for {
		info, err := os.Lstat(current)
		if err != nil {
			return false, err
		}
		metadata, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false, errors.New("file ownership is unavailable")
		}
		if !trustedMetadata(uint32(metadata.Uid), info.Mode()) {
			return false, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return true, nil
		}
		current = parent
	}
}

func trustedMetadata(uid uint32, mode fs.FileMode) bool {
	return uid == 0 && mode.Perm()&0o022 == 0
}

// writableBeyondItsOwner reports whether anyone other than the file's owner can
// rewrite it in place.
func writableBeyondItsOwner(mode fs.FileMode) bool {
	return mode.Perm()&0o022 != 0
}
