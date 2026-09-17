// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package install

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// trustedOrigin reports whether path sits inside the machine-wide program files
// root, which only an administrator can install into.
//
// The root is read from the known-folder API rather than from %ProgramFiles%.
// The installer is elevated by an unprivileged caller, so the environment it
// inherits is the caller's to choose, and reading the variable would let that
// caller nominate its own directory as trusted.
func trustedOrigin(path string) (bool, error) {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return false, err
	}
	if !filepath.IsAbs(root) {
		return false, errors.New("the program files directory is unavailable")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false, err
	}
	return containedIn(filepath.Clean(resolved), filepath.Clean(root)), nil
}

func containedIn(path, root string) bool {
	// filepath.Rel compares byte for byte even on Windows, where two spellings
	// of the same directory differ only in case, so both sides are folded first.
	relative, err := filepath.Rel(strings.ToLower(root), strings.ToLower(path))
	if err != nil {
		return false
	}
	// Rel is also happy to climb out of root rather than fail, which has to be
	// ruled out explicitly.
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// writableBeyondItsOwner has no answer to give on Windows. Go synthesises the
// permission bits from the read-only attribute alone, so every file that is not
// marked read-only reports as world writable however tight its ACL is, and a
// packaged executable under the program files root would be refused outright.
// The mode says nothing here; trustedOrigin is what establishes that a source
// was out of an unprivileged caller's reach.
func writableBeyondItsOwner(fs.FileMode) bool { return false }
