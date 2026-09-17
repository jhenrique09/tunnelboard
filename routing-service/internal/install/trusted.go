// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"fmt"
	"os"
	"path/filepath"
)

// RequireTrustedSource refuses installation inputs that an unprivileged account
// could still rewrite, but only once the running executable is itself beyond
// that reach.
//
// The gate is what makes the check honest. If root is executing a binary from a
// location only root can write, the desktop either handed over its packaged
// files or the elevated command copied them somewhere private first, and every
// input should hold to the same standard. If root is executing a binary out of a
// developer checkout, the process performing the check was already chosen by an
// unprivileged caller and refusing its inputs would prove nothing, so the check
// stands down rather than forcing a bypass flag an attacker could also supply.
//
// Note the limit: this binds sing-box and the catalogue. It cannot authenticate
// the service binary, because that binary is the process running the check. Only
// the caller's choice of what to elevate can do that.
func RequireTrustedSource(paths ...string) error {
	return requireTrustedSource(selfTrusted(), paths...)
}

func requireTrustedSource(enforce bool, paths ...string) error {
	if !enforce {
		return nil
	}
	for _, path := range paths {
		trusted, err := trustedOrigin(path)
		if err != nil || !trusted {
			return fmt.Errorf("%s was not supplied from a trusted origin", filepath.Base(path))
		}
	}
	return nil
}

func selfTrusted() bool {
	executable, err := os.Executable()
	if err != nil {
		return false
	}
	trusted, err := trustedOrigin(executable)
	return err == nil && trusted
}
