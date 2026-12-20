// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"testing"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
)

func TestProtectedDirectoriesNameTheInstalledServiceAccount(t *testing.T) {
	if state.ServiceAccount != `NT SERVICE\`+install.WindowsService {
		t.Fatalf("protected directories grant %s, but the service is %s", state.ServiceAccount, install.WindowsService)
	}
}
