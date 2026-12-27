// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package platform

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
)

const systemTrustTimeout = 60 * time.Second

// systemTrustStore is where a distribution takes additional authorities from, and
// the tool that rebuilds the bundles every program reads.
type systemTrustStore struct {
	anchor string
	tool   string
}

// The service itself runs in a sandbox that cannot write to these directories. Only
// the elevated installer does.
var systemTrustStores = []systemTrustStore{
	{anchor: "/etc/pki/ca-trust/source/anchors/tunnelboard-unavailable-page.pem", tool: "/usr/bin/update-ca-trust"},
	{anchor: "/usr/local/share/ca-certificates/tunnelboard-unavailable-page.crt", tool: "/usr/sbin/update-ca-certificates"},
}

// trustPageAuthority makes the whole system trust the page's certificate authority.
// The running service creates the authority, so its key stays readable only there.
func trustPageAuthority(endpoint string) error {
	response, err := requestEndpoint(endpoint, protocol.Request{Action: "unavailable-certificate", Operation: "create"})
	if err != nil {
		return err
	}
	result, _ := response.Result.(map[string]any)
	certificate, _ := result["certificate"].(string)
	if !response.OK || certificate == "" {
		return errors.New("the routing service did not provide the help page certificate")
	}
	return addSystemAuthority(systemTrustStores, []byte(certificate))
}

func addSystemAuthority(stores []systemTrustStore, certificate []byte) error {
	if block, rest := pem.Decode(certificate); block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return errors.New("the help page certificate is invalid")
	}
	for _, store := range stores {
		if _, err := os.Stat(store.tool); err != nil {
			continue
		}
		if err := state.AtomicWrite(store.anchor, certificate, 0o644); err != nil {
			return err
		}
		if err := store.refresh(); err != nil {
			return errors.Join(err, os.Remove(store.anchor))
		}
		return nil
	}
	return errors.New("this system has no supported certificate store")
}

// removeSystemAuthority removes the authority from every store that holds it, even
// when the tool that rebuilds the bundles is gone.
func removeSystemAuthority(stores []systemTrustStore) error {
	var failures []error
	for _, store := range stores {
		if err := os.Remove(store.anchor); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			failures = append(failures, err)
			continue
		}
		if _, err := os.Stat(store.tool); err == nil {
			failures = append(failures, store.refresh())
		}
	}
	return errors.Join(failures...)
}

func (store systemTrustStore) refresh() error {
	ctx, cancel := context.WithTimeout(context.Background(), systemTrustTimeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, store.tool).CombinedOutput()
	if err != nil {
		return fmt.Errorf("update the system certificate store: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
