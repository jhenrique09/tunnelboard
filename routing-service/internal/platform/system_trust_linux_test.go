// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package platform

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testTrustStore(t *testing.T, script string) (systemTrustStore, string) {
	t.Helper()
	root := t.TempDir()
	calls := filepath.Join(root, "calls")
	store := systemTrustStore{anchor: filepath.Join(root, "anchors", "page.pem"), tool: filepath.Join(root, "update")}
	body := "#!/bin/sh\nif [ -f '" + store.anchor + "' ]; then echo present; else echo absent; fi >>'" + calls + "'\n" + script + "\n"
	if err := os.WriteFile(store.tool, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return store, calls
}

func TestSystemAuthorityIsAddedAndRemovedWithTheBundles(t *testing.T) {
	missing := systemTrustStore{anchor: filepath.Join(t.TempDir(), "page.pem"), tool: "/nonexistent/update"}
	store, calls := testTrustStore(t, "exit 0")
	stores := []systemTrustStore{missing, store}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("authority")})
	if err := addSystemAuthority(stores, certificate); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(store.anchor)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("every program must be able to read the authority: %v %v", info, err)
	}
	if _, err := os.Stat(missing.anchor); err == nil {
		t.Fatal("a store the system does not have was written")
	}
	if err := removeSystemAuthority(stores); err != nil {
		t.Fatal(err)
	}
	if err := removeSystemAuthority(stores); err != nil {
		t.Fatalf("removing a missing authority must succeed: %v", err)
	}
	if ran, _ := os.ReadFile(calls); string(ran) != "present\nabsent\n" {
		t.Fatalf("the bundles were rebuilt at the wrong moments: %q", ran)
	}
}

func TestSystemAuthorityFailuresLeaveNothingBehind(t *testing.T) {
	store, _ := testTrustStore(t, "echo broken bundle; exit 1")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("authority")})
	err := addSystemAuthority([]systemTrustStore{store}, certificate)
	if err == nil || !strings.Contains(err.Error(), "broken bundle") {
		t.Fatalf("the tool's failure was not reported: %v", err)
	}
	if _, err := os.Stat(store.anchor); err == nil {
		t.Fatal("an authority the system did not accept was left behind")
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	for _, invalid := range [][]byte{nil, key, append(append([]byte{}, certificate...), key...)} {
		if err := addSystemAuthority([]systemTrustStore{store}, invalid); err == nil {
			t.Fatal("content other than one certificate was accepted")
		}
	}
	if err := addSystemAuthority(nil, certificate); err == nil {
		t.Fatal("a system without a supported store must be reported")
	}
}
