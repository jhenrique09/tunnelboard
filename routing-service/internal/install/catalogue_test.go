// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo"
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

func TestTheCatalogueMustNameThisServiceProtocol(t *testing.T) {
	directory := t.TempDir()
	for _, version := range []int{buildinfo.ProtocolVersion + 1, buildinfo.ProtocolVersion} {
		path := filepath.Join(directory, "catalogue.json")
		raw, _ := json.Marshal(map[string]any{
			"schema_version": 1, "service_protocol_version": version, "target": Target(),
			"routing_service": map[string]any{"filename": executableName("tunnelboard-routing-service")},
			"sing_box":        map[string]any{"filename": executableName("sing-box")},
		})
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadCatalogue(path)
		if (err == nil) != (version == buildinfo.ProtocolVersion) {
			t.Fatalf("protocol %d: %v", version, err)
		}
	}
}

func executableName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}
