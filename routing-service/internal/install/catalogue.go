// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo"
)

const MaxExecutableBytes = 256 * 1024 * 1024

type Resource struct {
	Name               string `json:"name"`
	Filename           string `json:"filename"`
	Version            string `json:"version"`
	Target             string `json:"target"`
	Size               int64  `json:"size"`
	SHA256             string `json:"sha256"`
	ReleaseAsset       string `json:"release_asset,omitempty"`
	ReleaseAssetSHA256 string `json:"release_asset_sha256,omitempty"`
	Authenticode       string `json:"authenticode,omitempty"`
}

type Catalogue struct {
	SchemaVersion          int      `json:"schema_version"`
	ServiceProtocolVersion int      `json:"service_protocol_version"`
	Target                 string   `json:"target"`
	SourceCommit           string   `json:"source_commit"`
	RoutingService         Resource `json:"routing_service"`
	SingBox                Resource `json:"sing_box"`
}

func Target() string { return runtime.GOOS + "/" + runtime.GOARCH }

func ReadCatalogue(path string) (Catalogue, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Catalogue{}, errors.New("installation catalogue is missing or unsafe")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Catalogue{}, errors.New("installation catalogue could not be read")
	}
	var catalogue Catalogue
	if err := json.Unmarshal(raw, &catalogue); err != nil || catalogue.SchemaVersion != 1 || catalogue.ServiceProtocolVersion != buildinfo.ProtocolVersion || catalogue.Target != Target() {
		return Catalogue{}, errors.New("installation catalogue is invalid")
	}
	expectedService := "tunnelboard-routing-service"
	expectedSingBox := "sing-box"
	if runtime.GOOS == "windows" {
		expectedService += ".exe"
		expectedSingBox += ".exe"
	}
	if catalogue.RoutingService.Filename != expectedService || catalogue.SingBox.Filename != expectedSingBox {
		return Catalogue{}, errors.New("installation catalogue executable names are invalid")
	}
	return catalogue, nil
}

func Verify(path string, expected Resource) error {
	if expected.Target != Target() {
		return fmt.Errorf("%s target does not match this service", expected.Name)
	}
	if expected.Name == "" || expected.Version == "" || expected.Size <= 0 || expected.Size > MaxExecutableBytes || len(expected.SHA256) != 64 {
		return fmt.Errorf("%s catalogue entry is invalid", expected.Name)
	}
	if _, err := hex.DecodeString(expected.SHA256); err != nil {
		return fmt.Errorf("%s catalogue digest is invalid", expected.Name)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() != expected.Size || writableBeyondItsOwner(info.Mode()) {
		return fmt.Errorf("%s staged resource is unsafe", expected.Name)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s staged resource could not be opened", expected.Name)
	}
	defer file.Close()
	digest := sha256.New()
	written, err := io.CopyN(digest, file, expected.Size+1)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s staged resource could not be verified", expected.Name)
	}
	if written != expected.Size || hex.EncodeToString(digest.Sum(nil)) != expected.SHA256 {
		return fmt.Errorf("%s staged resource does not match its catalogue", expected.Name)
	}
	return nil
}

func CopyProtected(source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("staged executable is unsafe")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".routing-service-*")
	if err != nil {
		return err
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if _, err := io.Copy(temporary, input); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Chmod(0o755); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryName, destination)
}
