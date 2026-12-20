// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type RoutingState struct {
	Enabled          bool     `json:"enabled"`
	ConfigSHA256     string   `json:"config_sha256,omitempty"`
	ResolverDomains  []string `json:"resolver_domains,omitempty"`
	ResolverAddress  string   `json:"resolver_address,omitempty"`
	Controller       string   `json:"controller,omitempty"`
	InterfaceName    string   `json:"interface_name,omitempty"`
	LastExitCategory string   `json:"last_exit_category,omitempty"`
}

// ErrCorrupt marks a state file that exists but cannot be decoded.
var ErrCorrupt = errors.New("protected state is corrupt")

func Read(path string) (RoutingState, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return RoutingState{}, nil
	}
	if err != nil {
		return RoutingState{}, fmt.Errorf("read protected state: %w", err)
	}
	var result RoutingState
	if err := json.Unmarshal(raw, &result); err != nil {
		return RoutingState{}, fmt.Errorf("decode protected state: %w: %w", ErrCorrupt, err)
	}
	return result, nil
}

func Write(path string, value RoutingState) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode protected state: %w", err)
	}
	return AtomicWrite(path, append(raw, '\n'), 0o600)
}

func AtomicWrite(path string, raw []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create protected directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".tunnelboard-*")
	if err != nil {
		return fmt.Errorf("create protected temporary file: %w", err)
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return fmt.Errorf("protect temporary file: %w", err)
	}
	if _, err := temporary.Write(raw); err != nil {
		temporary.Close()
		return fmt.Errorf("write protected temporary file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync protected temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close protected temporary file: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return fmt.Errorf("commit protected file: %w", err)
	}
	return nil
}
