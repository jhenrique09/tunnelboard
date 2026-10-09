// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package buildinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"
)

const ProtocolVersion = 1
const ServiceVersion = "18"

var (
	Commit         = "unknown"
	ServiceSHA256  = "unknown"
	SingBoxVersion = "unknown"
	SingBoxSHA256  = "unknown"
)

type Info struct {
	ServiceProtocolVersion int    `json:"service_protocol_version"`
	ServiceVersion         string `json:"service_version"`
	Platform               string `json:"platform"`
	Architecture           string `json:"architecture"`
	Commit                 string `json:"commit"`
	ServiceSHA256          string `json:"service_sha256"`
	SingBoxVersion         string `json:"sing_box_version"`
	SingBoxSHA256          string `json:"sing_box_sha256"`
}

func Current() Info {
	serviceSHA256 := ServiceSHA256
	if serviceSHA256 == "unknown" {
		if executable, err := os.Executable(); err == nil {
			if contents, err := os.ReadFile(executable); err == nil {
				digest := sha256.Sum256(contents)
				serviceSHA256 = hex.EncodeToString(digest[:])
			}
		}
	}
	return Info{
		ServiceProtocolVersion: ProtocolVersion,
		ServiceVersion:         ServiceVersion,
		Platform:               runtime.GOOS,
		Architecture:           runtime.GOARCH,
		Commit:                 Commit,
		ServiceSHA256:          serviceSHA256,
		SingBoxVersion:         SingBoxVersion,
		SingBoxSHA256:          SingBoxSHA256,
	}
}
