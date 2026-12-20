// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package buildinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"runtime"
	"sync"
)

const ProtocolVersion = 1
const ServiceVersion = "21"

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

// executableSHA256 hashes the running executable once; it cannot change while
// the process runs, and every ping used to read the whole file again.
var executableSHA256 = sync.OnceValue(func() string {
	if ServiceSHA256 != "unknown" {
		return ServiceSHA256
	}
	executable, err := os.Executable()
	if err != nil {
		return ServiceSHA256
	}
	contents, err := os.ReadFile(executable)
	if err != nil {
		return ServiceSHA256
	}
	digest := sha256.Sum256(contents)
	return hex.EncodeToString(digest[:])
})

func Current() Info {
	serviceSHA256 := executableSHA256()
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
