package buildinfo

import "runtime"

const ProtocolVersion = 1

var (
	Version        = "dev"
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
	return Info{
		ServiceProtocolVersion: ProtocolVersion,
		ServiceVersion:         Version,
		Platform:               runtime.GOOS,
		Architecture:           runtime.GOARCH,
		Commit:                 Commit,
		ServiceSHA256:          ServiceSHA256,
		SingBoxVersion:         SingBoxVersion,
		SingBoxSHA256:          SingBoxSHA256,
	}
}
