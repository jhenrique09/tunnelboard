// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const MaxMessageBytes = 2 * 1024 * 1024

var (
	ErrInvalidSize = errors.New("invalid_message_size")
	ErrInvalidJSON = errors.New("invalid_json")
)

type Request struct {
	Action    string          `json:"action"`
	Config    json.RawMessage `json:"config,omitempty"`
	Tail      *int            `json:"tail,omitempty"`
	Lease     json.RawMessage `json:"lease,omitempty"`
	Operation string          `json:"operation,omitempty"`
}

type Error struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

type Response struct {
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  *Error `json:"error,omitempty"`
}

func Read(reader io.Reader) (Request, error) {
	var length [4]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return Request{}, fmt.Errorf("read message length: %w", err)
	}
	size := binary.BigEndian.Uint32(length[:])
	if size == 0 || size > MaxMessageBytes {
		return Request{}, ErrInvalidSize
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return Request{}, fmt.Errorf("read message body: %w", err)
	}
	var request Request
	if err := json.Unmarshal(payload, &request); err != nil {
		return Request{}, ErrInvalidJSON
	}
	if request.Action == "" {
		return Request{}, ErrInvalidJSON
	}
	return request, nil
}

func Write(writer io.Writer, response Response) error {
	payload, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	if len(payload) == 0 || len(payload) > MaxMessageBytes {
		return ErrInvalidSize
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
	if _, err := writer.Write(length[:]); err != nil {
		return fmt.Errorf("write message length: %w", err)
	}
	if _, err := writer.Write(payload); err != nil {
		return fmt.Errorf("write message body: %w", err)
	}
	return nil
}

func Success(result any) Response {
	return Response{OK: true, Result: result}
}

func Failure(code, message, remediation string) Response {
	return Response{OK: false, Error: &Error{Code: code, Message: message, Remediation: remediation}}
}
