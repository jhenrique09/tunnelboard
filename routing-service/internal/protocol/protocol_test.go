// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func framed(payload []byte) []byte {
	buffer := bytes.NewBuffer(nil)
	_ = binary.Write(buffer, binary.BigEndian, uint32(len(payload)))
	buffer.Write(payload)
	return buffer.Bytes()
}

func TestReadAcceptsOneFramedRequest(t *testing.T) {
	request, err := Read(bytes.NewReader(framed([]byte(`{"action":"status"}`))))
	if err != nil || request.Action != "status" {
		t.Fatalf("unexpected request: %#v, %v", request, err)
	}
}

func TestReadRejectsInvalidFrames(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"zero", []byte{0, 0, 0, 0}, ErrInvalidSize},
		{"oversize", []byte{0, 32, 0, 1}, ErrInvalidSize},
		{"truncated", framed([]byte(`{"action":"status"`)), nil},
		{"json", framed([]byte(`{"action":`)), ErrInvalidJSON},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Read(bytes.NewReader(test.data))
			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.want == nil && err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestWriteUsesNetworkOrderLength(t *testing.T) {
	buffer := bytes.NewBuffer(nil)
	if err := Write(buffer, Success(map[string]string{"state": "ready"})); err != nil {
		t.Fatal(err)
	}
	size := binary.BigEndian.Uint32(buffer.Bytes()[:4])
	if int(size) != buffer.Len()-4 {
		t.Fatalf("length prefix %d does not match %d", size, buffer.Len()-4)
	}
}
