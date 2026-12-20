// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package platform

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
)

func TestAnIdleReadIsCancelled(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	started := time.Now()
	_, err := readBounded(50*time.Millisecond, func() (protocol.Request, error) {
		return protocol.Read(reader)
	}, func() { _ = reader.CloseWithError(io.ErrUnexpectedEOF) })
	if err == nil || time.Since(started) > time.Second {
		t.Fatalf("an idle read was not cancelled: %v after %v", err, time.Since(started))
	}
}

func TestACompletedReadIsNeverCancelledLater(t *testing.T) {
	reader, writer := io.Pipe()
	payload, _ := json.Marshal(protocol.Request{Action: "status"})
	go func() {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], uint32(len(payload)))
		_, _ = writer.Write(append(prefix[:], payload...))
	}()
	var cancelled atomic.Bool
	request, err := readBounded(50*time.Millisecond, func() (protocol.Request, error) {
		return protocol.Read(reader)
	}, func() { cancelled.Store(true) })
	if err != nil || request.Action != "status" {
		t.Fatalf("unexpected read: %#v %v", request, err)
	}
	time.Sleep(100 * time.Millisecond)
	if cancelled.Load() {
		t.Fatal("cancel ran after the read completed")
	}
}
