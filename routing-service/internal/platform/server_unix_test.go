// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package platform

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/protocol"
	"golang.org/x/sys/unix"
)

func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	descriptors, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	leftFile := os.NewFile(uintptr(descriptors[0]), "left")
	rightFile := os.NewFile(uintptr(descriptors[1]), "right")
	defer leftFile.Close()
	defer rightFile.Close()
	left, err := net.FileConn(leftFile)
	if err != nil {
		t.Fatal(err)
	}
	right, err := net.FileConn(rightFile)
	if err != nil {
		t.Fatal(err)
	}
	return left.(*net.UnixConn), right.(*net.UnixConn)
}

type slowHandler struct{ delay time.Duration }

func (handler slowHandler) Handle(context.Context, protocol.Request) protocol.Response {
	time.Sleep(handler.delay)
	return protocol.Success(map[string]string{"done": "yes"})
}

func TestASlowRequestStillReceivesItsResponse(t *testing.T) {
	server, client := unixPair(t)
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveUnixClient(context.Background(), server, os.Getuid(), slowHandler{300 * time.Millisecond}, 100*time.Millisecond, 100*time.Millisecond)
	}()
	payload, _ := json.Marshal(protocol.Request{Action: "apply"})
	frame := append([]byte{0, 0, 0, byte(len(payload))}, payload...)
	if _, err := client.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	var header [4]byte
	if _, err := client.Read(header[:]); err != nil {
		t.Fatalf("the response of a handler slower than the read deadline was lost: %v", err)
	}
	<-done
}

func TestAnIdleClientIsReleasedAfterTheReadTimeout(t *testing.T) {
	server, client := unixPair(t)
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveUnixClient(context.Background(), server, os.Getuid(), slowHandler{}, 100*time.Millisecond, 100*time.Millisecond)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("an idle client held its slot")
	}
}

func TestPeerUIDComesFromKernelCredentials(t *testing.T) {
	descriptors, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	leftFile := os.NewFile(uintptr(descriptors[0]), "left")
	rightFile := os.NewFile(uintptr(descriptors[1]), "right")
	defer leftFile.Close()
	defer rightFile.Close()
	leftConnection, err := net.FileConn(leftFile)
	if err != nil {
		t.Fatal(err)
	}
	rightConnection, err := net.FileConn(rightFile)
	if err != nil {
		t.Fatal(err)
	}
	server := leftConnection.(*net.UnixConn)
	client := rightConnection.(*net.UnixConn)
	defer client.Close()
	defer server.Close()
	uid, err := peerUID(server)
	if err != nil {
		t.Fatal(err)
	}
	if uid != os.Getuid() {
		t.Fatalf("got UID %d, want %d", uid, os.Getuid())
	}
}
