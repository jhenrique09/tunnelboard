// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package platform

import (
	"net"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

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
