// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin || linux

package supervisor

import (
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestUnixChildGroupOwnershipAndStop(t *testing.T) {
	// This is a harmless process: no service, VPN, TUN, or host route is started.
	child, err := startChild(exec.Command("/bin/sleep", "60"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Stop(time.Second) })
	group, err := syscall.Getpgid(child.PID())
	if err != nil {
		t.Fatal(err)
	}
	wanted := syscall.Getpgrp()
	if runtime.GOOS == "linux" {
		wanted = child.PID()
	}
	if group != wanted {
		t.Fatalf("child process group = %d, want %d", group, wanted)
	}
	if err := child.Stop(time.Second); err != nil {
		t.Fatal(err)
	}
	if child.Running() {
		t.Fatal("Stop left the child running")
	}
	// Reaching this assertion also proves Darwin Stop did not signal our group.
	if syscall.Getpgrp() == 0 {
		t.Fatal("the supervisor lost its process group")
	}
}
