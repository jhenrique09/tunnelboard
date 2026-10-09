// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package supervisor

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsChildHelper(t *testing.T) {
	if len(os.Args) == 0 || os.Args[len(os.Args)-1] != "routing-child-helper" {
		return
	}
	time.Sleep(time.Minute)
}

func TestWindowsChildIsCreatedInsideItsJob(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(t.TempDir(), "child.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command := exec.Command(executable, "-test.run=^TestWindowsChildHelper$", "--", "routing-child-helper")
	command.Stdout, command.Stderr = log, log
	owned, err := startChild(command)
	if err != nil {
		t.Fatal(err)
	}
	child := owned.(*windowsChild)
	t.Cleanup(func() { _ = child.Stop(time.Second) })
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(child.PID()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	var inJob uint32
	isProcessInJob := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
	ok, _, callError := isProcessInJob.Call(uintptr(process), uintptr(child.job), uintptr(unsafe.Pointer(&inJob)))
	if ok == 0 || inJob == 0 {
		t.Fatalf("child escaped job ownership: %v, %v", inJob, callError)
	}
	// Closing the only job handle models abrupt supervisor termination.
	child.closeJob.Do(func() { windows.CloseHandle(child.job) })
	deadline := time.Now().Add(5 * time.Second)
	for child.Running() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if child.Running() {
		t.Fatal("closing the supervisor job handle left the child alive")
	}
}
