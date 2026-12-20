// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/install"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestWindowsImpersonationWorkStaysOnOneOSThread(t *testing.T) {
	var before uint32
	var after uint32
	if err := withLockedOSThread(func() error {
		before = windows.GetCurrentThreadId()
		for range 128 {
			runtime.Gosched()
		}
		after = windows.GetCurrentThreadId()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if before == 0 || before != after {
		t.Fatalf("thread-bound impersonation work migrated: before=%d after=%d", before, after)
	}
}

func TestWindowsPrivilegedWorkClearsThreadImpersonation(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		t.Fatal(err)
	}
	if err := withoutThreadImpersonation(func() error {
		var token windows.Token
		err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token)
		if err == nil {
			token.Close()
			return errors.New("privileged work retained a thread impersonation token")
		}
		if !errors.Is(err, windows.ERROR_NO_TOKEN) {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPipeAllowsTheRestrictedServiceAndInstallationOwner(t *testing.T) {
	owner := "S-1-5-21-1-2-3-1001"
	serviceSID := "S-1-5-80-1-2-3-4-5"
	descriptor := windowsPipeSecurityDescriptor(owner, serviceSID)

	for _, expected := range []string{
		"(D;;GA;;;NU)",
		"(A;;GA;;;SY)",
		"(A;;GA;;;" + serviceSID + ")",
		"(A;;GA;;;" + owner + ")",
	} {
		if !strings.Contains(descriptor, expected) {
			t.Fatalf("pipe descriptor omitted %s: %s", expected, descriptor)
		}
	}
	if _, err := windows.SecurityDescriptorFromString(descriptor); err != nil {
		t.Fatalf("invalid pipe security descriptor: %v", err)
	}
}

func TestWindowsServiceReportsNativeAndPhaseSpecificExitCodes(t *testing.T) {
	serviceSpecific, code := windowsServiceExit(syscall.ERROR_ACCESS_DENIED, 1002)
	if serviceSpecific || code != uint32(syscall.ERROR_ACCESS_DENIED) {
		t.Fatalf("native error was hidden: serviceSpecific=%t code=%d", serviceSpecific, code)
	}

	serviceSpecific, code = windowsServiceExit(errors.New("endpoint failed"), 1002)
	if !serviceSpecific || code != 1002 {
		t.Fatalf("phase error was not preserved: serviceSpecific=%t code=%d", serviceSpecific, code)
	}
}

func TestWindowsPipeRetriesCancelledAndEarlyClosedAccepts(t *testing.T) {
	for _, err := range []error{windows.ERROR_OPERATION_ABORTED, windows.ERROR_NO_DATA} {
		if !recoverableWindowsPipeAcceptError(err) {
			t.Fatalf("recoverable pipe accept error was fatal: %v", err)
		}
	}
	if recoverableWindowsPipeAcceptError(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("pipe access denial was treated as recoverable")
	}
}

func TestWindowsPipeDispatchKeepsTheNextClientAvailable(t *testing.T) {
	ctx := context.Background()
	semaphore := make(chan struct{}, 2)
	var clients sync.WaitGroup
	firstRelease := make(chan struct{})
	started := make(chan int, 2)

	if !dispatchWindowsPipeClient(ctx, semaphore, &clients, func() {
		started <- 1
		<-firstRelease
	}) {
		t.Fatal("first client was not dispatched")
	}
	if !dispatchWindowsPipeClient(ctx, semaphore, &clients, func() {
		started <- 2
	}) {
		t.Fatal("second client was not dispatched")
	}

	seen := map[int]bool{}
	for range 2 {
		select {
		case client := <-started:
			seen[client] = true
		case <-time.After(time.Second):
			t.Fatal("a client waited for the previous request to complete")
		}
	}
	close(firstRelease)
	clients.Wait()
	if !seen[1] || !seen[2] {
		t.Fatalf("not every client was served concurrently: %#v", seen)
	}
}

func TestWindowsUpdateWaitsUntilTheExistingServiceStops(t *testing.T) {
	states := []svc.State{svc.StopPending, svc.StopPending, svc.Stopped}
	probes := 0
	err := waitForWindowsServiceState(time.Second, func() (svc.State, error) {
		state := states[probes]
		probes++
		return state, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if probes != len(states) {
		t.Fatalf("unexpected service state probes: %d", probes)
	}
}

func TestWindowsUninstallTreatsAnAlreadyDeletedServiceAsDone(t *testing.T) {
	for _, err := range []error{windows.ERROR_SERVICE_DOES_NOT_EXIST, windows.ERROR_SERVICE_MARKED_FOR_DELETE, fmt.Errorf("open: %w", windows.ERROR_SERVICE_DOES_NOT_EXIST)} {
		if !serviceAlreadyGone(err) {
			t.Fatalf("%v was not treated as an absent service", err)
		}
	}
	for _, err := range []error{nil, windows.ERROR_ACCESS_DENIED, errors.New("other")} {
		if serviceAlreadyGone(err) {
			t.Fatalf("%v was treated as an absent service", err)
		}
	}
}

func TestWindowsToolsComeFromTheSystemDirectory(t *testing.T) {
	directory, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if install.WindowsSystemDirectory != directory || !strings.HasPrefix(windowsPowerShell(), directory) {
		t.Fatalf("tools do not come from %s: %s %s", directory, install.WindowsSystemDirectory, windowsPowerShell())
	}
}
