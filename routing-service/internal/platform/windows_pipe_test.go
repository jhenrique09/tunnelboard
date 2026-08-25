//go:build windows

package platform

import (
	"errors"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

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
