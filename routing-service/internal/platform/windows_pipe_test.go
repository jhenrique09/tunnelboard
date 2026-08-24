//go:build windows

package platform

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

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
