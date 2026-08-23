package install

import (
	"strings"
	"testing"
)

func TestLaunchDaemonUsesFinalIdentityAndNativeServiceMode(t *testing.T) {
	result := string(LaunchDaemon("/Library/Application Support/TunnelBoard/Service/bin/tunnelboard-routing-service", "501"))
	for _, expected := range []string{MacOSLabel, "tunnelboard-routing-service", "<string>service</string>", "<string>501</string>"} {
		if !strings.Contains(result, expected) {
			t.Fatalf("plist is missing %q", expected)
		}
	}
	if strings.Contains(strings.ToLower(result), "python") {
		t.Fatal("plist contains a Python runtime")
	}
}

func TestSystemdUnitHasRequiredHardening(t *testing.T) {
	result := string(SystemdUnit("/usr/local/libexec/tunnelboard/tunnelboard-routing-service", "1000"))
	for _, expected := range []string{"RuntimeDirectory=tunnelboard", "ProtectSystem=strict", "DeviceAllow=/dev/net/tun rw", "CapabilityBoundingSet=CAP_NET_ADMIN"} {
		if !strings.Contains(result, expected) {
			t.Fatalf("unit is missing %q", expected)
		}
	}
}

func TestWindowsCommandsAreLocalAndFixed(t *testing.T) {
	commands := WindowsRegistrationCommands(`C:\Program Files\TunnelBoard\RoutingService\tunnelboard-routing-service.exe`, "S-1-5-21-1", false)
	if len(commands) != 5 || commands[0][1] != "create" || commands[0][2] != WindowsService {
		t.Fatalf("unexpected commands: %#v", commands)
	}
	for _, command := range commands {
		if command[0] != `C:\Windows\System32\sc.exe` {
			t.Fatalf("non-system sc.exe: %#v", command)
		}
	}
}

func TestWindowsUpdateConfiguresExistingService(t *testing.T) {
	commands := WindowsRegistrationCommands(`C:\Program Files\TunnelBoard\RoutingService\tunnelboard-routing-service.exe`, "S-1-5-21-1", true)
	if commands[0][1] != "config" {
		t.Fatalf("update operation = %q", commands[0][1])
	}
}
