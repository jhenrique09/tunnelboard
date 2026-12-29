// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"strings"
	"testing"
)

func TestLaunchDaemonUsesFinalIdentityAndNativeServiceMode(t *testing.T) {
	result := string(LaunchDaemon("/Library/Application Support/TunnelBoard/Service/bin/tunnelboard-routing-service", "501"))
	for _, expected := range []string{MacOSLabel, "tunnelboard-routing-service", "<string>service</string>", "<string>501</string>", "<key>AbandonProcessGroup</key><false/>", "<key>ExitTimeOut</key><integer>30</integer>"} {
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
	for _, expected := range []string{"RuntimeDirectory=tunnelboard", "ProtectSystem=strict", "DeviceAllow=/dev/net/tun rw", "CapabilityBoundingSet=CAP_NET_ADMIN", "KillMode=control-group", "SendSIGKILL=yes", "TimeoutStopSec=30s"} {
		if !strings.Contains(result, expected) {
			t.Fatalf("unit is missing %q", expected)
		}
	}
}

func TestSystemdUnitWritesTheServiceLogTheApplicationReads(t *testing.T) {
	result := string(SystemdUnit("/usr/local/libexec/tunnelboard/tunnelboard-routing-service", "1000"))
	for _, expected := range []string{
		"StandardOutput=append:/var/log/tunnelboard/routing-service.log\n",
		"StandardError=append:/var/log/tunnelboard/routing-service.log\n",
	} {
		if !strings.Contains(result, expected) {
			t.Fatalf("unit is missing %q", expected)
		}
	}
}

func TestSystemdUnitLetsTheOwnerReachTheSocket(t *testing.T) {
	result := string(SystemdUnit("/usr/local/libexec/tunnelboard/tunnelboard-routing-service", "1000"))
	// The daemon hands the socket to the owner with chown, which needs CAP_CHOWN
	// inside the bounding set, and the owner must traverse /run/tunnelboard.
	for _, expected := range []string{
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_CHOWN\n",
		"RuntimeDirectoryMode=0711\n",
	} {
		if !strings.Contains(result, expected) {
			t.Fatalf("unit is missing %q", expected)
		}
	}
	if strings.Contains(result, "RuntimeDirectoryMode=0700") {
		t.Fatal("the runtime directory is not traversable by the owner")
	}
}

func TestWindowsCommandsAreLocalAndFixed(t *testing.T) {
	commands := WindowsRegistrationCommands(`C:\Program Files\TunnelBoard\RoutingService\tunnelboard-routing-service.exe`, "S-1-5-21-1", false)
	if len(commands) != 4 || commands[0][1] != "create" || commands[0][2] != WindowsService {
		t.Fatalf("unexpected commands: %#v", commands)
	}
	for _, command := range commands {
		if command[0] != `C:\Windows\System32\sc.exe` {
			t.Fatalf("non-system sc.exe: %#v", command)
		}
	}
	if commands[3][1] != "sidtype" || commands[3][3] != "unrestricted" {
		t.Fatalf("routing service SID type is incompatible with native child processes: %#v", commands[3])
	}
}

func TestWindowsACLCommandsGrantOnlyTheServiceSID(t *testing.T) {
	commands := WindowsACLCommands("S-1-5-80-1", `C:\Program Files\TunnelBoard\RoutingService`)
	if len(commands) != 1 {
		t.Fatalf("unexpected ACL commands: %#v", commands)
	}
	for index, command := range commands {
		if command[0] != `C:\Windows\System32\icacls.exe` || command[2] != "/grant:r" || !strings.HasPrefix(command[3], "*S-1-5-80-1:") {
			t.Fatalf("unsafe ACL command: %#v", command)
		}
		if index == 0 && !strings.HasSuffix(command[3], "RX") {
			t.Fatalf("executable directory is writable: %#v", command)
		}
	}
	start := WindowsStartCommand()
	if start[0] != `C:\Windows\System32\sc.exe` || start[1] != "start" || start[2] != WindowsService {
		t.Fatalf("unexpected start command: %#v", start)
	}
}

func TestWindowsUpdateConfiguresExistingService(t *testing.T) {
	commands := WindowsRegistrationCommands(`C:\Program Files\TunnelBoard\RoutingService\tunnelboard-routing-service.exe`, "S-1-5-21-1", true)
	if commands[0][1] != "config" {
		t.Fatalf("update operation = %q", commands[0][1])
	}
}

func TestWindowsToolsFollowTheSystemDirectory(t *testing.T) {
	previous := WindowsSystemDirectory
	t.Cleanup(func() { WindowsSystemDirectory = previous })
	WindowsSystemDirectory = `D:\Windows\System32\`
	if got := WindowsStartCommand()[0]; got != `D:\Windows\System32\sc.exe` {
		t.Fatalf("unexpected tool path: %s", got)
	}
	for _, command := range append(WindowsRegistrationCommands(`D:\Program Files\TunnelBoard\RoutingService\tunnelboard-routing-service.exe`, "S-1-5-21-1", false), WindowsACLCommands("S-1-5-80-1", `D:\Program Files\TunnelBoard\RoutingService`)...) {
		if !strings.HasPrefix(command[0], `D:\Windows\System32\`) {
			t.Fatalf("a tool ignores the system directory: %#v", command)
		}
	}
}

func TestPodmanSocketIsReachableOnlyByItsOwner(t *testing.T) {
	result := string(PodmanSocketUnit("1000"))
	for _, expected := range []string{
		"ListenStream=/run/tunnelboard-podman/podman.sock\n",
		"SocketUser=1000\n",
		"SocketMode=0600\n",
		"DirectoryMode=0711\n",
		"WantedBy=sockets.target\n",
	} {
		if !strings.Contains(result, expected) {
			t.Fatalf("socket unit is missing %q", expected)
		}
	}
	if strings.Contains(result, "SocketGroup=") {
		t.Fatal("the socket is shared with a group")
	}
	if owner := PodmanSocketOwner([]byte(result)); owner != "1000" {
		t.Fatalf("owner read back as %q", owner)
	}
	if owner := PodmanSocketOwner([]byte("[Socket]\n")); owner != "" {
		t.Fatalf("a unit without an owner read back as %q", owner)
	}
}

func TestPodmanServiceKeepsContainersWhenItExits(t *testing.T) {
	result := string(PodmanServiceUnit("/usr/bin/podman"))
	for _, expected := range []string{
		"Requires=tunnelboard-podman.socket\n",
		"KillMode=process\n",
		"ExecStart=/usr/bin/podman system service\n",
	} {
		if !strings.Contains(result, expected) {
			t.Fatalf("service unit is missing %q", expected)
		}
	}
}
