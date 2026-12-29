// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
)

// WindowsSystemDirectory is where the Windows tools the installer runs live.
// The Windows platform replaces it with the directory the system reports, so a
// system installed outside C:\Windows still finds sc.exe and icacls.exe.
var WindowsSystemDirectory = `C:\Windows\System32`

// WindowsTool returns the absolute path of one Windows system tool.
func WindowsTool(name string) string {
	return strings.TrimRight(WindowsSystemDirectory, `\`) + `\` + name
}

const (
	MacOSLabel     = "app.tunnelboard.routing-service"
	LinuxUnit      = "tunnelboard-routing.service"
	WindowsService = "TunnelBoardRoutingService"
	// The rootful Podman API an operator may set up for their own account. It has
	// its own directory because systemd removes the routing service's when that
	// service stops.
	LinuxPodmanSocket     = "tunnelboard-podman.socket"
	LinuxPodmanService    = "tunnelboard-podman.service"
	LinuxPodmanSocketPath = "/run/tunnelboard-podman/podman.sock"
)

func LaunchDaemon(executable, owner string) []byte {
	values := []string{executable, "service", "--owner", owner}
	var arguments strings.Builder
	for _, value := range values {
		arguments.WriteString("    <string>")
		_ = xml.EscapeText(&arguments, []byte(value))
		arguments.WriteString("</string>\n")
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>KeepAlive</key><true/>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>ExitTimeOut</key><integer>30</integer>
  <key>AbandonProcessGroup</key><false/>
  <key>StandardOutPath</key><string>/Library/Logs/TunnelBoard/routing-service.log</string>
  <key>StandardErrorPath</key><string>/Library/Logs/TunnelBoard/routing-service.log</string>
</dict>
</plist>
`, MacOSLabel, arguments.String()))
}

func SystemdUnit(executable, owner string) []byte {
	return []byte(fmt.Sprintf(`[Unit]
Description=TunnelBoard Routing Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s service --owner %s
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
KillMode=control-group
SendSIGKILL=yes
RuntimeDirectory=tunnelboard
StandardOutput=append:/var/log/tunnelboard/routing-service.log
StandardError=append:/var/log/tunnelboard/routing-service.log
RuntimeDirectoryMode=0711
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_CHOWN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_CHOWN
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
ReadWritePaths=/var/lib/tunnelboard/routing-service /var/log/tunnelboard /run/tunnelboard
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
`, executable, owner))
}

// PodmanSocketUnit is the socket only the owner can open. Whoever can open it
// controls containers as root, so nobody else may: not a group, not other users.
// The directory is traversable because the owner is not root.
func PodmanSocketUnit(owner string) []byte {
	return []byte(fmt.Sprintf(`[Unit]
Description=TunnelBoard rootful Podman API socket

[Socket]
ListenStream=%s
SocketUser=%s
SocketMode=0600
DirectoryMode=0711
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`, LinuxPodmanSocketPath, owner))
}

// PodmanSocketOwner reads the owner back from a rendered socket unit.
func PodmanSocketOwner(unit []byte) string {
	for _, line := range strings.Split(string(unit), "\n") {
		if owner, found := strings.CutPrefix(strings.TrimSpace(line), "SocketUser="); found {
			return owner
		}
	}
	return ""
}

// PodmanServiceUnit serves the API from the socket above. KillMode=process keeps
// the containers running when the idle service exits, as Podman's own unit does.
func PodmanServiceUnit(podman string) []byte {
	return []byte(fmt.Sprintf(`[Unit]
Description=TunnelBoard rootful Podman API service
Requires=%s
After=%s
StartLimitIntervalSec=0

[Service]
Type=exec
Delegate=true
KillMode=process
ExecStart=%s system service
`, LinuxPodmanSocket, LinuxPodmanSocket, podman))
}

func WindowsRegistrationCommands(executable, owner string, installed bool) [][]string {
	binaryPath := fmt.Sprintf(`"%s" service --owner %s`, filepath.Clean(executable), owner)
	operation := "create"
	if installed {
		operation = "config"
	}
	return [][]string{
		{WindowsTool("sc.exe"), operation, WindowsService, "type=", "own", "start=", "auto", "obj=", "LocalSystem", "binPath=", binaryPath, "DisplayName=", "TunnelBoard Routing Service"},
		{WindowsTool("sc.exe"), "description", WindowsService, "TunnelBoard privileged supervisor for the bundled sing-box process"},
		{WindowsTool("sc.exe"), "failure", WindowsService, "reset=", "86400", "actions=", "restart/5000/restart/15000/\"\"/0"},
		{WindowsTool("sc.exe"), "sidtype", WindowsService, "unrestricted"},
	}
}

// WindowsACLCommands grants the service SID read and execute on its program
// directory, which inherits the administrator-only Program Files security. The
// state and log directories under ProgramData receive a protected DACL from
// state.ProtectDirectory instead, because icacls /grant:r only adds an entry
// beside the inherited ones that let every user read and create files.
func WindowsACLCommands(serviceSID, executableDirectory string) [][]string {
	principal := "*" + serviceSID
	return [][]string{
		{WindowsTool("icacls.exe"), executableDirectory, "/grant:r", principal + ":(OI)(CI)RX"},
	}
}

func WindowsStartCommand() []string {
	return []string{WindowsTool("sc.exe"), "start", WindowsService}
}

func RenderedCommands(commands [][]string) string {
	var buffer bytes.Buffer
	for _, command := range commands {
		buffer.WriteString(strings.Join(command, "\x00"))
		buffer.WriteByte('\n')
	}
	return buffer.String()
}
