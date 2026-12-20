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

const (
	MacOSLabel     = "app.tunnelboard.routing-service"
	LinuxUnit      = "tunnelboard-routing.service"
	WindowsService = "TunnelBoardRoutingService"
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

func WindowsRegistrationCommands(executable, owner string, installed bool) [][]string {
	binaryPath := fmt.Sprintf(`"%s" service --owner %s`, filepath.Clean(executable), owner)
	operation := "create"
	if installed {
		operation = "config"
	}
	return [][]string{
		{`C:\Windows\System32\sc.exe`, operation, WindowsService, "type=", "own", "start=", "auto", "obj=", "LocalSystem", "binPath=", binaryPath, "DisplayName=", "TunnelBoard Routing Service"},
		{`C:\Windows\System32\sc.exe`, "description", WindowsService, "TunnelBoard privileged supervisor for the bundled sing-box process"},
		{`C:\Windows\System32\sc.exe`, "failure", WindowsService, "reset=", "86400", "actions=", "restart/5000/restart/15000/\"\"/0"},
		{`C:\Windows\System32\sc.exe`, "sidtype", WindowsService, "unrestricted"},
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
		{`C:\Windows\System32\icacls.exe`, executableDirectory, "/grant:r", principal + ":(OI)(CI)RX"},
	}
}

func WindowsStartCommand() []string {
	return []string{`C:\Windows\System32\sc.exe`, "start", WindowsService}
}

func RenderedCommands(commands [][]string) string {
	var buffer bytes.Buffer
	for _, command := range commands {
		buffer.WriteString(strings.Join(command, "\x00"))
		buffer.WriteByte('\n')
	}
	return buffer.String()
}
