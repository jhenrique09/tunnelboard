# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import subprocess
import sys
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.diagnostics import ContainerDiagnosticService, spawn_terminal
from tunnelboard.errors import TunnelBoardError
from tunnelboard.runtime import RuntimeAdapter


class FakeContainers:
    def __init__(self):
        self.running = True
        self.runtime = RuntimeAdapter("docker", "docker", "test")

    def runtime_resolver(self, _preference):
        return self.runtime

    def is_running(self, _settings, _client):
        return self.running

    def identify(self, _settings, _client, _runtime):
        return SimpleNamespace(ours=True, reason=None)


class DiagnosticServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.containers = FakeContainers()
        self.settings = SimpleNamespace(container_runtime="auto")
        self.client = SimpleNamespace(name="alpha")
        self.commands = []

    def service_with(self, result):
        def run(arguments, timeout):
            self.commands.append((list(arguments), timeout))
            return result

        return ContainerDiagnosticService(self.containers, binary_runner=run)

    def test_ping_uses_a_fixed_bounded_command(self):
        service = self.service_with(subprocess.CompletedProcess([], 0, b"reply\n", b""))
        result = service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(result.output, "reply\n")
        self.assertEqual(
            self.commands[0][0],
            ["docker", "exec", "tunnelboard-alpha", "ping", "-c", "4", "-W", "3", "10.0.0.1"],
        )

    def test_curl_truncates_text_and_always_shows_received_headers(self):
        stderr = (
            b"> GET / HTTP/1.1\n< HTTP/1.1 200 OK\n< Content-Type: text/plain\n"
            b"__TUNNELBOARD_CURL_METADATA__200\ttext/plain"
        )
        service = self.service_with(
            subprocess.CompletedProcess([], 0, b"a" * 1200, stderr)
        )
        result = service.run(
            self.settings, self.client, "curl", "http://example.com/"
        )
        self.assertEqual(len(result.body or ""), 1000)
        self.assertTrue(result.body_truncated)
        self.assertIn("HTTP/1.1 200", result.output)
        self.assertEqual(result.status_code, 200)

    def test_curl_returns_non_text_bytes_for_explicit_download(self):
        service = self.service_with(
            subprocess.CompletedProcess(
                [], 0, b"\x00\x01", b"__TUNNELBOARD_CURL_METADATA__200\tapplication/octet-stream"
            )
        )
        result = service.run(
            self.settings, self.client, "curl", "https://example.com/file.bin"
        )
        self.assertIsNone(result.body)
        self.assertEqual(base64.b64decode(result.download_base64 or ""), b"\x00\x01")
        self.assertEqual(result.download_name, "file.bin")

    def test_diagnostics_refuse_a_stopped_container(self):
        self.containers.running = False
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaisesRegex(TunnelBoardError, "only while the container is running"):
            service.run(self.settings, self.client, "ping", "10.0.0.1")

    def test_targets_cannot_become_additional_command_arguments(self):
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaisesRegex(TunnelBoardError, "unsupported characters"):
            service.run(self.settings, self.client, "ping", "10.0.0.1 --help")

    def test_dns_failure_replaces_repeated_tool_noise(self):
        service = self.service_with(
            subprocess.CompletedProcess(
                [],
                2,
                b"example.internal: Temporary failure in name resolution\n",
                b'Cannot handle "host" cmdline arg `example.internal\'\n',
            )
        )
        result = service.run(
            self.settings, self.client, "traceroute", "example.internal"
        )
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(
            result.output,
            "DNS resolution failed inside the container for example.internal. "
            "Check the VPN-provided DNS servers and /etc/resolv.conf.\n",
        )

    def test_shell_uses_an_interactive_tty_and_fixed_bash_command(self):
        spawned = []

        def terminal_factory(arguments, rows, columns):
            terminal = SimpleNamespace(arguments=list(arguments))
            spawned.append((terminal, rows, columns))
            return terminal

        service = ContainerDiagnosticService(
            self.containers,
            terminal_factory=terminal_factory,
        )
        terminal = service.open_shell(
            self.settings, self.client, rows=31, columns=97
        )
        self.assertIs(terminal, spawned[0][0])
        self.assertEqual(spawned[0][1:], (31, 97))
        self.assertEqual(
            terminal.arguments,
            [
                "docker",
                "exec",
                "-it",
                "tunnelboard-alpha",
                "/usr/bin/env",
                "TERM=xterm-256color",
                "COLORTERM=truecolor",
                "/bin/bash",
                "-l",
            ],
        )

    def test_terminal_spawn_is_not_intercepted_as_a_debugger_child_process(self):
        events = []

        @contextmanager
        def skip_subprocess_arg_patch():
            events.append("suspend")
            try:
                yield
            finally:
                events.append("resume")

        terminal = object()
        debugger = SimpleNamespace(
            skip_subprocess_arg_patch=skip_subprocess_arg_patch
        )
        with (
            patch.dict(sys.modules, {"pydevd": debugger}),
            patch("tunnelboard.diagnostics.os.name", "posix"),
            patch(
                "tunnelboard.diagnostics.PosixTerminalProcess",
                side_effect=lambda *_arguments: events.append("spawn") or terminal,
            ),
        ):
            result = spawn_terminal(["docker", "exec"], 24, 80)

        self.assertIs(result, terminal)
        self.assertEqual(events, ["suspend", "spawn", "resume"])


if __name__ == "__main__":
    unittest.main()
