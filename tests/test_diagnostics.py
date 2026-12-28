# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.containers import ContainerService
from tunnelboard.diagnostics import ContainerDiagnosticService, spawn_terminal
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import record_store
from tunnelboard.runtime import RuntimeAdapter


DRIVER_ID = "sha256:" + "a" * 64
DIAGNOSTICS_ID = "sha256:" + "d" * 64
BASE_ID = "sha256:" + "b" * 64


class FakeRuntime:
    """The runtime commands a diagnostics run issues, answered in memory."""

    def __init__(self):
        self.running = True
        self.driver_image = DRIVER_ID
        self.diagnostics_image = DIAGNOSTICS_ID
        self.listed = ""
        self.commands = []

    def __call__(self, arguments):
        command = list(arguments)
        self.commands.append(command)
        if command[1] == "inspect":
            if not self.running:
                return subprocess.CompletedProcess(command, 1, "", "No such object")
            document = {
                "state": {"Running": True, "Status": "running"},
                "image": self.driver_image,
                "labels": {"com.docker.compose.project": command[-1]},
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(document), "")
        if command[1:3] == ["image", "inspect"]:
            if self.diagnostics_image is None:
                return subprocess.CompletedProcess(command, 1, "", "No such image")
            return subprocess.CompletedProcess(command, 0, self.diagnostics_image + "\n", "")
        if command[1] == "ps":
            return subprocess.CompletedProcess(command, 0, self.listed, "")
        return subprocess.CompletedProcess(command, 0, "", "")

    def removals(self):
        return [command for command in self.commands if command[1] == "rm"]


class DiagnosticServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runtime = RuntimeAdapter("docker", "docker", "test")
        self.fake = FakeRuntime()
        self.containers = ContainerService(
            runner=self.fake,
            runtime_resolver=lambda _preference: self.runtime,
            release_image_ids={"openvpn": DRIVER_ID, "diagnostics": DIAGNOSTICS_ID},
        )
        self.settings = SimpleNamespace(
            container_runtime="auto", source=self.root / "clients.json"
        )
        self.client = SimpleNamespace(name="alpha", driver="openvpn")
        self.commands = []

    def service_with(self, result):
        def run(arguments, timeout):
            self.commands.append((list(arguments), timeout))
            return result

        return ContainerDiagnosticService(self.containers, binary_runner=run)

    def assert_isolated_run(self, arguments, tool):
        """Every diagnostics run has the same fixed, isolated shape."""
        name = arguments[arguments.index("--name") + 1]
        self.assertRegex(name, r"^tunnelboard-diag-alpha-[0-9a-f]{8}$")
        self.assertEqual(
            arguments[: arguments.index("--name")],
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "container:tunnelboard-alpha",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "NET_RAW",
                "--read-only",
                "--security-opt",
                "no-new-privileges",
                "--tmpfs",
                "/tmp",
                "--label",
                "app.tunnelboard.diagnostics=alpha",
            ],
        )
        # Run by the verified content ID, never by a tag that could be replaced.
        self.assertEqual(arguments[arguments.index("--name") + 2], DIAGNOSTICS_ID)
        self.assertEqual(arguments[arguments.index("--name") + 3:], tool)
        for forbidden in ("NET_ADMIN", "--publish", "-p", "--volume", "-v", "--privileged"):
            self.assertNotIn(forbidden, arguments)
        self.assertFalse(any("exec" == item for item in arguments))
        return name

    def test_ping_runs_in_a_diagnostics_container_beside_the_driver(self):
        service = self.service_with(subprocess.CompletedProcess([], 0, b"reply\n", b""))
        result = service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(result.output, "reply\n")
        name = self.assert_isolated_run(
            self.commands[0][0], ["ping", "-c", "4", "-W", "3", "10.0.0.1"]
        )
        # Removed by name once the tool ends, whatever `--rm` already did.
        self.assertEqual(self.fake.removals(), [["docker", "rm", "--force", name]])

    def test_a_tool_that_times_out_still_has_its_container_removed(self):
        service = self.service_with(
            subprocess.CompletedProcess([], 124, b"", b"Diagnostic timed out")
        )
        result = service.run(self.settings, self.client, "traceroute", "10.0.0.1")
        self.assertEqual(result.exit_code, 124)
        name = self.commands[0][0][self.commands[0][0].index("--name") + 1]
        self.assertEqual(self.fake.removals(), [["docker", "rm", "--force", name]])

    def test_a_runner_failure_still_removes_the_container(self):
        def run(_arguments, _timeout):
            raise OSError("runtime client vanished")

        service = ContainerDiagnosticService(self.containers, binary_runner=run)
        with self.assertRaises(OSError):
            service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(len(self.fake.removals()), 1)

    def test_the_generated_resolver_is_the_only_host_path_and_is_read_only(self):
        resolver = self.root / "generated" / "clients" / "alpha" / "resolv.conf"
        resolver.parent.mkdir(parents=True)
        resolver.write_text("nameserver 192.0.2.53\n", encoding="utf-8")
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        service.run(self.settings, self.client, "ping", "10.0.0.1")
        arguments = self.commands[0][0]
        mounts = [
            arguments[index + 1]
            for index, item in enumerate(arguments)
            if item == "--mount"
        ]
        self.assertEqual(
            mounts,
            [
                f"type=bind,source={resolver.resolve()},"
                "target=/etc/resolv.conf,readonly"
            ],
        )

    def test_a_resolver_symlink_is_not_mounted(self):
        target = self.root / "elsewhere"
        target.write_text("nameserver 192.0.2.53\n", encoding="utf-8")
        resolver = self.root / "generated" / "clients" / "alpha" / "resolv.conf"
        resolver.parent.mkdir(parents=True)
        resolver.symlink_to(target)
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertNotIn("--mount", self.commands[0][0])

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
        self.assertEqual(self.commands[0][0][-1], "http://example.com/")
        self.assertEqual(len(self.fake.removals()), 1)

    def test_traceroute_sends_one_probe_per_hop_to_fit_its_timeout(self):
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        service.run(self.settings, self.client, "traceroute", "10.0.0.1")
        command = self.commands[0][0]
        index = command.index("traceroute")
        self.assertEqual(command[index:index + 9], [
            "traceroute", "-n", "-q", "1", "-m", "20", "-w", "2", "10.0.0.1",
        ])

    def test_an_oversized_curl_body_is_cut_and_reported(self):
        from tunnelboard.diagnostics import MAX_CURL_BODY

        service = self.service_with(
            subprocess.CompletedProcess(
                [], 0, b"\x00" * (MAX_CURL_BODY + 1),
                b"__TUNNELBOARD_CURL_METADATA__200\tapplication/octet-stream",
            )
        )
        result = service.run(self.settings, self.client, "curl", "https://example.com/big.bin")

        self.assertEqual(result.body_bytes, MAX_CURL_BODY)
        self.assertTrue(result.body_truncated)
        self.assertIn("size limit", result.output)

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
        self.fake.running = False
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaisesRegex(TunnelBoardError, "only while the container is running"):
            service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(self.commands, [])

    def test_diagnostics_refuse_a_container_that_is_not_ours(self):
        self.fake.driver_image = "sha256:" + "e" * 64
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaises(TunnelBoardError):
            service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(self.commands, [])

    def test_a_missing_diagnostics_image_asks_for_a_restart(self):
        self.fake.diagnostics_image = None
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaises(TunnelBoardError) as raised:
            service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(
            raised.exception.operator_message.code,
            "error.diagnostics_image_unavailable",
        )
        self.assertEqual(self.commands, [])
        # Nothing is built, imported or pulled on demand from the dialog.
        flattened = [item for command in self.fake.commands for item in command]
        for forbidden in ("build", "load", "pull"):
            self.assertNotIn(forbidden, flattened)

    def test_a_replaced_diagnostics_image_is_refused(self):
        self.fake.diagnostics_image = "sha256:" + "f" * 64
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaisesRegex(TunnelBoardError, "restart the connection"):
            service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(self.commands, [])

    def test_a_checkout_trusts_only_the_recorded_diagnostics_build_on_its_base(self):
        containers = ContainerService(
            runner=self.fake,
            runtime_resolver=lambda _preference: self.runtime,
        )
        store = record_store(self.root)
        store.record("openvpn", DRIVER_ID, base_layers=BASE_ID)
        store.record("base", BASE_ID, layers=BASE_ID)
        store.record("diagnostics", DIAGNOSTICS_ID, base_layers=BASE_ID)
        self.assertEqual(
            containers.diagnostics_image_id(self.settings, self.runtime), DIAGNOSTICS_ID
        )
        # A newer base makes the recorded diagnostics build stale.
        store.record("base", "sha256:" + "c" * 64, layers="sha256:" + "c" * 64)
        with self.assertRaisesRegex(TunnelBoardError, "restart the connection"):
            containers.diagnostics_image_id(self.settings, self.runtime)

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

    def test_shell_runs_bash_in_an_interactive_diagnostics_container(self):
        spawned = []

        class Terminal:
            def __init__(self, arguments):
                self.arguments = list(arguments)
                self.closed = 0

            def read(self, size=4096):
                return b""

            def write(self, data):
                pass

            def resize(self, rows, columns):
                pass

            def close(self):
                self.closed += 1

        def terminal_factory(arguments, rows, columns):
            terminal = Terminal(arguments)
            spawned.append((terminal, rows, columns))
            return terminal

        service = ContainerDiagnosticService(
            self.containers,
            terminal_factory=terminal_factory,
        )
        terminal = service.open_shell(
            self.settings, self.client, rows=31, columns=97
        )
        inner, rows, columns = spawned[0]
        self.assertEqual((rows, columns), (31, 97))
        arguments = inner.arguments
        self.assertEqual(arguments[:4], ["docker", "run", "--rm", "-it"])
        interactive = [arguments[0], arguments[1], arguments[2], *arguments[4:]]
        name = self.assert_isolated_run(
            interactive,
            [
                "/usr/bin/env",
                "TERM=xterm-256color",
                "COLORTERM=truecolor",
                "/bin/bash",
                "-l",
            ],
        )
        self.assertEqual(self.fake.removals(), [])
        terminal.close()
        terminal.close()
        # Closing the attached client does not stop the container; removing it does.
        self.assertEqual(inner.closed, 1)
        self.assertEqual(self.fake.removals(), [["docker", "rm", "--force", name]])

    def test_a_terminal_that_cannot_start_leaves_no_container(self):
        def terminal_factory(_arguments, _rows, _columns):
            raise OSError("no pty")

        service = ContainerDiagnosticService(
            self.containers, terminal_factory=terminal_factory
        )
        with self.assertRaises(OSError):
            service.open_shell(self.settings, self.client)
        self.assertEqual(len(self.fake.removals()), 1)


class DiagnosticCleanupTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.runtime = RuntimeAdapter("docker", "docker", "test")
        self.fake = FakeRuntime()
        self.containers = ContainerService(
            runner=self.fake,
            runtime_resolver=lambda _preference: self.runtime,
            profile_preparer=lambda _settings, _client: [],
        )
        self.settings = SimpleNamespace(
            container_runtime="auto",
            source=Path(self.temporary.name) / "clients.json",
        )
        self.client = SimpleNamespace(name="alpha", driver="openvpn", socks_port=1080)

    def test_leftovers_are_found_by_label_and_removed_by_prefix(self):
        self.fake.listed = (
            "tunnelboard-diag-alpha-0123abcd\nsomething-else\n"
            "tunnelboard-diag-alpha-89abcdef\n"
        )
        removed = self.containers.remove_diagnostic_containers(self.settings, self.client)
        self.assertEqual(
            removed, ("tunnelboard-diag-alpha-0123abcd", "tunnelboard-diag-alpha-89abcdef")
        )
        self.assertIn(
            [
                "docker",
                "ps",
                "--all",
                "--filter",
                "label=app.tunnelboard.diagnostics=alpha",
                "--format",
                "{{.Names}}",
            ],
            self.fake.commands,
        )
        self.assertEqual(
            self.fake.removals(),
            [
                [
                    "docker",
                    "rm",
                    "--force",
                    "tunnelboard-diag-alpha-0123abcd",
                    "tunnelboard-diag-alpha-89abcdef",
                ]
            ],
        )

    def test_startup_cleanup_covers_every_client(self):
        self.fake.listed = "tunnelboard-diag-alpha-0123abcd\ntunnelboard-diag-beta-01234567\n"
        removed = self.containers.remove_diagnostic_containers(self.settings)
        self.assertEqual(len(removed), 2)
        self.assertIn("label=app.tunnelboard.diagnostics", self.fake.commands[0])

    def test_nothing_listed_removes_nothing(self):
        self.assertEqual(
            self.containers.remove_diagnostic_containers(self.settings, self.client), ()
        )
        self.assertEqual(self.fake.removals(), [])

    def test_a_failed_listing_does_not_fail_the_caller(self):
        def failing(arguments):
            return subprocess.CompletedProcess(list(arguments), 1, "", "daemon down")

        containers = ContainerService(
            runner=failing, runtime_resolver=lambda _preference: self.runtime
        )
        self.assertEqual(containers.remove_diagnostic_containers(self.settings), ())

    def test_stopping_a_driver_removes_its_diagnostics_containers_first(self):
        self.fake.listed = "tunnelboard-diag-alpha-0123abcd\n"
        with patch.object(self.containers, "_compose_action") as compose:
            compose.side_effect = lambda *_arguments: self.fake.commands.append(["compose"])
            self.containers.stop(self.settings, self.client)
        kinds = [command[1] if command != ["compose"] else "compose" for command in self.fake.commands]
        # What follows is the check that the driver really stopped.
        self.assertEqual(kinds[:3], ["ps", "rm", "compose"])

    def test_stopping_by_name_removes_diagnostics_containers_first(self):
        self.fake.listed = "tunnelboard-diag-alpha-0123abcd\n"
        self.containers.stop_named_many(self.settings, (self.client,))
        kinds = [command[1] for command in self.fake.commands]
        self.assertEqual(kinds, ["ps", "rm", "stop"])

    def test_a_name_outside_the_prefix_is_never_removed_by_name(self):
        self.containers.remove_diagnostic_container(self.settings, "tunnelboard-alpha")
        self.assertEqual(self.fake.commands, [])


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


class BoundedBinaryRunnerTestCase(unittest.TestCase):
    def test_captured_output_is_bounded_while_the_tool_runs(self):
        from tunnelboard.diagnostics import run_binary

        result = run_binary(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 300000)"],
            10,
            max_output=1000,
        )

        self.assertEqual(len(result.stdout), 1001)

    def test_a_timeout_keeps_partial_output(self):
        from tunnelboard.diagnostics import run_binary

        result = run_binary(
            [sys.executable, "-c", "import sys, time; print('hop 1', flush=True); time.sleep(5)"],
            0.5,
        )

        self.assertEqual(result.returncode, 124)
        self.assertIn(b"hop 1", result.stdout)
