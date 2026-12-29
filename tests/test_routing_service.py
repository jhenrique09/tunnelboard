# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import ctypes
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.core import build_sing_box_config, load_settings
from tunnelboard.errors import ServiceSetupError, TunnelBoardError
from tunnelboard.routing_service import (
    MACOS_INSTALL_SCRIPT,
    RoutingServiceClient,
    RoutingServiceTimeoutError,
    _WindowsPipeConnection,
    _install_sources,
    _macos_signing_requirement,
    _open_windows_pipe,
    _posix_trusted_origin,
    _stage_file,
    _windows_owner_identity,
    _windows_trusted_chain,
    enable_rootful_podman,
    install_routing_service,
    installation_marker_path,
    service_endpoint,
    service_target,
    verify_resources,
)


@unittest.skipUnless(shutil.which("go"), "Go is required for generator/service conformance")
class ServiceVersionTestCase(unittest.TestCase):
    def test_the_go_service_reports_the_versions_the_host_expects(self):
        # The installer refuses staged resources whose catalogue version differs
        # from the one compiled into the service, so the two must move together.
        from tunnelboard import routing_service

        source = (
            Path(__file__).resolve().parent.parent
            / "routing-service/internal/buildinfo/buildinfo.go"
        ).read_text(encoding="utf-8")
        self.assertIn(f'const ServiceVersion = "{routing_service.SERVICE_VERSION}"', source)
        self.assertRegex(
            source,
            rf"ProtocolVersion\s*=\s*{routing_service.SERVICE_PROTOCOL_VERSION}\b",
        )


class GeneratedRoutingConfigurationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.binary = cls.root / ("routing-service.exe" if os.name == "nt" else "routing-service")
        repository = Path(__file__).resolve().parent.parent
        subprocess.run(
            ["go", "build", "-o", str(cls.binary), "./cmd/tunnelboard-routing-service"],
            cwd=repository / "routing-service", check=True, capture_output=True, timeout=120,
        )
        configuration = json.loads((repository / "clients.example.json").read_text())
        configuration["clients"] = [{
            "name": "customer-a", "index": 1, "driver": "openvpn",
            "config": "customer-a.ovpn",
            "routes": [
                {"type": "domain", "value": "internal.example.org"},
                {"type": "network", "value": "10.20.0.0/16"},
            ],
            "internal_dns": "10.20.0.53", "test_hosts": [], "databases": [],
        }]
        source = cls.root / "clients.json"
        source.write_text(json.dumps(configuration), encoding="utf-8")
        cls.settings = load_settings(source)

    def test_generated_configurations_pass_the_native_validator(self):
        for system in ("Darwin", "Linux", "Windows"):
            with self.subTest(system=system):
                document = build_sing_box_config(self.settings, system=system)
                result = subprocess.run(
                    [str(self.binary), "validate"], input=json.dumps(document),
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(json.loads(result.stdout)["valid"])

    def validate(self, document):
        return subprocess.run(
            [str(self.binary), "validate"], input=json.dumps(document),
            capture_output=True, text=True, timeout=10,
        )

    def test_generated_transport_exclusions_pass_the_native_validator(self):
        for system in ("Darwin", "Linux", "Windows"):
            with self.subTest(system=system):
                document = build_sing_box_config(
                    self.settings,
                    system=system,
                    transport_exclusions=("203.0.113.10", "2001:db8::10"),
                )
                result = self.validate(document)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_validator_independently_rejects_routed_exclusions(self):
        document = build_sing_box_config(
            self.settings, system="Darwin", transport_exclusions=("203.0.113.10",)
        )
        for value in (["10.20.0.9/32"], ["203.0.113.0/24"], ["198.18.0.1/32"]):
            with self.subTest(value=value):
                document["inbounds"][0]["route_exclude_address"] = value
                self.assertNotEqual(self.validate(document).returncode, 0)


class RoutingServiceClientTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.settings = SimpleNamespace(
            source=self.root / "clients.json",
            sing_box_version="1.14.10",
            install_path=self.root / "config.json",
        )
        self.settings.source.write_text("{}", encoding="utf-8")
        self.paths = ApplicationPaths(
            RuntimeEnvironment.CHECKOUT, self.root, self.root
        )

    def tearDown(self):
        self.temporary.cleanup()

    def write_resources(self):
        directory = self.paths.routing_service.parent
        directory.mkdir(parents=True)
        self.paths.routing_service.write_bytes(b"routing-service")
        self.paths.routing_service.chmod(0o500)
        self.paths.bundled_sing_box.write_bytes(b"sing-box")
        self.paths.bundled_sing_box.chmod(0o500)
        catalogue = {
            "schema_version": 1,
            "service_protocol_version": 1,
            "target": "darwin/arm64",
            "routing_service": {
                "name": "TunnelBoard Routing Service",
                "filename": "tunnelboard-routing-service",
                "version": "25",
                "target": "darwin/arm64",
                "size": self.paths.routing_service.stat().st_size,
                "sha256": hashlib.sha256(
                    self.paths.routing_service.read_bytes()
                ).hexdigest(),
            },
            "sing_box": {
                "name": "sing-box",
                "filename": "sing-box",
                "version": "1.14.10",
                "target": "darwin/arm64",
                "size": self.paths.bundled_sing_box.stat().st_size,
                "sha256": hashlib.sha256(
                    self.paths.bundled_sing_box.read_bytes()
                ).hexdigest(),
            },
        }
        self.paths.routing_service_catalogue.write_text(
            json.dumps(catalogue), encoding="utf-8"
        )
        return catalogue

    def test_endpoints_use_only_final_platform_identities(self):
        self.assertEqual(
            service_endpoint(system="Darwin"),
            "/var/run/tunnelboard-routing-service.sock",
        )
        self.assertEqual(
            service_endpoint(system="Linux"),
            "/run/tunnelboard/routing-service.sock",
        )
        self.assertEqual(
            service_endpoint(system="Windows"),
            r"\\.\pipe\TunnelBoardRoutingService",
        )

    def test_previous_service_version_requires_replacement(self):
        self.write_resources()
        client = RoutingServiceClient(
            self.settings,
            system="Darwin",
            paths=self.paths,
        )

        with patch.object(
            client,
            "ping",
            return_value={
                "service_protocol_version": 1,
                "service_version": "14",
                "platform": "darwin",
            },
        ):
            self.assertFalse(client.available())

        with patch.object(
            client,
            "ping",
            return_value={
                "service_protocol_version": 1,
                "service_version": "25",
                "platform": "darwin",
            },
        ):
            self.assertTrue(client.available())

    def test_windows_client_uses_the_native_identifying_pipe_opener(self):
        expected = object()
        client = RoutingServiceClient(self.settings, system="Windows", timeout=3.5)

        with patch(
            "tunnelboard.routing_service._open_windows_pipe",
            return_value=expected,
        ) as opener:
            self.assertIs(client._connect(), expected)

        opener.assert_called_once_with(r"\\.\pipe\TunnelBoardRoutingService", 3.5)

    def silent_service(self, client, answers):
        """A service that takes each request and answers only from `answers`."""

        class Connection:
            def __init__(self, action_answer):
                self.answer = action_answer
                self.buffer = b""

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return None

            def sendall(self, message):
                action = json.loads(message[4:])["action"]
                answer = answers.get(action)
                if answer is not None:
                    body = json.dumps({"ok": True, "result": answer}).encode()
                    self.buffer = struct.pack("!I", len(body)) + body

            def recv(self, length):
                if not self.buffer:
                    raise TimeoutError("timed out")
                chunk, self.buffer = self.buffer[:length], self.buffer[length:]
                return chunk

        timeouts = []

        def connect(timeout=None):
            timeouts.append(timeout)
            return Connection(None)

        client._connect = connect
        return timeouts

    def test_a_slow_activation_is_confirmed_from_status_before_it_is_called_failed(self):
        from tunnelboard.routing_service import routing_service_config_sha256

        client = RoutingServiceClient(self.settings, system="Darwin")
        config = {"route": {"rules": []}}
        status = {
            "routing_state": "active",
            "config_sha256": routing_service_config_sha256(config),
        }
        timeouts = self.silent_service(client, {"status": status})

        self.assertEqual(client.apply(config), status)
        self.assertGreaterEqual(timeouts[0], 60)
        self.assertGreaterEqual(timeouts[1], 60)

        self.silent_service(
            client, {"status": {**status, "config_sha256": "0" * 64}}
        )
        with self.assertRaises(RoutingServiceTimeoutError):
            client.apply(config)

    def test_a_slow_stop_is_confirmed_from_status(self):
        client = RoutingServiceClient(self.settings, system="Darwin")
        stopped = {"routing_state": "inactive", "sing_box_state": "stopped"}
        timeouts = self.silent_service(client, {"status": stopped})
        self.assertEqual(client.stop(), stopped)
        self.assertGreaterEqual(timeouts[0], 60)

        self.silent_service(client, {"status": {**stopped, "sing_box_state": "running"}})
        with self.assertRaises(RoutingServiceTimeoutError):
            client.stop()

    def test_a_windows_pipe_read_is_cancelled_at_the_deadline(self):
        class Kernel32:
            def __init__(self):
                self.cancelled = threading.Event()

            def ReadFile(self, *_arguments):
                self.cancelled.wait(5)
                return False

            def CancelIoEx(self, handle, _overlapped):
                self.cancelled.set()
                return True

            def CloseHandle(self, _handle):
                return True

        kernel32 = Kernel32()
        started = time.monotonic()
        # The deadline must still be ahead when read() starts; a deadline that
        # has already passed raises before any I/O, with nothing to cancel.
        with _WindowsPipeConnection(42, kernel32, time.monotonic() + 0.5) as connection:
            with self.assertRaises(TimeoutError):
                connection.read(4)
        self.assertTrue(kernel32.cancelled.is_set())
        self.assertLess(time.monotonic() - started, 2)

    def test_windows_pipe_connection_uses_native_io_and_closes_the_handle(self):
        class Kernel32:
            def __init__(self):
                self.closed = []
                self.written = []
                self.response = b"pong"

            def WriteFile(self, _handle, buffer, length, written, _overlapped):
                self.written.append(ctypes.string_at(buffer, length))
                written._obj.value = length
                return True

            def ReadFile(self, _handle, buffer, length, received, _overlapped):
                payload = self.response[:length]
                ctypes.memmove(buffer, payload, len(payload))
                received._obj.value = len(payload)
                return True

            def CloseHandle(self, handle):
                self.closed.append(handle)
                return True

        kernel32 = Kernel32()
        with _WindowsPipeConnection(42, kernel32) as connection:
            self.assertEqual(connection.write(b"ping"), 4)
            connection.flush()
            self.assertEqual(connection.read(4), b"pong")

        self.assertEqual(kernel32.written, [b"ping"])
        self.assertEqual(kernel32.closed, [42])

    @unittest.skipUnless(os.name == "nt", "Windows named-pipe APIs are required")
    def test_windows_pipe_retries_the_brief_gap_between_server_instances(self):
        invalid_handle = ctypes.c_void_p(-1).value

        class NativeCall:
            def __init__(self, callback):
                self.callback = callback
                self.argtypes = None
                self.restype = None

            def __call__(self, *arguments):
                return self.callback(*arguments)

        class Kernel32:
            def __init__(self):
                self.create_attempts = 0
                self.CreateFileW = NativeCall(self.create_file)
                self.WaitNamedPipeW = NativeCall(lambda *_arguments: True)
                self.CloseHandle = NativeCall(lambda *_arguments: True)
                self.WriteFile = NativeCall(lambda *_arguments: True)
                self.ReadFile = NativeCall(lambda *_arguments: True)

            def create_file(self, *_arguments):
                self.create_attempts += 1
                if self.create_attempts == 1:
                    ctypes.set_last_error(2)
                    return invalid_handle
                return 42

        kernel32 = Kernel32()
        with (
            patch("tunnelboard.routing_service.ctypes.WinDLL", return_value=kernel32),
            patch("tunnelboard.routing_service.time.sleep") as pause,
        ):
            connection = _open_windows_pipe(
                r"\\.\pipe\TunnelBoardRoutingService", 1.0
            )

        self.assertEqual(connection.handle, 42)
        self.assertEqual(kernel32.create_attempts, 2)
        pause.assert_called_once()

    def test_service_targets_cover_every_packaged_desktop_architecture(self):
        cases = (
            ("Darwin", "arm64", "darwin/arm64"),
            ("Darwin", "aarch64", "darwin/arm64"),
            ("Darwin", "x86_64", "darwin/amd64"),
            ("Linux", "AMD64", "linux/amd64"),
            ("Linux", "arm64", "linux/arm64"),
            ("Linux", "aarch64", "linux/arm64"),
            ("Windows", "AMD64", "windows/amd64"),
            ("Windows", "ARM64", "windows/arm64"),
            ("Windows", "aarch64", "windows/arm64"),
        )
        for system, machine, expected in cases:
            with self.subTest(system=system, machine=machine):
                self.assertEqual(
                    service_target(system=system, machine=machine),
                    expected,
                )

        with self.assertRaisesRegex(TunnelBoardError, "unsupported"):
            service_target(system="Windows", machine="i686")

    @unittest.skipUnless(os.name == "nt", "Windows token APIs are required")
    def test_windows_owner_identity_uses_the_native_process_token(self):
        owner, session = _windows_owner_identity()

        self.assertRegex(owner, r"^S-1-5-(?:\d+-)+\d+$")
        self.assertGreaterEqual(session, 0)

    def test_staging_preserves_binary_executables(self):
        source = self.root / "source.exe"
        destination = self.root / "staged.exe"
        payload = b"MZ\r\n\x1a\n" + bytes(range(256)) * 32
        source.write_bytes(payload)

        try:
            _stage_file(source, destination, "test executable")
            self.assertEqual(destination.read_bytes(), payload)
        finally:
            if destination.exists():
                destination.chmod(0o700)

    def test_resource_verification_checks_target_size_and_hash(self):
        with patch("tunnelboard.app_paths.platform.system", return_value="Darwin"):
            self.write_resources()
            verified = verify_resources(self.paths, target="darwin/arm64")
            self.assertEqual(verified["sing_box"]["version"], "1.14.10")

            self.paths.bundled_sing_box.chmod(0o700)
            self.paths.bundled_sing_box.write_bytes(b"modified")
            with self.assertRaisesRegex(TunnelBoardError, "does not match"):
                verify_resources(self.paths, target="darwin/arm64")

    def test_resource_verification_rejects_a_symlink(self):
        with patch("tunnelboard.app_paths.platform.system", return_value="Darwin"):
            self.write_resources()
            service = self.paths.routing_service

            with (
                patch.object(
                    Path,
                    "is_symlink",
                    autospec=True,
                    side_effect=lambda candidate: candidate == service,
                ),
                self.assertRaisesRegex(TunnelBoardError, "does not match"),
            ):
                verify_resources(self.paths, target="darwin/arm64")

    def test_macos_bundle_uses_regular_resources_across_pyinstaller_roots(self):
        contents = self.root / "TunnelBoard.app/Contents"
        frameworks = contents / "Frameworks"
        resources = contents / "Resources/native/routing-service"
        resources.mkdir(parents=True)
        paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, frameworks, self.root / "data")

        with patch("tunnelboard.app_paths.platform.system", return_value="Darwin"):
            native = paths.routing_service.parent
            native.mkdir(parents=True)
            paths.routing_service.write_bytes(b"routing-service")
            paths.bundled_sing_box.write_bytes(b"sing-box")
            catalogue = {
                "schema_version": 1,
                "service_protocol_version": 1,
                "target": "darwin/arm64",
                "routing_service": {
                    "filename": "tunnelboard-routing-service",
                    "version": "25",
                    "target": "darwin/arm64",
                    "size": paths.routing_service.stat().st_size,
                    "sha256": hashlib.sha256(paths.routing_service.read_bytes()).hexdigest(),
                },
                "sing_box": {
                    "filename": "sing-box",
                    "version": "1.14.10",
                    "target": "darwin/arm64",
                    "size": paths.bundled_sing_box.stat().st_size,
                    "sha256": hashlib.sha256(paths.bundled_sing_box.read_bytes()).hexdigest(),
                },
            }
            paths.routing_service_catalogue.write_text(json.dumps(catalogue), encoding="utf-8")

            verified = verify_resources(paths, target="darwin/arm64")
            self.assertEqual(
                paths.routing_service_catalogue,
                resources / "routing-service.manifest.json",
            )

        self.assertEqual(paths.routing_service.parent, frameworks / "native/routing-service")
        self.assertEqual(verified["sing_box"]["version"], "1.14.10")

    def test_macos_install_stages_both_binaries_before_authorization(self):
        calls = []
        staged = {}

        class Client:
            checks = 0

            def __init__(self, *_args, **_kwargs):
                pass

            def available(self):
                self.checks += 1
                return self.checks > 1

        def runner(arguments):
            calls.append(list(arguments))
            staged["service"] = Path(arguments[3]).read_bytes()
            staged["sing_box"] = Path(arguments[4]).read_bytes()
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with (
            patch(
                "tunnelboard.app_paths.platform.system",
                return_value="Darwin",
            ),
            patch(
                "tunnelboard.routing_service.RoutingServiceClient", Client
            ),
            patch(
                "tunnelboard.routing_service.platform.system",
                return_value="Darwin",
            ),
            patch(
                "tunnelboard.routing_service.platform.machine",
                return_value="arm64",
            ),
            patch(
                "tunnelboard.routing_service._owner_identity",
                return_value=("501", 0),
            ),
        ):
            self.write_resources()
            client = install_routing_service(
                self.settings,
                paths=self.paths,
                runner=runner,
                system="Darwin",
                wait_timeout=0.2,
            )

        self.assertIsInstance(client, Client)
        self.assertEqual(calls[0][:2], ["/usr/bin/osascript", "-e"])
        self.assertEqual(staged["service"], b"routing-service")
        self.assertEqual(staged["sing_box"], b"sing-box")
        # The elevated command carries both payloads, the signing requirement
        # (which a checkout cannot supply) in place of the second copy of the
        # executable path it used to repeat, and the digests the desktop read
        # out of its own bundle.
        self.assertEqual(len(calls[0]), 12)
        self.assertEqual(
            calls[0][6:],
            [
                "501",
                "0",
                "install",
                "",
                hashlib.sha256(b"routing-service").hexdigest(),
                hashlib.sha256(b"sing-box").hexdigest(),
            ],
        )
        marker = json.loads(installation_marker_path(self.settings).read_text())
        self.assertEqual(marker["service_protocol_version"], 1)

    def test_trusted_origin_requires_root_ownership_along_the_whole_chain(self):
        self.assertTrue(_posix_trusted_origin(Path("/usr/bin/env")))

        staged = self.root / "tunnelboard-routing-service"
        staged.write_bytes(b"routing-service")
        self.assertFalse(_posix_trusted_origin(staged))

        # A root-owned leaf below an operator-owned ancestor is still reachable:
        # the ancestor can be used to unlink it and put another file in place.
        metadata = os.stat_result(
            (0o100500, 0, 0, 1, 0, 0, 7, 0, 0, 0)
        )
        with patch.object(
            Path,
            "lstat",
            autospec=True,
            side_effect=lambda candidate: (
                metadata if candidate == staged else os.lstat(candidate)
            ),
        ):
            self.assertFalse(_posix_trusted_origin(staged))

        # /var/tmp is root owned but world writable, which the walk must reject.
        self.assertFalse(_posix_trusted_origin(Path("/var/tmp")))

        escape = self.root / "escape"
        escape.symlink_to(staged)
        self.assertFalse(_posix_trusted_origin(escape))
        self.assertFalse(_posix_trusted_origin(self.root / "missing"))

    def test_windows_trusted_chain_walks_up_to_the_program_files_root(self):
        root = Path(r"C:/Program Files")
        service = root / "TunnelBoard/Application/tunnelboard-routing-service.exe"
        privileged = {
            root: "S-1-5-32-544",
            root / "TunnelBoard": "S-1-5-32-544",
            root / "TunnelBoard/Application": "S-1-5-18",
            service: "S-1-5-18",
        }
        self.assertTrue(
            _windows_trusted_chain(service, root, lambda path: privileged[path])
        )

        operator = dict(privileged)
        operator[service] = "S-1-5-21-1-2-3-1001"
        self.assertFalse(
            _windows_trusted_chain(service, root, lambda path: operator[path])
        )

        rewritable_ancestor = dict(privileged)
        rewritable_ancestor[root / "TunnelBoard"] = "S-1-5-21-1-2-3-1001"
        self.assertFalse(
            _windows_trusted_chain(
                service, root, lambda path: rewritable_ancestor[path]
            )
        )

        self.assertFalse(
            _windows_trusted_chain(
                Path(r"C:/Users/operator/AppData/Local/Temp/tunnelboard-routing-service.exe"),
                root,
                lambda path: "S-1-5-18",
            )
        )
        self.assertFalse(
            _windows_trusted_chain(service, root, lambda path: None)
        )

    def test_trusted_resources_reach_the_installer_without_being_staged(self):
        with (
            patch("tunnelboard.app_paths.platform.system", return_value="Darwin"),
            patch(
                "tunnelboard.routing_service._trusted_origin", return_value=True
            ),
            patch(
                "tunnelboard.routing_service.tempfile.TemporaryDirectory"
            ) as staging,
        ):
            self.write_resources()
            with _install_sources(self.paths, "Darwin") as (
                service,
                sing_box,
                catalogue,
                trusted,
            ):
                self.assertTrue(trusted)
                self.assertEqual(service, self.paths.routing_service)
                self.assertEqual(sing_box, self.paths.bundled_sing_box)
                self.assertEqual(catalogue, self.paths.routing_service_catalogue)
        staging.assert_not_called()

    def test_untrusted_resources_are_still_staged_before_elevation(self):
        with patch("tunnelboard.app_paths.platform.system", return_value="Darwin"):
            self.write_resources()
            with _install_sources(self.paths, "Darwin") as (
                service,
                sing_box,
                catalogue,
                trusted,
            ):
                self.assertFalse(trusted)
                self.assertNotEqual(service.parent, self.paths.routing_service.parent)
                self.assertEqual(service.parent, sing_box.parent)
                self.assertEqual(service.parent, catalogue.parent)
                self.assertEqual(service.read_bytes(), b"routing-service")
                self.assertEqual(sing_box.read_bytes(), b"sing-box")
                staging = service.parent
                self.assertEqual(staging.stat().st_mode & 0o777, 0o700)
            self.assertFalse(staging.exists())

    def test_one_untrusted_resource_forces_every_resource_to_be_staged(self):
        with patch("tunnelboard.app_paths.platform.system", return_value="Darwin"):
            self.write_resources()
            catalogue_path = self.paths.routing_service_catalogue
            with (
                patch(
                    "tunnelboard.routing_service._trusted_origin",
                    side_effect=lambda path, system: path != catalogue_path,
                ),
                _install_sources(self.paths, "Darwin") as (service, _, _, trusted),
            ):
                self.assertFalse(trusted)
                self.assertNotEqual(service, self.paths.routing_service)

    def test_macos_requirement_pins_the_bundle_team_and_tolerates_ad_hoc_builds(self):
        bundled = ApplicationPaths(
            RuntimeEnvironment.BUNDLED, self.root, self.root / "data"
        )
        signed = subprocess.CompletedProcess(
            [], 0, "", "Identifier=app.tunnelboard.desktop\nTeamIdentifier=AB12CD34EF\n"
        )
        self.assertEqual(
            _macos_signing_requirement(bundled, lambda _arguments: signed),
            'anchor apple generic and certificate leaf[subject.OU] = "AB12CD34EF"',
        )

        for output in (
            "TeamIdentifier=not set\n",
            "TeamIdentifier=\n",
            'TeamIdentifier=" or 1=1 --\n',
            "Identifier=app.tunnelboard.desktop\n",
        ):
            with self.subTest(output=output):
                result = subprocess.CompletedProcess([], 0, "", output)
                self.assertEqual(
                    _macos_signing_requirement(bundled, lambda _arguments: result),
                    "",
                )

        unavailable = subprocess.CompletedProcess([], 1, "", "")
        self.assertEqual(
            _macos_signing_requirement(bundled, lambda _arguments: unavailable), ""
        )
        # A checkout runs under an interpreter signed by somebody else entirely,
        # whose team must never become the requirement.
        self.assertEqual(
            _macos_signing_requirement(self.paths, lambda _arguments: signed), ""
        )

    @unittest.skipUnless(shutil.which("osascript"), "osascript is required")
    def test_macos_installer_script_copies_and_verifies_before_it_executes(self):
        probe = MACOS_INSTALL_SCRIPT.replace(
            "do shell script commandText with administrator privileges",
            "return commandText",
        )
        requirement = 'anchor apple generic and certificate leaf[subject.OU] = "AB12CD34EF"'
        rendered = subprocess.run(
            [
                "/usr/bin/osascript",
                "-e",
                probe,
                "/private/tmp/stage dir/tunnelboard-routing-service",
                "/private/tmp/stage dir/sing-box",
                "/private/tmp/stage dir/routing-service.manifest.json",
                "501",
                "0",
                "install",
                requirement,
                "a" * 64,
                "b" * 64,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        command = rendered.stdout
        self.assertEqual(
            subprocess.run(["/bin/sh", "-n"], input=command, text=True).returncode, 0
        )

        lines = [line for line in command.splitlines() if line.strip()]
        work = "/var/root/tunnelboard-install.XXXXXXXX"
        self.assertIn(f"work=$(/usr/bin/mktemp -d {work})", lines)
        # The operator owns the staging directory, so nothing there may be
        # verified or executed: every later line must address the root-owned copy.
        copies = [index for index, line in enumerate(lines) if line.startswith("/bin/cp ")]
        digests = [
            index for index, line in enumerate(lines) if "/usr/bin/shasum " in line
        ]
        verifications = [
            index for index, line in enumerate(lines) if line.startswith("/usr/bin/codesign ")
        ]
        self.assertEqual(len(copies), 3)
        self.assertEqual(len(digests), 2)
        self.assertEqual(len(verifications), 2)
        self.assertLess(max(copies), min(digests))
        self.assertLess(max(digests), min(verifications))
        for index, digest in zip(digests, ("a" * 64, "b" * 64)):
            self.assertIn(f"'{digest}'", lines[index])
        for index in digests + verifications + [len(lines) - 1]:
            self.assertIn('"$work/', lines[index])
            self.assertNotIn("stage dir", lines[index])
        self.assertIn(f"-R={shlex.quote(requirement)}", lines[verifications[0]])
        self.assertTrue(lines[-1].startswith('"$work/tunnelboard-routing-service" install '))
        self.assertIn("trap '/bin/rm -rf \"$work\"' EXIT", lines)

        unsigned = subprocess.run(
            [
                "/usr/bin/osascript",
                "-e",
                probe,
                "/private/tmp/stage/tunnelboard-routing-service",
                "/private/tmp/stage/sing-box",
                "/private/tmp/stage/routing-service.manifest.json",
                "501",
                "0",
                "uninstall",
                "",
                "a" * 64,
                "b" * 64,
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(unsigned.returncode, 0, unsigned.stderr)
        self.assertNotIn("codesign", unsigned.stdout)
        self.assertTrue(
            unsigned.stdout.splitlines()[-1].startswith(
                '"$work/tunnelboard-routing-service" uninstall '
            )
        )

    @unittest.skipUnless(shutil.which("osascript"), "osascript is required")
    def test_a_payload_swapped_after_staging_never_reaches_execution(self):
        """Run the elevated command for real against a substituted payload.

        This is the race the whole design exists for: ``do shell script`` asks
        for the password before it runs anything, so an attacker holding the
        operator's uid has the entire authentication dialog in which to replace
        the staged file. Only the digests, which come from the bundle rather
        than from the staging directory, decide whether that file runs.
        """
        stage = self.root / "stage"
        stage.mkdir()
        elevated = self.root / "elevated"
        elevated.mkdir()
        service = stage / "tunnelboard-routing-service"
        sing_box = stage / "sing-box"
        catalogue = stage / "routing-service.manifest.json"
        marker = elevated / "executed"
        service.write_text(
            f"#!/bin/sh\necho ran > {marker}\n", encoding="utf-8"
        )
        service.chmod(0o700)
        sing_box.write_bytes(b"sing-box")
        catalogue.write_text("{}", encoding="utf-8")

        def digest(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        probe = MACOS_INSTALL_SCRIPT.replace(
            "do shell script commandText with administrator privileges",
            "return commandText",
        )
        rendered = subprocess.run(
            [
                "/usr/bin/osascript",
                "-e",
                probe,
                str(service),
                str(sing_box),
                str(catalogue),
                "501",
                "0",
                "uninstall",
                "",
                digest(service),
                digest(sing_box),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        # /var/root belongs to root and this test does not; the substitution is
        # what is under test, not the privilege, so the work root is redirected.
        command = rendered.stdout.replace("/var/root/", f"{elevated}/")

        def run():
            return subprocess.run(
                ["/bin/sh"], input=command, capture_output=True, text=True, timeout=30
            )

        genuine = run()
        self.assertEqual(genuine.returncode, 0, genuine.stderr)
        self.assertTrue(marker.exists())
        marker.unlink()

        pwned = elevated / "pwned"
        service.write_text(
            f"#!/bin/sh\necho ran > {pwned}\n", encoding="utf-8"
        )
        service.chmod(0o700)
        substituted = run()
        self.assertEqual(substituted.returncode, 70)
        self.assertIn("does not match the application bundle", substituted.stderr)
        self.assertFalse(pwned.exists())
        self.assertFalse(marker.exists())
        # The work directory is removed on the refusal path too, not only on
        # the one where the installer gets to run.
        self.assertEqual(list(elevated.iterdir()), [])

    def enable_rootful(self, returncode=0, system="Linux"):
        calls = []

        def runner(arguments):
            calls.append(list(arguments))
            return subprocess.CompletedProcess(arguments, returncode, "", "refused")

        with (
            patch("tunnelboard.routing_service.verify_resources"),
            patch("tunnelboard.routing_service._trusted_origin", return_value=True),
            patch(
                "tunnelboard.routing_service._owner_identity",
                return_value=("1000", 0),
            ),
        ):
            try:
                enable_rootful_podman(paths=self.paths, runner=runner, system=system)
            except TunnelBoardError as error:
                return calls, error.operator_message.code
        return calls, None

    def test_rootful_podman_is_set_up_by_the_elevated_service_for_this_account(self):
        calls, failure = self.enable_rootful()
        self.assertIsNone(failure)
        self.assertEqual(
            calls,
            [
                [
                    "/usr/bin/pkexec",
                    str(self.paths.routing_service),
                    "enable-rootful-podman",
                    "--owner",
                    "1000",
                ]
            ],
        )

    def test_a_dismissed_authorization_is_told_apart_from_a_failed_setup(self):
        self.assertEqual(self.enable_rootful(126)[1], "error.podman_rootful_declined")
        self.assertEqual(self.enable_rootful(1)[1], "error.podman_rootful_failed")

    def test_rootful_podman_is_set_up_only_on_linux(self):
        calls, failure = self.enable_rootful(system="Darwin")
        self.assertEqual((calls, failure), ([], "error.podman_rootful_failed"))

    def test_missing_packaged_resources_stop_the_setup_before_any_prompt(self):
        calls = []
        with self.assertRaises(TunnelBoardError) as raised:
            enable_rootful_podman(
                paths=self.paths, runner=lambda arguments: calls.append(arguments), system="Linux"
            )
        self.assertEqual(raised.exception.operator_message.code, "error.podman_rootful_failed")
        self.assertEqual(calls, [])

    def test_native_installer_failure_reports_its_exit_code(self):
        with (
            patch("tunnelboard.app_paths.platform.system", return_value="Darwin"),
            patch("tunnelboard.routing_service.platform.machine", return_value="arm64"),
            patch(
                "tunnelboard.routing_service._owner_identity",
                return_value=("501", 0),
            ),
            patch(
                "tunnelboard.routing_service._run_elevated",
                return_value=subprocess.CompletedProcess([], 7, "", ""),
            ),
            patch(
                "tunnelboard.routing_service.RoutingServiceClient",
                return_value=SimpleNamespace(available=lambda: False),
            ),
        ):
            self.write_resources()
            with self.assertRaisesRegex(
                ServiceSetupError, "native installer exited with code 7"
            ):
                install_routing_service(
                    self.settings,
                    paths=self.paths,
                    system="Darwin",
                    wait_timeout=0,
                )


if __name__ == "__main__":
    unittest.main()
