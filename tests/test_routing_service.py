# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.core import build_sing_box_config, load_settings
from tunnelboard.errors import ServiceSetupError, TunnelBoardError
from tunnelboard.routing_service import (
    RoutingServiceClient,
    _WindowsPipeConnection,
    _open_windows_pipe,
    _stage_file,
    _windows_owner_identity,
    install_routing_service,
    installation_marker_path,
    service_endpoint,
    service_target,
    verify_resources,
)


@unittest.skipUnless(shutil.which("go"), "Go is required for generator/service conformance")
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


class RoutingServiceClientTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.settings = SimpleNamespace(
            source=self.root / "clients.json",
            sing_box_version="1.13.14",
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
                "version": "15",
                "target": "darwin/arm64",
                "size": self.paths.routing_service.stat().st_size,
                "sha256": hashlib.sha256(
                    self.paths.routing_service.read_bytes()
                ).hexdigest(),
            },
            "sing_box": {
                "name": "sing-box",
                "filename": "sing-box",
                "version": "1.13.14",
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
                "service_version": "15",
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
            self.assertEqual(verified["sing_box"]["version"], "1.13.14")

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
                    "version": "15",
                    "target": "darwin/arm64",
                    "size": paths.routing_service.stat().st_size,
                    "sha256": hashlib.sha256(paths.routing_service.read_bytes()).hexdigest(),
                },
                "sing_box": {
                    "filename": "sing-box",
                    "version": "1.13.14",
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
        self.assertEqual(verified["sing_box"]["version"], "1.13.14")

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
        marker = json.loads(installation_marker_path(self.settings).read_text())
        self.assertEqual(marker["service_protocol_version"], 1)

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
