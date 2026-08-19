import ipaddress
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpnhub.prerequisites import check_prerequisites, json_report
from vpnhub.runtime import RuntimeAdapter, RuntimeFailure, RuntimeUnavailableError
from vpnhub.services import NativeServiceInspection


BASE_CONFIG = {
    "sing_box": {
        "version": "1.13.14",
        "tun_address": "172.19.0.1/30",
        "tun_mtu": 1500,
        "public_dns": "https://1.1.1.1/dns-query",
        "clash_api": "127.0.0.1:9090",
        "block_quic": True,
    },
    "container_runtime": "auto",
    "clients": [],
}


class RecordingRunner:
    def __init__(self, probe_returncode=0):
        self.calls = []
        self.probe_returncode = probe_returncode

    def __call__(self, arguments):
        arguments = list(arguments)
        self.calls.append(arguments)
        if arguments[-1:] == ["--version"]:
            return subprocess.CompletedProcess(arguments, 0, "v20.0.0\n", "")
        if arguments[-1:] == ["version"]:
            return subprocess.CompletedProcess(
                arguments, 0, "sing-box version 1.13.14\n", ""
            )
        if "run" in arguments:
            return subprocess.CompletedProcess(
                arguments, self.probe_returncode, "", "probe failed"
            )
        return subprocess.CompletedProcess(arguments, 0, "", "")


class PrerequisiteTestCase(unittest.TestCase):
    def setUp(self):
        class ReadyService:
            @staticmethod
            def inspect():
                return NativeServiceInspection(
                    "ready",
                    "VPN Hub native service is ready",
                    None,
                    {"kind": "test"},
                )

        self.service_patcher = patch(
            "vpnhub.prerequisites.native_service_manager",
            return_value=ReadyService(),
        )
        self.service_patcher.start()

    def tearDown(self):
        self.service_patcher.stop()

    def make_project(self, temporary):
        root = Path(temporary)
        (root / "clients").mkdir()
        config = root / "clients.json"
        config.write_text(json.dumps(BASE_CONFIG), encoding="utf-8")
        return config

    def make_project_with_client(self, temporary):
        root = Path(temporary)
        (root / "clients").mkdir()
        document = json.loads(json.dumps(BASE_CONFIG))
        document["clients"] = [
            {
                "name": "alpha",
                "index": 1,
                "driver": "openvpn",
                "config": "alpha.ovpn",
                "routes": [],
                "internal_dns": None,
                "test_hosts": [],
                "databases": [],
            }
        ]
        config = root / "clients.json"
        config.write_text(json.dumps(document), encoding="utf-8")
        return config

    def test_a_stopped_runtime_is_blocking_without_exposing_daemon_diagnostics(self):
        failure = RuntimeUnavailableError(
            (
                RuntimeFailure(
                    "docker",
                    "stopped",
                    "failed to connect to /example/docker.sock",
                    "docker",
                ),
                RuntimeFailure("podman", "missing", "command not found", "podman"),
            )
        )

        def unavailable(_preference):
            raise failure

        with tempfile.TemporaryDirectory() as temporary:
            report = check_prerequisites(
                self.make_project(temporary), runtime_resolver=unavailable
            )

        runtime_check = next(
            check for check in report.checks if check.id == "container_runtime"
        )
        self.assertEqual(runtime_check.status, "stopped")
        self.assertEqual(runtime_check.message, "Docker is installed but not running.")
        self.assertNotIn("docker.sock", runtime_check.message)
        self.assertFalse(report.ready)

    def test_default_check_is_read_only_and_omits_the_optional_deep_probe(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch(
                    "vpnhub.prerequisites.find_sing_box_binary",
                    return_value="/local/sing-box",
                ),
                patch("vpnhub.prerequisites.local_interface_networks", return_value=()),
                patch("vpnhub.prerequisites._port_available", return_value=True),
            ):
                report = check_prerequisites(
                    config,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )
        checks = {check.id: check for check in report.checks}
        self.assertNotIn("container_capabilities", checks)
        self.assertEqual(checks["sing_box_service"].status, "ready")
        self.assertEqual(
            checks["sing_box_service"].details["service_state"], "running"
        )
        self.assertTrue(report.ready)
        self.assertFalse(any("run" in call for call in runner.calls))
        self.assertTrue(json.loads(json_report(report))["ready"])

    def test_unapproved_deep_probe_is_reported_only_when_requested(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch(
                    "vpnhub.prerequisites.find_sing_box_binary",
                    return_value="/local/sing-box",
                ),
                patch("vpnhub.prerequisites.local_interface_networks", return_value=()),
                patch("vpnhub.prerequisites._port_available", return_value=True),
            ):
                report = check_prerequisites(
                    config,
                    deep=True,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )

        checks = {check.id: check for check in report.checks}
        self.assertEqual(checks["container_capabilities"].status, "not_checked")
        self.assertFalse(report.ready)
        self.assertFalse(any("run" in call for call in runner.calls))

    def test_approved_deep_probe_is_cleaned_up(self):
        runtime = RuntimeAdapter("podman", "podman", "podman", "5", "5", "1")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch(
                    "vpnhub.prerequisites.find_sing_box_binary",
                    return_value="/local/sing-box",
                ),
                patch("vpnhub.prerequisites.local_interface_networks", return_value=()),
                patch("vpnhub.prerequisites._port_available", return_value=True),
            ):
                report = check_prerequisites(
                    config,
                    deep=True,
                    allow_deep_mutation=True,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )
        checks = {check.id: check for check in report.checks}
        self.assertEqual(checks["container_capabilities"].status, "ready")
        self.assertTrue(report.ready)
        self.assertTrue(any("run" in call for call in runner.calls))
        self.assertTrue(any(call[1:3] == ["rm", "--force"] for call in runner.calls))

    def test_interrupted_deep_probe_still_removes_ephemeral_container(self):
        runtime = RuntimeAdapter("docker", "docker", "docker", "28", "28", "2")
        calls = []

        def interrupted_runner(arguments):
            arguments = list(arguments)
            calls.append(arguments)
            if "run" in arguments:
                raise KeyboardInterrupt()
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch("vpnhub.prerequisites.find_sing_box_binary", return_value=None),
                self.assertRaises(KeyboardInterrupt),
            ):
                check_prerequisites(
                    config,
                    deep=True,
                    allow_deep_mutation=True,
                    runner=interrupted_runner,
                    runtime_resolver=lambda _preference: runtime,
                )

        self.assertTrue(any(call[1:3] == ["rm", "--force"] for call in calls))

    def test_failed_deep_probe_is_cleaned_up(self):
        runtime = RuntimeAdapter("docker", "docker", "docker", "28", "28", "2")
        runner = RecordingRunner(probe_returncode=1)
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with patch("vpnhub.prerequisites.find_sing_box_binary", return_value=None):
                report = check_prerequisites(
                    config,
                    deep=True,
                    allow_deep_mutation=True,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )
        checks = {check.id: check for check in report.checks}
        self.assertEqual(checks["container_capabilities"].status, "incompatible")
        self.assertTrue(any(call[1:3] == ["rm", "--force"] for call in runner.calls))

    def test_port_published_by_vpnhub_container_is_not_a_conflict(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")

        def runner(arguments):
            arguments = list(arguments)
            if ".Config.Labels" in " ".join(arguments):
                return subprocess.CompletedProcess(
                    arguments,
                    0,
                    json.dumps({"com.docker.compose.project": "vpnhub-alpha"}),
                    "",
                )
            if arguments[1:3] == ["port", "vpnhub-alpha"]:
                return subprocess.CompletedProcess(
                    arguments, 0, "127.0.0.1:1081\n", ""
                )
            if arguments[-1:] == ["version"]:
                return subprocess.CompletedProcess(
                    arguments, 0, "sing-box version 1.13.14\n", ""
                )
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project_with_client(temporary)
            with (
                patch(
                    "vpnhub.prerequisites.find_sing_box_binary",
                    return_value="/local/sing-box",
                ),
                patch("vpnhub.prerequisites.local_interface_networks", return_value=()),
                patch(
                    "vpnhub.prerequisites._port_available",
                    side_effect=lambda _host, port: port != 1081,
                ),
            ):
                report = check_prerequisites(
                    config,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )

        check = next(item for item in report.checks if item.id == "local_ports")
        self.assertEqual(check.status, "ready")
        self.assertEqual(
            check.details["managed_bindings"], ["socks_alpha=127.0.0.1:1081"]
        )

    def test_macos_running_service_owns_its_api_port_and_tun_network(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch("vpnhub.prerequisites.platform.system", return_value="Darwin"),
                patch(
                    "vpnhub.prerequisites.find_sing_box_binary",
                    return_value="/local/sing-box",
                ),
                patch(
                    "vpnhub.prerequisites.local_interface_networks",
                    return_value=(ipaddress.ip_network("172.19.0.0/30"),),
                ),
                patch(
                    "vpnhub.prerequisites._port_available",
                    side_effect=lambda _host, port: port != 9090,
                ),
            ):
                report = check_prerequisites(
                    config,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )

        checks = {check.id: check for check in report.checks}
        self.assertEqual(checks["local_ports"].status, "ready")
        self.assertEqual(
            checks["local_ports"].details["managed_bindings"],
            ["clash_api=127.0.0.1:9090"],
        )
        self.assertEqual(checks["tun_network"].status, "ready")

    def test_fixed_and_range_routes_warn_when_they_overlap_a_local_network(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project_with_client(temporary)
            document = json.loads(config.read_text(encoding="utf-8"))
            document["clients"][0]["routes"] = [
                {"type": "ip", "value": "192.0.2.210"},
                {"type": "network", "value": "10.20.0.0/24"},
            ]
            config.write_text(json.dumps(document), encoding="utf-8")
            with (
                patch(
                    "vpnhub.prerequisites.find_sing_box_binary",
                    return_value="/local/sing-box",
                ),
                patch(
                    "vpnhub.prerequisites.local_interface_networks",
                    return_value=(
                        ipaddress.ip_network("192.0.2.0/24"),
                        ipaddress.ip_network("10.20.0.128/25"),
                    ),
                ),
                patch("vpnhub.prerequisites._port_available", return_value=True),
            ):
                report = check_prerequisites(
                    config,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )

        check = next(item for item in report.checks if item.id == "vpn_route_networks")
        self.assertEqual(check.status, "warning")
        self.assertFalse(check.required)
        self.assertEqual(
            check.details["overlaps"],
            [
                {
                    "client": "alpha",
                    "route": "192.0.2.210/32",
                    "local_network": "192.0.2.0/24",
                },
                {
                    "client": "alpha",
                    "route": "10.20.0.0/24",
                    "local_network": "10.20.0.128/25",
                },
            ],
        )

    def test_unmanaged_port_remains_a_conflict(self):
        runtime = RuntimeAdapter("docker", "docker", "docker-engine")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project_with_client(temporary)
            with (
                patch("vpnhub.prerequisites.find_sing_box_binary", return_value=None),
                patch("vpnhub.prerequisites.local_interface_networks", return_value=()),
                patch(
                    "vpnhub.prerequisites._port_available",
                    side_effect=lambda _host, port: port != 1081,
                ),
            ):
                report = check_prerequisites(
                    config,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                )

        check = next(item for item in report.checks if item.id == "local_ports")
        self.assertEqual(check.status, "incompatible")
        self.assertEqual(
            check.details["conflicts"], ["socks_alpha=127.0.0.1:1081"]
        )


if __name__ == "__main__":
    unittest.main()
