# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import ipaddress
import json
import subprocess
import tempfile
import unittest

from tunnelboard.errors import TunnelBoardError
from pathlib import Path
from unittest.mock import patch

from tunnelboard.prerequisites import check_prerequisites, json_report
from tunnelboard.credentials import CredentialStoreReadiness
from tunnelboard.runtime import RuntimeAdapter, RuntimeFailure, RuntimeUnavailableError
from tunnelboard.services import NativeServiceInspection, NativeServiceLogs


BASE_CONFIG = {
    "sing_box": {
        "version": "1.14.10",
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
    def __init__(self):
        self.calls = []

    def __call__(self, arguments):
        arguments = list(arguments)
        self.calls.append(arguments)
        if arguments[-1:] == ["version"]:
            return subprocess.CompletedProcess(
                arguments, 0, "sing-box version 1.14.10\n", ""
            )
        return subprocess.CompletedProcess(arguments, 0, "", "")


class ReadyCredentialStore:
    def readiness(self):
        return CredentialStoreReadiness.AVAILABLE


class PrerequisiteTestCase(unittest.TestCase):
    def setUp(self):
        class ReadyService:
            @staticmethod
            def inspect():
                return NativeServiceInspection(
                    "ready",
                    "TunnelBoard native service is ready",
                    None,
                    {"kind": "test"},
                )

        self.service_patcher = patch(
            "tunnelboard.prerequisites.native_service_manager",
            return_value=ReadyService(),
        )
        self.service_patcher.start()
        self.logs_patcher = patch(
            "tunnelboard.prerequisites.native_service_logs",
            return_value=NativeServiceLogs(500, "", None),
        )
        self.logs_patcher.start()
        self.resources_patcher = patch(
            "tunnelboard.prerequisites.verify_resources",
            return_value={
                "routing_service": {"version": "dev"},
                "sing_box": {"version": "1.14.10"},
            },
        )
        self.resources_patcher.start()

    def tearDown(self):
        self.resources_patcher.stop()
        self.logs_patcher.stop()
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

    def test_check_is_read_only(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        runner = RecordingRunner()
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch("tunnelboard.prerequisites.local_interface_networks", return_value=()),
                patch("tunnelboard.prerequisites._port_available", return_value=True),
            ):
                report = check_prerequisites(
                    config,
                    runner=runner,
                    runtime_resolver=lambda _preference: runtime,
                    credential_store=ReadyCredentialStore(),
                )
        checks = {check.id: check for check in report.checks}
        self.assertNotIn("container_capabilities", checks)
        self.assertNotIn("node_development", checks)
        self.assertFalse(any(call[-1:] == ["--version"] for call in runner.calls))
        self.assertEqual(checks["sing_box_service"].status, "ready")
        self.assertEqual(
            checks["sing_box_service"].details["service_state"], "running"
        )
        self.assertTrue(report.ready)
        self.assertFalse(any("run" in call for call in runner.calls))
        self.assertTrue(json.loads(json_report(report))["ready"])

    def test_python_older_than_3_11_is_incompatible(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch("tunnelboard.prerequisites.local_interface_networks", return_value=()),
                patch("tunnelboard.prerequisites._port_available", return_value=True),
                patch("tunnelboard.prerequisites.sys.version_info", (3, 10, 14)),
            ):
                report = check_prerequisites(
                    config,
                    runner=RecordingRunner(),
                    runtime_resolver=lambda _preference: runtime,
                    credential_store=ReadyCredentialStore(),
                )
        python = next(check for check in report.checks if check.id == "python")
        self.assertEqual(python.status, "incompatible")
        self.assertEqual(python.expected_version, ">=3.11")

    def test_a_port_left_in_time_wait_is_reported_free(self):
        import os
        import socket

        from tunnelboard.prerequisites import _port_available

        if os.name == "nt":  # pragma: no cover - the option is not set on Windows
            self.skipTest("Windows binds without SO_REUSEADDR")
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        self.assertFalse(_port_available("127.0.0.1", port), "a listener holds it")
        client = socket.create_connection(("127.0.0.1", port))
        accepted, _address = listener.accept()
        # The side that closes first keeps the port in TIME_WAIT.
        accepted.close()
        listener.close()
        client.close()
        self.assertTrue(_port_available("127.0.0.1", port))

    def test_credential_vault_check_never_reads_or_unlocks_an_item(self):
        class LockedStore:
            def readiness(self):
                return CredentialStoreReadiness.LOCKED_OR_DENIED

            def get(self, _reference):
                raise AssertionError("the prerequisite check must not retrieve a credential")

        with tempfile.TemporaryDirectory() as temporary:
            report = check_prerequisites(
                self.make_project(temporary),
                runtime_resolver=lambda _preference: RuntimeAdapter(
                    "docker", "docker", "orbstack", "28", "28", "2"
                ),
                credential_store=LockedStore(),
            )

        check = next(item for item in report.checks if item.id == "credential_vault")
        self.assertEqual(check.status, "missing")
        self.assertTrue(check.required)
        self.assertEqual(check.details, {"state": "locked_or_denied"})
        self.assertFalse(report.ready)

    def test_port_published_by_tunnelboard_container_is_not_a_conflict(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")

        def runner(arguments):
            arguments = list(arguments)
            if ".Config.Labels" in " ".join(arguments):
                return subprocess.CompletedProcess(
                    arguments,
                    0,
                    json.dumps({"com.docker.compose.project": "tunnelboard-alpha"}),
                    "",
                )
            if arguments[1:3] == ["port", "tunnelboard-alpha"]:
                return subprocess.CompletedProcess(
                    arguments, 0, "127.0.0.1:1081\n", ""
                )
            if arguments[-1:] == ["version"]:
                return subprocess.CompletedProcess(
                    arguments, 0, "sing-box version 1.14.10\n", ""
                )
            return subprocess.CompletedProcess(arguments, 0, "", "")

        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project_with_client(temporary)
            with (
                patch("tunnelboard.prerequisites.local_interface_networks", return_value=()),
                patch(
                    "tunnelboard.prerequisites._port_available",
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
                patch("tunnelboard.prerequisites.platform.system", return_value="Darwin"),
                patch("tunnelboard.prerequisites.interface_networks_inspectable", return_value=True),
                patch(
                    "tunnelboard.prerequisites.local_interface_networks",
                    return_value=(ipaddress.ip_network("172.19.0.0/30"),),
                ),
                patch(
                    "tunnelboard.prerequisites._port_available",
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

    def test_networks_that_cannot_be_listed_are_not_checked_rather_than_ready(self):
        runtime = RuntimeAdapter("docker", "docker", "orbstack", "28", "28", "2")
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project(temporary)
            with (
                patch("tunnelboard.prerequisites.interface_networks_inspectable", return_value=False),
                patch("tunnelboard.prerequisites.local_interface_networks", return_value=()),
                patch("tunnelboard.prerequisites._port_available", return_value=True),
            ):
                report = check_prerequisites(
                    config,
                    runner=RecordingRunner(),
                    runtime_resolver=lambda _preference: runtime,
                    credential_store=ReadyCredentialStore(),
                )
        checks = {check.id: check for check in report.checks}
        for check_id in ("tun_network", "vpn_route_networks"):
            self.assertEqual(checks[check_id].status, "not_checked")
            self.assertFalse(checks[check_id].required)
        self.assertTrue(report.ready)

    def test_macos_point_to_point_interfaces_are_listed(self):
        from tunnelboard import core

        ifconfig = (
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n"
            "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n"
            "\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffff00\n"
        )
        with (
            patch("tunnelboard.core.platform.system", return_value="Darwin"),
            patch("tunnelboard.core.shutil.which", return_value="/sbin/ifconfig"),
            patch(
                "tunnelboard.core.run_process",
                return_value=subprocess.CompletedProcess([], 0, ifconfig, ""),
            ),
        ):
            networks = core.local_interface_networks()
        self.assertIn(ipaddress.ip_network("10.8.0.0/24"), networks)
        self.assertIn(ipaddress.ip_network("10.8.0.1/32"), networks)
        self.assertIn(ipaddress.ip_network("127.0.0.0/8"), networks)

    def test_windows_interfaces_are_listed_in_any_display_language(self):
        from tunnelboard import core

        netsh = (
            '\nConfigura\ufffd\ufffdo da interface "tunnelboard0"\n'
            "    Endere\ufffdo IP:                           172.16.255.253\n"
            "    Prefixo de Sub-rede:        172.16.255.252/30 (m\ufffdscara 255.255.255.252)\n"
            '\nConfiguration for interface "Wi-Fi"\n'
            "    DHCP enabled:                         Yes\n"
            "    IP Address:                           192.0.2.174\n"
            "    Subnet Prefix:                        192.0.2.0/24 (mask 255.255.255.0)\n"
            "    Default Gateway:                      192.0.2.1\n"
            '\nConfiguration for interface "vEthernet (WSL (Hyper-V firewall))"\n'
            "    Subnet Prefix:                        172.29.48.0/20 (mask 255.255.240.0)\n"
        )
        with (
            patch("tunnelboard.core.platform.system", return_value="Windows"),
            patch("tunnelboard.core.shutil.which", return_value="netsh"),
            patch(
                "tunnelboard.core.run_process",
                return_value=subprocess.CompletedProcess([], 0, netsh, ""),
            ),
        ):
            self.assertTrue(core.interface_networks_inspectable())
            networks = core.local_interface_networks()
        self.assertEqual(
            networks,
            (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("172.29.48.0/20")),
        )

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
                    "tunnelboard.prerequisites.local_interface_networks",
                    return_value=(
                        ipaddress.ip_network("192.0.2.0/24"),
                        ipaddress.ip_network("10.20.0.128/25"),
                    ),
                ),
                patch("tunnelboard.prerequisites._port_available", return_value=True),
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
            check.message,
            "2 VPN routes overlap networks attached to this host",
        )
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
                patch("tunnelboard.prerequisites.local_interface_networks", return_value=()),
                patch(
                    "tunnelboard.prerequisites._port_available",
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


    def test_a_busy_unavailable_page_port_is_only_a_warning(self):
        runtime = RuntimeAdapter("docker", "docker", "docker-engine")
        with tempfile.TemporaryDirectory() as temporary:
            config = self.make_project_with_client(temporary)
            with (
                patch("tunnelboard.prerequisites.local_interface_networks", return_value=()),
                patch(
                    "tunnelboard.prerequisites._port_available",
                    side_effect=lambda _host, port: port != 9091,
                ),
                patch(
                    "tunnelboard.prerequisites.native_service_manager",
                    side_effect=TunnelBoardError("no service here"),
                ),
            ):
                report = check_prerequisites(
                    config,
                    runner=RecordingRunner(),
                    runtime_resolver=lambda _preference: runtime,
                )

        ports = next(item for item in report.checks if item.id == "local_ports")
        self.assertEqual(ports.status, "ready")
        page = next(item for item in report.checks if item.id == "unavailable_page_port")
        self.assertEqual(page.status, "warning")
        self.assertFalse(page.required)

if __name__ == "__main__":
    unittest.main()
