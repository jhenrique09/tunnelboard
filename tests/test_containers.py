# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from datetime import timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.containers import (
    ContainerInspectionError,
    ContainerService,
    DriverReportedFailure,
    localize_compose_log_timestamps,
    run_command,
)
from tunnelboard.core import load_settings
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import record_store
from tunnelboard.runtime import RuntimeAdapter, RuntimeFailure, RuntimeUnavailableError
from tunnelboard.tunnel import DriverStatus
from tunnelboard_tunnel_contract import ErrorCode, Observation, TunnelState


TRUSTED_IMAGE = "sha256:" + "a" * 64
TRUSTED_BASE = "sha256:" + "f" * 64


def record_trusted_image(root: Path, kind: str) -> None:
    """Record a local build the way the build path does: on the recorded base."""
    store = record_store(root)
    store.record("base", TRUSTED_BASE, layers=TRUSTED_BASE)
    store.record(kind, TRUSTED_IMAGE, base_layers=TRUSTED_BASE)


def inspection(state: dict, *, image: str = TRUSTED_IMAGE, project: str = "tunnelboard-alpha") -> str:
    """Render what `inspect_command` now returns: state, image identity, labels.

    The service refuses to read a container it cannot identify, so a fixture has to
    look like one TunnelBoard started rather than merely answer to the name.
    """
    return json.dumps(
        {
            "state": state,
            "image": image,
            "labels": {"com.docker.compose.project": project},
        }
    )


class RecordingRunner:
    def __init__(self, responses=None, *, image=TRUSTED_IMAGE):
        self.calls = []
        self.diagnostic_listings = []
        self.responses = list(responses or [])
        self.image = image

    def __call__(self, arguments):
        if list(arguments[1:3]) == ["ps", "--all"]:
            # Leftover diagnostics containers are listed before a driver is stopped
            # or removed. Recorded apart so each test can assert its own commands.
            self.diagnostic_listings.append(list(arguments))
            return subprocess.CompletedProcess(arguments, 0, "", "")
        self.calls.append(list(arguments))
        # The service verifies the image before starting anything, so a runner that
        # answers nothing would look like a runtime with no image at all.
        if "image" in arguments and "inspect" in arguments:
            return subprocess.CompletedProcess(arguments, 0, f"{self.image}\n", "")
        if self.responses:
            return self.responses.pop(0)
        return subprocess.CompletedProcess(arguments, 0, "", "")


class ContainerServiceTestCase(unittest.TestCase):
    def test_bounded_runtime_command_reports_a_timeout(self):
        expired = subprocess.TimeoutExpired(["docker", "stop"], 30)

        with patch("tunnelboard.containers.subprocess.run", side_effect=expired) as runner:
            result = run_command(["docker", "stop"], timeout=30)

        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.stderr, "container runtime command timed out after 30 seconds")
        runner.assert_called_once_with(
            ["docker", "stop"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )

    def make_settings(self, temporary):
        root = Path(temporary)
        config = {
            "sing_box": {
                "version": "1.14.10",
                "tun_address": "172.19.0.1/30",
                "tun_mtu": 1500,
                "public_dns": "https://1.1.1.1/dns-query",
                "clash_api": "127.0.0.1:9090",
                "block_quic": True,
            },
            "container_runtime": "auto",
            "clients": [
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
            ],
        }
        path = root / "clients.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        compose = root / "generated/clients/alpha/compose.yaml"
        compose.parent.mkdir(parents=True)
        compose.write_text("services: {}\n", encoding="utf-8")
        source = root / "clients/alpha"
        source.mkdir(parents=True)
        (source / "alpha.ovpn").write_text(
            "client\nremote 192.0.2.10 1194\n", encoding="utf-8"
        )
        (compose.parent / "config").mkdir()
        settings = load_settings(path)
        return settings, settings.clients[0]

    def test_compose_log_timestamps_are_rendered_in_the_host_timezone(self):
        output = localize_compose_log_timestamps(
            "tunnelboard-alpha | "
            "2026-09-17T19:12:23.120524710Z [driver] connected\n"
            "untimestamped diagnostic",
            timezone(timedelta(hours=-3)),
        )

        self.assertEqual(
            output,
            "tunnelboard-alpha | "
            "2026-09-17T16:12:23.120524710-03:00 [driver] connected\n"
            "untimestamped diagnostic",
        )

    def test_sign_in_callback_ports_are_checked_before_start(self):
        from types import SimpleNamespace

        from tunnelboard.core import parse_clients, validate_reserved_ports

        def azure(name, index):
            return {
                "name": name,
                "index": index,
                "driver": "azure",
                "config": "azurevpnconfig.xml",
                "routes": [],
            }

        clients = parse_clients([azure("alpha", 1), azure("beta", 2)])
        settings = SimpleNamespace(clients=clients)
        service = ContainerService(RecordingRunner(), lambda _preference: None)
        service.running_names = lambda _settings, selected: tuple(
            client.name for client in selected if client.name == "alpha"
        )
        with self.assertRaisesRegex(TunnelBoardError, "alpha is running .* port 2023"):
            service._require_free_callback_ports(settings, clients[1])
        service._require_free_callback_ports(settings, clients[0])

        # SOCKS5 port 2023 (index 943) is the Entra redirect port of another client.
        with self.assertRaisesRegex(TunnelBoardError, "sign-in callback port of client alpha"):
            validate_reserved_ports(
                parse_clients([azure("alpha", 1), {**azure("beta", 943), "driver": "openvpn", "config": "beta.ovpn"}]),
                "127.0.0.1:9090",
            )
        with self.assertRaisesRegex(TunnelBoardError, "clash_api port"):
            validate_reserved_ports(parse_clients([azure("alpha", 8010)]), "127.0.0.1:9090")

    def test_start_uses_runtime_compose_command(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            runner = RecordingRunner()
            runtime = RuntimeAdapter("podman", "/opt/podman", "podman")
            service = ContainerService(runner, lambda _preference: runtime)
            service.start(settings, client)
            self.assertEqual(runner.calls[0][0], "/opt/podman")
            self.assertEqual(
                runner.calls[-1][-3:], ["up", "--detach", "--remove-orphans"]
            )

    def test_a_rootless_runtime_is_refused_only_for_a_driver_with_device_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            record_trusted_image(Path(temporary), "fortinet")
            gateway = replace(
                client,
                driver="fortinet",
                config=None,
                driver_options={"gateway": "vpn.example.com"},
            )
            for remote, system, code in (
                (True, "Windows", "error.runtime_rootless_machine"),
                (False, "Linux", "error.runtime_rootless_system"),
                (False, "Darwin", "error.runtime_rootless"),
            ):
                runtime = RuntimeAdapter(
                    "podman", "podman", "podman", rootless=True, remote=remote
                )
                runner = RecordingRunner()
                service = ContainerService(runner, lambda _preference: runtime)
                service.system = system
                for action in (service.start, service.restart):
                    with self.assertRaises(TunnelBoardError) as raised:
                        action(settings, gateway)
                    self.assertEqual(raised.exception.operator_message.code, code)
                self.assertFalse(any("up" in call for call in runner.calls))
                service.start(settings, client)
                self.assertTrue(any("up" in call for call in runner.calls))

    def test_kernel_modules_are_prepared_for_a_windows_podman_machine_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            record_trusted_image(Path(temporary), "fortinet")
            gateway = replace(
                client,
                driver="fortinet",
                config=None,
                driver_options={"gateway": "vpn.example.com"},
            )
            loaded = []

            def refuse(modules):
                loaded.append(modules)
                raise TunnelBoardError("modprobe failed")

            for system, remote, connection, expected in (
                ("Windows", True, gateway, [("ppp_async",)]),
                ("Windows", True, client, []),
                ("Darwin", True, gateway, []),
                ("Linux", False, gateway, []),
            ):
                with self.subTest(system=system, driver=connection.driver):
                    loaded.clear()
                    runner = RecordingRunner()
                    service = ContainerService(
                        runner,
                        lambda _preference, remote=remote: RuntimeAdapter(
                            "podman", "podman", "podman", remote=remote
                        ),
                        profile_preparer=lambda _settings, _client: [],
                    )
                    service.system = system
                    service.podman_machine_factory = lambda _executable: SimpleNamespace(
                        load_wsl_modules=refuse
                    )
                    with redirect_stderr(io.StringIO()):
                        service.start(settings, connection)
                    self.assertEqual(loaded, expected)
                    # A module that could not be loaded does not stop the start.
                    self.assertTrue(any("up" in call for call in runner.calls))

    def test_the_displayed_running_names_reuse_the_detected_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            resolved = []
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            def resolver(preference):
                resolved.append(preference)
                return runtime

            service = ContainerService(RecordingRunner(), resolver)
            with patch(
                "tunnelboard.containers.parse_batch_inspection",
                return_value=SimpleNamespace(
                    failed=False,
                    containers={
                        "tunnelboard-alpha": SimpleNamespace(state={"Running": True})
                    },
                ),
            ):
                for _ in range(3):
                    self.assertEqual(
                        service.observed_running_names(settings, (client,)), ("alpha",)
                    )
                self.assertEqual(len(resolved), 1)
                service.running_names(settings)
                self.assertEqual(len(resolved), 2)

    def test_start_refuses_a_driver_built_on_another_base(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            store = record_store(Path(temporary))
            store.record("base", "sha256:" + "e" * 64, layers="sha256:" + "e" * 64)
            store.record(client.driver, TRUSTED_IMAGE, base_layers=TRUSTED_BASE)
            runner = RecordingRunner()
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            with self.assertRaisesRegex(TunnelBoardError, "another base image"):
                service.start(settings, client)

            self.assertFalse(any("up" in call for call in runner.calls))

    def test_every_compose_call_renders_the_file_from_current_sources(self):
        # The fixture leaves a stale Compose file behind, which is what an operator
        # has after the template or the driver descriptor changed. Nothing is run
        # against it: it is rewritten first, and a deleted one is written again.
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            compose = Path(temporary) / "generated/clients/alpha/compose.yaml"
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(RecordingRunner(), lambda _preference: runtime)

            service.start(settings, client)
            rendered = compose.read_text()
            self.assertIn("container_name: tunnelboard-alpha", rendered)
            self.assertIn("pull_policy: never", rendered)
            self.assertIn("127.0.0.1:1081:1080/tcp", rendered)
            resolver = compose.parent / "resolv.conf"
            resolver.write_text("nameserver 10.20.0.10\n", encoding="utf-8")

            compose.unlink()
            service.stop(settings, client)
            self.assertEqual(compose.read_text(), rendered)
            self.assertEqual(
                resolver.read_text(encoding="utf-8"), "nameserver 10.20.0.10\n"
            )

    def test_a_start_resets_tunnel_dns_left_by_an_unclean_stop(self):
        from tunnelboard.core import DEFAULT_CONTAINER_RESOLV_CONF

        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            resolver = Path(temporary) / "generated/clients/alpha/resolv.conf"
            resolver.parent.mkdir(parents=True, exist_ok=True)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            resolver.write_text("nameserver 10.20.0.10\n", encoding="utf-8")
            running = inspection({"Status": "running", "Running": True})
            service = ContainerService(
                RecordingRunner([subprocess.CompletedProcess([], 0, running, "")]),
                lambda _preference: runtime,
                lambda _settings, _client: [],
            )
            service.start(settings, client)
            self.assertEqual(resolver.read_text(), "nameserver 10.20.0.10\n")

            stopped = inspection({"Status": "exited", "Running": False, "ExitCode": 137})
            service = ContainerService(
                RecordingRunner([subprocess.CompletedProcess([], 0, stopped, "")]),
                lambda _preference: runtime,
                lambda _settings, _client: [],
            )
            service.start(settings, client)
            self.assertEqual(resolver.read_text(), DEFAULT_CONTAINER_RESOLV_CONF)

            resolver.write_text("nameserver 10.20.0.10\n", encoding="utf-8")
            service.restart(settings, client)
            self.assertEqual(resolver.read_text(), DEFAULT_CONTAINER_RESOLV_CONF)

    def test_the_compose_file_allows_the_agent_its_shutdown(self):
        from tunnelboard.core import render_driver_compose

        with tempfile.TemporaryDirectory() as temporary:
            _settings, client = self.make_settings(temporary)
            self.assertIn("stop_grace_period: 40s", render_driver_compose(client))

    def test_start_and_restart_refresh_runtime_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            runner = RecordingRunner()
            prepared = []
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(
                runner,
                lambda _preference: runtime,
                lambda _settings, selected: prepared.append(selected.name) or [],
            )

            service.start(settings, client)
            service.restart(settings, client)

            self.assertEqual(prepared, ["alpha", "alpha"])
            self.assertEqual(
                runner.calls[-1][-6:],
                ["up", "--detach", "--remove-orphans", "--force-recreate", "--pull", "never"],
            )
            starts = [call for call in runner.calls if "up" in call]
            self.assertTrue(all(call[-2:] == ["--pull", "never"] for call in starts))

    NAME_CONFLICT = (
        'Error response from daemon: container create: the container name '
        '"tunnelboard-alpha" is already in use by 0123456789ab.'
    )

    def test_a_container_from_another_compose_provider_is_replaced(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            stopped = inspection({"Status": "exited", "Running": False})
            conflict = subprocess.CompletedProcess([], 1, "", self.NAME_CONFLICT)
            runtime = RuntimeAdapter("podman", "podman", "podman")
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess([], 0, stopped, ""),
                    conflict,
                    subprocess.CompletedProcess([], 0, stopped, ""),
                ]
            )
            ContainerService(runner, lambda _preference: runtime).start(settings, client)
            self.assertEqual(
                runner.calls[-2], ["podman", "rm", "--force", "tunnelboard-alpha"]
            )
            self.assertEqual(sum("up" in call for call in runner.calls), 2)

    def test_a_name_conflict_never_replaces_a_running_or_foreign_container(self):
        running = inspection({"Status": "running", "Running": True})
        foreign = json.loads(inspection({"Status": "exited", "Running": False}))
        foreign["labels"] = {}
        for found in (running, json.dumps(foreign)):
            with (
                self.subTest(found=found),
                tempfile.TemporaryDirectory() as temporary,
            ):
                settings, client = self.make_settings(temporary)
                record_trusted_image(Path(temporary), client.driver)
                runtime = RuntimeAdapter("podman", "podman", "podman")
                runner = RecordingRunner(
                    [
                        subprocess.CompletedProcess([], 0, found, ""),
                        subprocess.CompletedProcess([], 1, "", self.NAME_CONFLICT),
                        subprocess.CompletedProcess([], 0, found, ""),
                    ]
                )
                with self.assertRaisesRegex(TunnelBoardError, "already in use"):
                    ContainerService(runner, lambda _preference: runtime).start(
                        settings, client
                    )
                self.assertFalse(any("rm" in call for call in runner.calls))

    def test_stop_and_remove_reach_a_container_compose_does_not_see(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            running = inspection({"Status": "running", "Running": True})
            runtime = RuntimeAdapter("podman", "podman", "podman")
            succeeded = subprocess.CompletedProcess([], 0, "", "")
            present = subprocess.CompletedProcess([], 0, running, "")

            runner = RecordingRunner([succeeded, present])
            ContainerService(runner, lambda _preference: runtime).stop(settings, client)
            self.assertEqual(runner.calls[-1], ["podman", "stop", "tunnelboard-alpha"])

            runner = RecordingRunner([present, succeeded, present])
            ContainerService(runner, lambda _preference: runtime).remove(settings, client)
            self.assertEqual(
                runner.calls[-1], ["podman", "rm", "--force", "tunnelboard-alpha"]
            )

    def test_removing_a_container_that_is_gone_is_not_a_failure(self):
        # Removal is what an operator reaches for when something is wrong, so a
        # container that is already gone settles the question: nothing to remove.
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            runner = RecordingRunner([subprocess.CompletedProcess([], 1, "", "No such object")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            ContainerService(runner, lambda _preference: runtime).remove(settings, client)
            self.assertEqual(len(runner.calls), 1)
            self.assertIn("inspect", runner.calls[0])

    def test_removing_a_connection_purges_its_persistent_driver_volume(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, _client = self.make_settings(temporary)
            payload = json.loads(settings.source.read_text(encoding="utf-8"))
            entry = payload["clients"][0]
            entry.pop("config")
            entry.update(
                {
                    "driver": "pangolin",
                    "authentication": "device",
                    "driver_config": {"endpoint": "https://pangolin.example"},
                }
            )
            settings.source.write_text(json.dumps(payload), encoding="utf-8")
            settings = load_settings(settings.source)
            client = settings.clients[0]
            record_trusted_image(Path(temporary), client.driver)
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [], 0, inspection({"Status": "exited", "Running": False}), ""
                    ),
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 1, "", "No such object"),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            ContainerService(runner, lambda _preference: runtime).remove(
                settings, client, purge_state=True
            )

            self.assertEqual(
                runner.calls[-2][-3:], ["down", "--remove-orphans", "--volumes"]
            )

    def test_a_container_compose_cannot_take_down_is_removed_by_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection({"Status": "running", "Running": True})
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess([], 0, state, ""),
                    subprocess.CompletedProcess([], 1, "", "empty compose file"),
                    subprocess.CompletedProcess([], 0, "", ""),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            ContainerService(runner, lambda _preference: runtime).remove(settings, client)
            self.assertEqual(runner.calls[-1], ["docker", "rm", "--force", "tunnelboard-alpha"])

    def test_a_foreign_container_is_reported_rather_than_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection(
                {"Status": "running", "Running": True}, image="sha256:" + "b" * 64
            )
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess([], 0, state, ""),
                    subprocess.CompletedProcess([], 1, "", "empty compose file"),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            with self.assertRaisesRegex(TunnelBoardError, "TunnelBoard did not start"):
                service.remove(settings, client)
            self.assertNotIn(["docker", "rm", "--force", "tunnelboard-alpha"], runner.calls)

    def test_wait_ready_requires_healthy_container_and_socks(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            state = inspection({"Status": "running", "Running": True, "Health": {"Status": "healthy"}})
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, state, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                result = service.wait_ready(settings, client, timeout=1, interval=0)
            self.assertEqual(result["Health"]["Status"], "healthy")

    def test_socks_probe_cache_expires_and_can_be_bypassed(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            now = [100.0]
            service = ContainerService(clock=lambda: now[0])
            with patch(
                "tunnelboard.containers.socks5_reachable",
                side_effect=[True, False, True],
            ) as probe:
                self.assertTrue(service._socks_reachable(client))
                self.assertTrue(service._socks_reachable(client))
                self.assertFalse(
                    service._socks_reachable(client, bypass_cache=True)
                )
                now[0] += 10.0
                self.assertTrue(service._socks_reachable(client))

            self.assertEqual(probe.call_count, 3)

    def test_wait_ready_bypasses_a_cached_negative_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            state = inspection({"Status": "running", "Running": True, "Health": {"Status": "healthy"}})
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, state, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            with patch(
                "tunnelboard.containers.socks5_reachable", side_effect=[False, True]
            ) as probe:
                self.assertFalse(service._socks_reachable(client))
                result = service.wait_ready(settings, client, timeout=1, interval=0)

            self.assertEqual(result["Health"]["Status"], "healthy")
            self.assertEqual(probe.call_count, 2)

    def test_wait_ready_trusts_the_driver_report_not_the_slow_runtime_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            starting = inspection(
                {"Status": "running", "Running": True, "Health": {"Status": "starting"}}
            )
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, starting, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            service.tunnels.status = lambda _settings, _client, **_kwargs: DriverStatus(
                Observation(
                    state=TunnelState.CONNECTED,
                    kind="openvpn",
                    client="alpha",
                    killswitch_active=True,
                    proxy_listening=True,
                    tunnel_interface="tun0",
                )
            )
            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                state = service.wait_ready(settings, client, timeout=5, interval=0)
            self.assertEqual(state["Health"], {"Status": "starting"})
            self.assertEqual(len(runner.calls), 1)

    def test_wait_ready_does_not_read_missing_health_as_healthy(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            unknown = inspection({"Status": "running", "Running": True})
            runner = RecordingRunner(
                [subprocess.CompletedProcess([], 0, unknown, "") for _ in range(200)]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            service.tunnels.status = lambda _settings, _client, **_kwargs: DriverStatus(
                None, "no answer"
            )
            with patch(
                "tunnelboard.containers.socks5_reachable", return_value=True
            ), self.assertRaises(TunnelBoardError):
                service.wait_ready(settings, client, timeout=0.05, interval=0.01)

    def test_wait_ready_surfaces_a_typed_driver_failure_before_exit(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            state = inspection(
                {"Status": "running", "Running": True, "Health": {"Status": "starting"}}
            )
            runner = RecordingRunner(
                [subprocess.CompletedProcess([], 0, state, "")]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            fingerprint = "37" * 32
            service.tunnels.status = lambda _settings, _client, **_kwargs: DriverStatus(
                Observation(
                    state=TunnelState.FAILED,
                    kind="fortinet",
                    client="alpha",
                    killswitch_active=True,
                    proxy_listening=False,
                    error_code=ErrorCode.CERTIFICATE_REJECTED,
                    message_code="driver.error.certificate_rejected",
                    gateway_certificate_sha256=fingerprint,
                )
            )

            with patch(
                "tunnelboard.containers.socks5_reachable", return_value=False
            ), self.assertRaises(DriverReportedFailure) as raised:
                service.wait_ready(settings, client, timeout=1, interval=0)
            self.assertIs(
                raised.exception.observation.error_code,
                ErrorCode.CERTIFICATE_REJECTED,
            )
            self.assertEqual(
                raised.exception.observation.gateway_certificate_sha256,
                fingerprint,
            )
            # The operation record carries the driver's reason, not the generic
            # "request could not be completed" every start failure used to show.
            self.assertEqual(
                raised.exception.operator_message.code,
                "driver.error.certificate_rejected",
            )

    def test_a_container_removed_while_waiting_is_not_waited_out(self):
        # Deleting the container under a running operation used to be invisible: the
        # wait ran its full 90 seconds and then reported a proxy that never opened on
        # a container that was not there.
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            gone = subprocess.CompletedProcess([], 1, "", "No such object")
            runner = RecordingRunner([gone] * 8)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            with self.assertRaisesRegex(TunnelBoardError, "no longer present"):
                service.wait_ready(settings, client, timeout=5, interval=0)

    def test_a_container_that_never_ran_is_not_reported_as_running(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            created = inspection({"Status": "created", "Running": False})

            def runner(arguments):
                return subprocess.CompletedProcess(arguments, 0, created, "")

            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            with patch("tunnelboard.containers.socks5_reachable", return_value=False):
                with self.assertRaisesRegex(TunnelBoardError, "last reported state was created"):
                    service.wait_ready(settings, client, timeout=1, interval=0)

    def test_wait_ready_fails_after_bounded_restart_attempts(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            state = inspection({"Status": "restarting", "Running": True})
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess([], 0, state, ""),
                    subprocess.CompletedProcess([], 0, "3\n", ""),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            # Without this the probe dials 127.0.0.1:1081 for real, and a container
            # already listening there makes wait_ready succeed instead of retrying.
            with (
                patch("tunnelboard.containers.socks5_reachable", return_value=False),
                self.assertRaisesRegex(TunnelBoardError, "after 3 retries"),
            ):
                service.wait_ready(settings, client, timeout=1, interval=0)

    def test_is_running_uses_container_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [], 0, inspection({"Running": True}), ""
                    ),
                    subprocess.CompletedProcess(
                        [], 1, "", "Error: No such object: tunnelboard-alpha\n"
                    ),
                    subprocess.CompletedProcess(
                        [], 1, "", "Cannot connect to the Docker daemon.\n"
                    ),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            self.assertTrue(service.is_running(settings, client))
            self.assertFalse(service.is_running(settings, client))
            # A runtime that cannot answer is not an absent container.
            with self.assertRaises(ContainerInspectionError):
                service.is_running(settings, client)

    def test_a_failed_inspection_is_never_read_as_absent(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            failed = subprocess.CompletedProcess(
                [], 1, "", "Cannot connect to the Docker daemon.\n"
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(
                RecordingRunner([failed] * 50), lambda _preference: runtime
            )
            with self.assertRaises(ContainerInspectionError):
                service.identify(settings, client, runtime)
            with self.assertRaises(ContainerInspectionError):
                service.remove(settings, client)
            with self.assertRaisesRegex(TunnelBoardError, "did not stop"):
                service.wait_stopped(settings, (client,), timeout=0.05, interval=0.01)

    def test_stop_named_many_accepts_an_old_or_locally_modified_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            runner = RecordingRunner()
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            ContainerService(
                runner, lambda _preference: runtime
            ).stop_named_many(settings, (client,))

            self.assertEqual(runner.calls, [["docker", "stop", "tunnelboard-alpha"]])
            self.assertEqual(
                runner.diagnostic_listings[0][-3:],
                ["label=app.tunnelboard.diagnostics=alpha", "--format", "{{.Names}}"],
            )

    def test_stop_named_many_surfaces_the_runtime_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [], 1, "", "container stop failed"
                    )
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            with self.assertRaisesRegex(TunnelBoardError, "container stop failed"):
                ContainerService(
                    runner, lambda _preference: runtime
                ).stop_named_many(settings, (client,))

    def test_multiple_configured_names_are_stopped_in_one_runtime_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            second = type("Client", (), {"name": "beta", "socks_port": 1082})()
            runner = RecordingRunner()
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            ContainerService(runner, lambda _preference: runtime).stop_named_many(
                settings, (client, second)
            )

            self.assertEqual(
                runner.calls,
                [["docker", "stop", "tunnelboard-alpha", "tunnelboard-beta"]],
            )
            self.assertEqual(len(runner.diagnostic_listings), 2)

    def test_route_activation_waits_until_every_selected_container_is_stopped(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [], 0, inspection({"Running": True}), ""
                    ),
                    subprocess.CompletedProcess(
                        [], 0, inspection({"Running": False}), ""
                    ),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            ContainerService(runner, lambda _preference: runtime).wait_stopped(
                settings, (client,), timeout=1, interval=0
            )

            self.assertEqual(len(runner.calls), 2)

    def test_logs_reads_the_complete_compose_project_with_a_bounded_tail(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [],
                        0,
                        "tunnel | Initialization Sequence Completed\n",
                        "socks | proxy listening\n",
                    )
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            output = service.logs(settings, client, tail=250)

            self.assertIn("tunnel | Initialization Sequence Completed", output)
            self.assertIn("socks | proxy listening", output)
            self.assertEqual(
                runner.calls[0][-5:],
                ["logs", "--no-color", "--timestamps", "--tail", "250"],
            )

    def test_logs_rejects_an_unbounded_tail(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            service = ContainerService()
            with self.assertRaisesRegex(TunnelBoardError, "between 1 and 2000"):
                service.logs(settings, client, tail=2001)

    def test_inspect_maps_safe_state_without_full_container_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection({
                    "Status": "running",
                    "Running": True,
                    "StartedAt": "2026-08-13T12:00:00Z",
                    "Health": {"Status": "healthy"},
                })
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess([], 0, state, ""),
                    subprocess.CompletedProcess([], 0, "3\n", ""),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                observation = service.inspect(settings, client)
            self.assertEqual(observation.status, "connected")
            self.assertEqual(observation.restart_count, 3)
            self.assertEqual(observation.identity, "ours")
            self.assertTrue(observation.container_running)
            self.assertTrue(any("{{json .State}}" in item for item in runner.calls[0]))

    def test_inspect_combines_process_restarts_and_tunnel_reconnections(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection({
                "Status": "running",
                "Running": True,
                "StartedAt": "2026-08-13T12:00:00Z",
                "Health": {"Status": "healthy"},
            })
            runner = RecordingRunner([
                subprocess.CompletedProcess([], 0, state, ""),
                subprocess.CompletedProcess([], 0, "3\n", ""),
            ])

            class Tunnels:
                @staticmethod
                def status(_settings, _client, **_kwargs):
                    return DriverStatus(Observation(
                        state=TunnelState.CONNECTED,
                        kind="openvpn",
                        client="alpha",
                        killswitch_active=True,
                        proxy_listening=True,
                        tunnel_interface="tun0",
                        restart_count=2,
                    ))

            service = ContainerService(
                runner,
                lambda _preference: RuntimeAdapter("docker", "docker", "docker-engine"),
                tunnel_adapter=Tunnels(),
            )
            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                observation = service.inspect(settings, client)

            self.assertEqual(observation.restart_count, 5)

    def test_stopped_container_resets_the_displayed_restart_count(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection({
                "Status": "exited",
                "Running": False,
                "ExitCode": 0,
                "StartedAt": "2026-08-13T12:00:00Z",
            })
            runner = RecordingRunner([
                subprocess.CompletedProcess([], 0, state, ""),
            ])
            service = ContainerService(
                runner,
                lambda _preference: RuntimeAdapter("docker", "docker", "docker-engine"),
            )

            observation = service.inspect(settings, client)

            self.assertEqual(observation.status, "stopped")
            self.assertEqual(observation.restart_count, 0)
            self.assertEqual(len(runner.calls), 1)

    def test_a_container_running_another_image_is_not_read_as_ours(self):
        # A container name is not proof of anything: whatever can reach the daemon
        # can create one called tunnelboard-<client>. The image it runs is what settles it.
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection(
                {"Status": "running", "Running": True}, image="sha256:" + "b" * 64
            )
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, state, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            observation = service.inspect(settings, client)
            self.assertEqual(observation.status, "untrusted")
            self.assertEqual(observation.identity, "foreign_image")
            self.assertTrue(observation.container_running)
            self.assertIn("driver image required", observation.error)

    def test_a_previous_release_image_is_detected_on_the_first_inspection(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            current_release_image = "sha256:" + "b" * 64
            state = inspection({"Status": "running", "Running": True})
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, state, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(
                runner,
                lambda _preference: runtime,
                release_image_ids={client.driver: current_release_image},
            )

            observation = service.inspect(settings, client)

            self.assertEqual(observation.status, "untrusted")
            self.assertEqual(observation.identity, "foreign_image")
            self.assertTrue(observation.container_running)
            self.assertEqual(len(runner.calls), 1)

    def test_a_container_outside_the_compose_project_is_not_ours_either(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            record_trusted_image(Path(temporary), client.driver)
            state = inspection({"Status": "running", "Running": True}, project="other")
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, state, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            self.assertEqual(
                service.inspect(settings, client).identity, "foreign_project"
            )

    def make_batch_settings(self, temporary, names=("alpha", "beta", "gamma")):
        settings, _client = self.make_settings(temporary)
        root = Path(temporary)
        payload = json.loads(settings.source.read_text(encoding="utf-8"))
        template = payload["clients"][0]
        payload["clients"] = []
        for offset, name in enumerate(names, start=1):
            source = root / "clients" / name
            source.mkdir(parents=True, exist_ok=True)
            (source / f"{name}.ovpn").write_text(
                "client\nremote 192.0.2.10 1194\n", encoding="utf-8"
            )
            payload["clients"].append(
                {**template, "name": name, "index": offset, "config": f"{name}.ovpn"}
            )
        settings.source.write_text(json.dumps(payload), encoding="utf-8")
        record_trusted_image(root, "openvpn")
        return load_settings(settings.source)

    @staticmethod
    def batch_line(name, state, *, image=TRUSTED_IMAGE, restart_count=0, slash=True):
        return json.dumps(
            {
                "name": ("/" if slash else "") + f"tunnelboard-{name}",
                "state": state,
                "image": image,
                "labels": {"com.docker.compose.project": f"tunnelboard-{name}"},
                "restart_count": restart_count,
            }
        )

    def test_every_connection_is_observed_with_one_batched_inspection(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            output = "\n".join(
                [
                    self.batch_line("alpha", {"Status": "exited", "Running": False, "ExitCode": 0}),
                    self.batch_line("gamma", {"Status": "exited", "Running": False, "ExitCode": 1}),
                ]
            )
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [], 1, output + "\n", "Error response from daemon: No such container: tunnelboard-beta\n"
                    )
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            _availability, observations = service.inspect_all_with_runtime(settings)

            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(
                runner.calls[0][:4], ["docker", "inspect", "--type", "container"]
            )
            self.assertEqual(
                runner.calls[0][-3:],
                ["tunnelboard-alpha", "tunnelboard-beta", "tunnelboard-gamma"],
            )
            self.assertEqual(observations["alpha"].status, "stopped")
            self.assertEqual(observations["alpha"].identity, "ours")
            self.assertEqual(observations["beta"].status, "stopped")
            self.assertEqual(observations["beta"].identity, "missing")
            self.assertEqual(observations["gamma"].status, "failed")

    def test_a_poll_spends_one_exec_per_running_connection_and_no_more(self):
        # Every running connection used to cost a full runtime resolution and a
        # second identity inspection before its status exec, per poll.
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            running = {"Status": "running", "Running": True, "Health": {"Status": "healthy"}}
            output = "\n".join(
                self.batch_line(name, running) for name in ("alpha", "beta", "gamma")
            )
            status = json.dumps(
                Observation(
                    state=TunnelState.CONNECTED,
                    kind="openvpn",
                    client="alpha",
                    killswitch_active=True,
                    proxy_listening=True,
                    tunnel_interface="tun0",
                ).to_dict()
            )
            calls = []

            def runner(arguments, **_kwargs):
                calls.append(list(arguments))
                if "exec" in arguments:
                    return subprocess.CompletedProcess(arguments, 0, status, "")
                return subprocess.CompletedProcess(arguments, 0, output, "")

            resolutions = []
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")

            def resolver(preference):
                resolutions.append(preference)
                return runtime

            service = ContainerService(runner, resolver)
            service.tunnels.runner = runner
            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                _availability, observations = service.inspect_all_with_runtime(settings)

            self.assertEqual(
                {name: item.status for name, item in observations.items()},
                {"alpha": "connected", "beta": "connected", "gamma": "connected"},
            )
            self.assertEqual(len(resolutions), 1)
            self.assertEqual(len(calls), 4)
            self.assertEqual(sum("exec" in call for call in calls), 3)

    def test_running_names_uses_one_inspection_and_never_reads_failure_as_stopped(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            output = "\n".join(
                [
                    self.batch_line("alpha", {"Status": "running", "Running": True}),
                    self.batch_line("gamma", {"Status": "exited", "Running": False}),
                ]
            )
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess(
                        [], 1, output, "Error: No such container: tunnelboard-beta\n"
                    ),
                    subprocess.CompletedProcess([], 1, "", "Cannot connect to the daemon\n"),
                ]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            self.assertEqual(service.running_names(settings), ("alpha",))
            self.assertEqual(len(runner.calls), 1)
            with self.assertRaises(ContainerInspectionError):
                service.running_names(settings)

    def test_a_batched_result_is_keyed_by_reported_name_not_output_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            output = "\n".join(
                [
                    self.batch_line(
                        "gamma",
                        {"Status": "running", "Running": True, "Health": {"Status": "healthy"}},
                        restart_count=4,
                    ),
                    self.batch_line("beta", {"Status": "exited", "Running": False, "ExitCode": 1}),
                    self.batch_line("alpha", {"Status": "exited", "Running": False, "ExitCode": 0}),
                ]
            )
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, output, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            service.tunnels.status = lambda _settings, _client, **_kwargs: DriverStatus(None)

            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                _availability, observations = service.inspect_all_with_runtime(settings)

            self.assertEqual(observations["alpha"].status, "stopped")
            self.assertEqual(observations["beta"].status, "failed")
            self.assertEqual(observations["gamma"].status, "connected")
            # The batch carried the restart count: no second call for a running one.
            self.assertEqual(observations["gamma"].restart_count, 4)
            self.assertEqual(len(runner.calls), 1)

    def test_an_untrusted_container_in_a_batch_is_reported_on_its_own(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            output = "\n".join(
                [
                    self.batch_line(
                        "alpha",
                        {"Status": "running", "Running": True},
                        image="sha256:" + "b" * 64,
                    ),
                    self.batch_line("beta", {"Status": "exited", "Running": False, "ExitCode": 0}),
                    self.batch_line("gamma", {"Status": "exited", "Running": False, "ExitCode": 0}),
                ]
            )
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, output, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            _availability, observations = service.inspect_all_with_runtime(settings)

            self.assertEqual(observations["alpha"].status, "untrusted")
            self.assertEqual(observations["alpha"].identity, "foreign_image")
            self.assertTrue(observations["alpha"].container_running)
            self.assertEqual(observations["beta"].identity, "ours")
            self.assertEqual(observations["gamma"].identity, "ours")

    def test_an_older_image_reports_whether_its_endpoint_accepts(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary, names=("alpha",))
            output = self.batch_line(
                "alpha", {"Status": "running", "Running": True}, image="sha256:" + "b" * 64
            )
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, output, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            with patch("tunnelboard.containers.socks5_reachable", return_value=True):
                _availability, observations = service.inspect_all_with_runtime(settings)

            self.assertEqual(observations["alpha"].identity, "foreign_image")
            self.assertTrue(observations["alpha"].socks_reachable)
            self.assertIsNone(observations["alpha"].driver_state)

    def test_a_name_reported_twice_or_not_requested_is_not_trusted(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            stopped = {"Status": "exited", "Running": False, "ExitCode": 0}
            output = "\n".join(
                [
                    self.batch_line("alpha", stopped),
                    self.batch_line("alpha", stopped),
                    self.batch_line("delta", stopped),
                    "not json",
                    self.batch_line("beta", stopped),
                ]
            )
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, output, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            _availability, observations = service.inspect_all_with_runtime(settings)

            self.assertEqual(set(observations), {"alpha", "beta", "gamma"})
            self.assertEqual(observations["alpha"].status, "unknown")
            self.assertEqual(observations["beta"].identity, "ours")
            self.assertEqual(observations["gamma"].identity, "missing")

    def counting_service(self, runner, now):
        resolved = []
        runtime = RuntimeAdapter("docker", "docker", "docker-engine")

        def resolver(preference):
            resolved.append(preference)
            return runtime

        return ContainerService(runner, resolver, clock=lambda: now[0]), resolved

    def test_the_observation_path_reuses_its_runtime_until_the_cache_expires(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            now = [100.0]
            service, resolved = self.counting_service(RecordingRunner(), now)

            service.inspect_all_with_runtime(settings)
            now[0] += 9.9
            availability, _observations = service.inspect_all_with_runtime(settings)
            self.assertTrue(availability.ready)
            self.assertEqual(len(resolved), 1)

            now[0] += 0.1
            service.inspect_all_with_runtime(settings)
            self.assertEqual(len(resolved), 2)

    def test_a_failed_batch_drops_the_cached_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            now = [100.0]
            runner = RecordingRunner(
                [
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess(
                        [], 1, "", "Cannot connect to the Docker daemon.\n"
                    ),
                ]
            )
            service, resolved = self.counting_service(runner, now)

            service.inspect_all_with_runtime(settings)
            service.inspect_all_with_runtime(settings)
            self.assertEqual(len(resolved), 1)
            service.inspect_all_with_runtime(settings)
            self.assertEqual(len(resolved), 2)

    def test_a_failed_batch_repeats_the_last_confirmed_observation_for_a_bounded_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            stopped = {"Status": "exited", "Running": False, "ExitCode": 0}
            confirmed = subprocess.CompletedProcess(
                [], 0,
                "\n".join(self.batch_line(name, stopped) for name in ("alpha", "beta", "gamma")),
                "",
            )
            failed = subprocess.CompletedProcess(
                [], 1, "", "Cannot connect to the Docker daemon.\n"
            )
            runner = RecordingRunner([confirmed] + [failed] * 4)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            _availability, first = service.inspect_all_with_runtime(settings)
            self.assertEqual(first["alpha"].identity, "ours")
            self.assertFalse(first["alpha"].inspection_failed)
            for _poll in range(3):
                _availability, repeated = service.inspect_all_with_runtime(settings)
                self.assertTrue(repeated["alpha"].inspection_failed)
                self.assertEqual(repeated["alpha"].identity, "ours")
                self.assertEqual(repeated["alpha"].status, "stopped")
            _availability, exhausted = service.inspect_all_with_runtime(settings)
            self.assertEqual(exhausted["alpha"].status, "unknown")
            self.assertTrue(exhausted["alpha"].inspection_failed)
            self.assertNotEqual(exhausted["alpha"].identity, "missing")

    def test_a_failed_batch_with_nothing_confirmed_is_unknown_not_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            runner = RecordingRunner(
                [subprocess.CompletedProcess([], 1, "", "Cannot connect to the Docker daemon.\n")]
            )
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)

            _availability, observations = service.inspect_all_with_runtime(settings)

            for name in ("alpha", "beta", "gamma"):
                self.assertEqual(observations[name].status, "unknown")
                self.assertEqual(observations[name].identity, "unknown")
                self.assertTrue(observations[name].inspection_failed)

    def test_missing_names_alone_keep_the_cached_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            now = [100.0]
            missing = subprocess.CompletedProcess(
                [], 1, "", "Error response from daemon: No such container: tunnelboard-alpha\n"
            )
            service, resolved = self.counting_service(RecordingRunner([missing, missing]), now)

            service.inspect_all_with_runtime(settings)
            service.inspect_all_with_runtime(settings)

            self.assertEqual(len(resolved), 1)

    def test_an_unavailable_runtime_is_detected_again_on_every_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            resolved = []

            def resolver(preference):
                resolved.append(preference)
                raise RuntimeUnavailableError(
                    [RuntimeFailure("docker", "stopped", "daemon not running", "docker")]
                )

            service = ContainerService(RecordingRunner(), resolver, clock=lambda: 100.0)

            first, _observations = service.inspect_all_with_runtime(settings)
            service.inspect_all_with_runtime(settings)

            self.assertEqual(first.state, "stopped")
            self.assertEqual(len(resolved), 2)

    def test_lifecycle_identity_and_diagnostics_paths_never_read_the_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            client = settings.clients[0]
            now = [100.0]
            runner = RecordingRunner()
            service, resolved = self.counting_service(runner, now)
            operations = {
                "start": lambda: service.start(settings, client),
                "stop": lambda: service.stop(settings, client),
                "restart": lambda: service.restart(settings, client),
                "remove": lambda: service.remove(settings, client),
                "stop_named_many": lambda: service.stop_named_many(settings, (client,)),
                "runtime_availability": lambda: service.runtime_availability(settings),
            }
            for name, operation in operations.items():
                with self.subTest(operation=name):
                    service.inspect_all_with_runtime(settings)
                    before = len(resolved)
                    service.inspect_all_with_runtime(settings)
                    self.assertEqual(len(resolved), before)

                    operation()
                    self.assertGreater(len(resolved), before)
                    # The operation also dropped the cache: the next observation
                    # detects the runtime again instead of trusting the old answer.
                    after_operation = len(resolved)
                    service.inspect_all_with_runtime(settings)
                    self.assertEqual(len(resolved), after_operation + 1)

            service.inspect_all_with_runtime(settings)
            before = len(resolved)
            service.identify(settings, client, RuntimeAdapter("docker", "docker", "docker-engine"))
            with self.assertRaises(TunnelBoardError):
                service.diagnostic_command(settings, client, ["true"])
            self.assertGreater(len(resolved), before)

    def test_an_invalidation_during_detection_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = self.make_batch_settings(temporary)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            resolved = []
            service = None

            def resolver(preference):
                resolved.append(preference)
                if len(resolved) == 1:
                    # A lifecycle operation starts while this detection runs.
                    service.invalidate_runtime_cache()
                return runtime

            service = ContainerService(RecordingRunner(), resolver, clock=lambda: 100.0)

            service.inspect_all_with_runtime(settings)
            service.inspect_all_with_runtime(settings)

            self.assertEqual(len(resolved), 2)

    def test_an_image_that_was_never_built_here_is_never_trusted(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings, client = self.make_settings(temporary)
            state = inspection({"Status": "running", "Running": True})
            runner = RecordingRunner([subprocess.CompletedProcess([], 0, state, "")])
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            service = ContainerService(runner, lambda _preference: runtime)
            self.assertEqual(service.inspect(settings, client).identity, "foreign_image")


if __name__ == "__main__":
    unittest.main()
