# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.core import build_sing_box_config, load_settings, sha256_file
from tunnelboard.errors import ServiceSetupError, TunnelBoardError
from tunnelboard.route_apply import RouteApplyService, _optional_json_object
from tunnelboard.routing_service import routing_service_config_sha256


def config(install_path: Path):
    return {
        "sing_box": {
            "version": "1.14.10",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
            "install_path": str(install_path),
        },
            "container_runtime": "auto",
        "clients": [],
    }


class RouteApplyTestCase(unittest.TestCase):
    def test_optional_generated_state_treats_permission_failure_as_missing(self):
        class UnreadablePath:
            def read_text(self, *, encoding):
                raise PermissionError("denied")

        self.assertEqual(_optional_json_object(UnreadablePath()), {})

    def test_sha256_treats_permission_failure_as_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "generated.json"
            source.write_text("{}", encoding="utf-8")
            with patch.object(Path, "open", side_effect=PermissionError("denied")):
                self.assertIsNone(sha256_file(source))

    def test_apply_rebuilds_validates_installs_reloads_and_records_current_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            source = root / "clients.json"
            document = config(target)
            document["clients"] = [
                {
                    "name": "alpha",
                    "index": 1,
                    "driver": "openvpn",
                    "config": "alpha.ovpn",
                    "routes": [{"type": "network", "value": "198.51.100.0/24"}],
                    "internal_dns": None,
                    "test_hosts": [],
                    "databases": [],
                }
            ]
            source.write_text(json.dumps(document), encoding="utf-8")
            profile = root / "clients/alpha/alpha.ovpn"
            profile.parent.mkdir(parents=True)
            profile.write_text("client\nremote 192.0.2.1 1194\n", encoding="utf-8")
            calls: list[str] = []

            def generator(settings, skip_host_checks):
                self.assertFalse(skip_host_checks)
                self.assertEqual(settings.clients[0].routes[0].type, "network")
                calls.append("generate")
                generated = root / "generated/sing-box/config.json"
                generated.parent.mkdir(parents=True)
                generated.write_text(
                    json.dumps(build_sing_box_config(settings)), encoding="utf-8"
                )
                (root / "generated/manifest.json").write_text(
                    json.dumps(
                        {
                            "source_sha256": sha256_file(source),
                            "host_checks_passed": True,
                        }
                    ),
                    encoding="utf-8",
                )

            def installer(settings):
                calls.append("install")
                settings.install_path.parent.mkdir(parents=True)
                settings.install_path.write_bytes(
                    (root / "generated/sing-box/config.json").read_bytes()
                )

            service = RouteApplyService(
                generator=generator,
                installer=installer,
                reloader=lambda _settings: calls.append("reload"),
                verifier=lambda _settings: calls.append("verify"),
            )

            applied = service.apply(source)

            self.assertEqual(calls, ["generate", "install", "reload", "verify"])
            self.assertFalse(applied.pending)
            self.assertTrue(applied.source_current)

    def test_explicit_route_type_change_marks_the_source_pending(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir(parents=True)
            source = root / "clients.json"
            document = config(target)
            document["clients"] = [
                {
                    "name": "alpha",
                    "index": 1,
                    "driver": "openvpn",
                    "config": "alpha.ovpn",
                    "routes": [{"type": "ip", "value": "198.51.100.0"}],
                    "internal_dns": None,
                    "test_hosts": [],
                    "databases": [],
                }
            ]
            source.write_text(json.dumps(document), encoding="utf-8")
            profile = root / "clients/alpha/alpha.ovpn"
            profile.parent.mkdir(parents=True)
            profile.write_text("client\nremote 192.0.2.1 1194\n", encoding="utf-8")
            rendered = json.dumps(build_sing_box_config(load_settings(source)))
            target.write_text(rendered, encoding="utf-8")
            generated = root / "generated/sing-box/config.json"
            generated.parent.mkdir(parents=True)
            generated.write_text(rendered, encoding="utf-8")
            (root / "generated/manifest.json").write_text(
                json.dumps(
                    {
                        "source_sha256": sha256_file(source),
                        "host_checks_passed": True,
                    }
                ),
                encoding="utf-8",
            )
            service = RouteApplyService()
            self.assertFalse(service.status(source).pending)

            document["clients"][0]["routes"] = [
                {"type": "network", "value": "198.51.100.0/32"}
            ]
            source.write_text(json.dumps(document), encoding="utf-8")

            self.assertTrue(service.status(source).pending)

    def test_reload_failure_restores_previous_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir()
            target.write_bytes(b"old config")
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            reloads = 0

            def generator(settings, skip_host_checks):
                self.assertFalse(skip_host_checks)

            def installer(settings):
                settings.install_path.write_bytes(b"new config")

            def reloader(_settings):
                nonlocal reloads
                reloads += 1
                if reloads == 1:
                    raise TunnelBoardError("reload failed")

            service = RouteApplyService(
                generator=generator,
                installer=installer,
                reloader=reloader,
            )
            with self.assertRaisesRegex(TunnelBoardError, "reload failed"):
                service.apply(source)

            self.assertEqual(target.read_bytes(), b"old config")
            self.assertEqual(reloads, 2)

    def test_first_activation_failure_stops_service_after_removing_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir()
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            stopped = []

            def installer(settings):
                settings.install_path.write_bytes(b"new config")

            def reloader(_settings):
                raise TunnelBoardError("reload failed")

            service = RouteApplyService(
                generator=lambda _settings, skip_host_checks: None,
                installer=installer,
                reloader=reloader,
                deactivator=lambda settings: stopped.append(settings.install_path),
            )
            with self.assertRaisesRegex(TunnelBoardError, "reload failed"):
                service.apply(source)

            self.assertFalse(target.exists())
            self.assertEqual(stopped, [target])

    def test_exclusion_plan_reaches_the_generator_only_when_present(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir()
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            received = []

            def generator(_settings, skip_host_checks, **options):
                self.assertFalse(skip_host_checks)
                received.append(options)

            service = RouteApplyService(
                generator=generator,
                installer=lambda settings: settings.install_path.write_bytes(b"new"),
                reloader=lambda _settings: None,
                verifier=lambda _settings: None,
            )
            service.apply(source)
            service.apply(
                source,
                transport_exclusions=("203.0.113.10",),
                preserve_runtime=("alpha",),
            )

            self.assertEqual(
                received,
                [
                    {},
                    {"transport_exclusions": ("203.0.113.10",), "preserve_runtime": ("alpha",)},
                ],
            )

    def test_service_setup_failure_does_not_repeat_setup_during_rollback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir()
            target.write_bytes(b"old config")
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            reloads = 0

            def installer(settings):
                settings.install_path.write_bytes(b"new config")

            def reloader(_settings):
                nonlocal reloads
                reloads += 1
                raise ServiceSetupError("authorization failed")

            service = RouteApplyService(
                generator=lambda _settings, skip_host_checks: None,
                installer=installer,
                reloader=reloader,
            )

            with self.assertRaisesRegex(ServiceSetupError, "authorization failed"):
                service.apply(source)

            self.assertEqual(target.read_bytes(), b"old config")
            self.assertEqual(reloads, 1)

    def test_activation_timeout_includes_the_latest_native_service_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir(parents=True)
            target.write_text("{}", encoding="utf-8")
            generated = root / "generated/sing-box/config.json"
            generated.parent.mkdir(parents=True)
            generated.write_text("{}", encoding="utf-8")
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            service = RouteApplyService(activation_timeout=0)

            with (
                patch("tunnelboard.route_apply.native_service_logs") as logs,
                self.assertRaisesRegex(
                    TunnelBoardError, "FATAL invalid runtime configuration"
                ),
            ):
                logs.return_value.last_error = "FATAL invalid runtime configuration"
                service._verify_activation(load_settings(source))

    def test_activation_requires_the_service_reported_readiness_conjunction(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            target.parent.mkdir(parents=True)
            target.write_text("{}", encoding="utf-8")
            generated = root / "generated/sing-box/config.json"
            generated.parent.mkdir(parents=True)
            generated.write_text(
                json.dumps({"label": "routing configuration"}, indent=2) + "\n",
                encoding="utf-8",
            )
            target.write_bytes(generated.read_bytes())
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            service = RouteApplyService(activation_timeout=0.1)
            service_hash = routing_service_config_sha256(
                json.loads(generated.read_text(encoding="utf-8"))
            )
            self.assertNotEqual(service_hash, sha256_file(generated))
            inspection = type(
                "Inspection",
                (),
                {
                    "status": "ready",
                    "details": {
                        "config_sha256": service_hash,
                        "tun_ready": True,
                        "controller_ready": True,
                        "endpoint_ready": True,
                    },
                },
            )()
            manager = type("Manager", (), {"inspect": lambda self: inspection})()

            with patch(
                "tunnelboard.route_apply.native_service_manager",
                return_value=manager,
            ):
                service._verify_activation(load_settings(source))


if __name__ == "__main__":
    unittest.main()


def vpn_client(name, index, *, subnets, aliases=None):
    alias_by_address = {
        item["address"]: item["name"] for item in (aliases or [])
    }
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": [
            {
                "type": "ip" if value.endswith(("/32", "/128")) else "network",
                "value": value.split("/", 1)[0]
                if value.endswith(("/32", "/128"))
                else value,
                **(
                    {"alias": alias_by_address[value.split("/", 1)[0]]}
                    if value.split("/", 1)[0] in alias_by_address
                    else {}
                ),
            }
            for value in subnets
        ],
        "internal_dns": None,
        "test_hosts": [],
        "databases": [],
    }


class PendingClientsTestCase(unittest.TestCase):
    """Pending apply is per connection: adding one must not flag the others."""

    def build(self, temporary, clients):
        root = Path(temporary)
        target = root / "installed/config.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        source = root / "clients.json"
        document = config(target)
        document["clients"] = clients
        source.write_text(json.dumps(document), encoding="utf-8")
        for client in clients:
            profile = root / "clients" / client["name"] / client["config"]
            profile.parent.mkdir(parents=True, exist_ok=True)
            profile.write_text(
                "client\nremote 192.0.2.1 1194\n", encoding="utf-8"
            )
        return source, target

    def install_current(self, source, target):
        from tunnelboard.core import build_sing_box_config

        target.write_text(
            json.dumps(build_sing_box_config(load_settings(source))), encoding="utf-8"
        )

    def test_nothing_is_pending_when_the_installed_config_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = self.build(
                temporary,
                [
                    vpn_client("alpha", 1, subnets=["10.1.0.0/24"]),
                    vpn_client("beta", 2, subnets=["10.2.0.0/24"]),
                ],
            )
            self.install_current(source, target)

            self.assertEqual(RouteApplyService().pending_clients(source), ())

    def test_adding_a_connection_does_not_flag_the_existing_one(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = self.build(
                temporary, [vpn_client("alpha", 1, subnets=["10.1.0.0/24"])]
            )
            self.install_current(source, target)
            document = json.loads(source.read_text(encoding="utf-8"))
            document["clients"].append(vpn_client("beta", 2, subnets=["10.2.0.0/24"]))
            source.write_text(json.dumps(document), encoding="utf-8")
            (Path(temporary) / "clients/beta").mkdir(parents=True, exist_ok=True)
            (Path(temporary) / "clients/beta/beta.ovpn").write_text(
                "client\nremote 192.0.2.2 1194\n", encoding="utf-8"
            )

            self.assertEqual(RouteApplyService().pending_clients(source), ("beta",))

    def test_editing_one_connection_routes_flags_only_that_connection(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = self.build(
                temporary,
                [
                    vpn_client("alpha", 1, subnets=["10.1.0.0/24"]),
                    vpn_client("beta", 2, subnets=["10.2.0.0/24"]),
                ],
            )
            self.install_current(source, target)
            document = json.loads(source.read_text(encoding="utf-8"))
            document["clients"][1]["routes"] = [
                {"type": "network", "value": "10.2.0.0/24"},
                {"type": "network", "value": "10.9.0.0/24"},
            ]
            source.write_text(json.dumps(document), encoding="utf-8")

            self.assertEqual(RouteApplyService().pending_clients(source), ("beta",))

    def test_a_connection_with_no_routes_is_never_pending(self):
        # Its outbound is missing from the installed configuration, which is true and
        # useless: there is no routing of its own to be in or out of effect, and saying
        # otherwise asks the operator to restart a privileged service for nothing.
        with tempfile.TemporaryDirectory() as temporary:
            source, target = self.build(
                temporary, [vpn_client("alpha", 1, subnets=["10.1.0.0/24"])]
            )
            self.install_current(source, target)
            document = json.loads(source.read_text(encoding="utf-8"))
            document["clients"].append(vpn_client("beta", 2, subnets=[]))
            source.write_text(json.dumps(document), encoding="utf-8")
            (Path(temporary) / "clients/beta").mkdir(parents=True, exist_ok=True)
            (Path(temporary) / "clients/beta/beta.ovpn").write_text(
                "client\nremote 192.0.2.2 1194\n", encoding="utf-8"
            )

            self.assertEqual(RouteApplyService().pending_clients(source), ())
            self.assertFalse(
                RouteApplyService().has_pending_route_changes(source)
            )

    def test_removing_the_last_route_marks_the_connection_pending(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = self.build(
                temporary, [vpn_client("alpha", 1, subnets=["10.1.0.0/24"])]
            )
            self.install_current(source, target)
            document = json.loads(source.read_text(encoding="utf-8"))
            document["clients"][0]["routes"] = []
            source.write_text(json.dumps(document), encoding="utf-8")

            self.assertEqual(RouteApplyService().pending_clients(source), ("alpha",))
            self.assertTrue(
                RouteApplyService().has_pending_route_changes(source)
            )

    def test_removing_a_connection_keeps_its_installed_routes_pending(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, target = self.build(
                temporary, [vpn_client("alpha", 1, subnets=["10.1.0.0/24"])]
            )
            self.install_current(source, target)
            document = json.loads(source.read_text(encoding="utf-8"))
            document["clients"] = []
            source.write_text(json.dumps(document), encoding="utf-8")

            self.assertEqual(RouteApplyService().pending_clients(source), ())
            self.assertTrue(
                RouteApplyService().has_pending_route_changes(source)
            )

    def test_every_client_is_pending_without_an_installed_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, _target = self.build(
                temporary,
                [
                    vpn_client("alpha", 1, subnets=["10.1.0.0/24"]),
                    vpn_client("beta", 2, subnets=["10.2.0.0/24"]),
                ],
            )

            self.assertEqual(
                RouteApplyService().pending_clients(source), ("alpha", "beta")
            )
