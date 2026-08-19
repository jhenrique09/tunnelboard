import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpnhub.core import load_settings
from vpnhub.errors import ServiceSetupError, VpnHubError
from vpnhub.route_apply import RouteApplyService


def config(install_path: Path):
    return {
        "sing_box": {
            "version": "1.13.14",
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
                    raise VpnHubError("reload failed")

            service = RouteApplyService(
                generator=generator,
                installer=installer,
                reloader=reloader,
            )
            with self.assertRaisesRegex(VpnHubError, "reload failed"):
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
                raise VpnHubError("reload failed")

            service = RouteApplyService(
                generator=lambda _settings, skip_host_checks: None,
                installer=installer,
                reloader=reloader,
                deactivator=lambda settings: stopped.append(settings.install_path),
            )
            with self.assertRaisesRegex(VpnHubError, "reload failed"):
                service.apply(source)

            self.assertFalse(target.exists())
            self.assertEqual(stopped, [target])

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
        self.enterContext(patch("vpnhub.services.platform.system", return_value="Linux"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "installed/config.json"
            source = root / "clients.json"
            source.write_text(json.dumps(config(target)), encoding="utf-8")
            log_directory = root / "data/logs"
            log_directory.mkdir(parents=True)
            (log_directory / "sing-box.log").write_text(
                "FATAL invalid runtime configuration\n", encoding="utf-8"
            )
            service = RouteApplyService(activation_timeout=0)

            with self.assertRaisesRegex(
                VpnHubError, "FATAL invalid runtime configuration"
            ):
                service._verify_activation(load_settings(source))

    def test_macos_activation_uses_the_local_api_as_readiness_signal(self):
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
            service = RouteApplyService(activation_timeout=0.1)

            with (
                patch("vpnhub.route_apply.platform.system", return_value="Darwin"),
                patch("vpnhub.route_apply.socket_reachable", return_value=True),
                patch("vpnhub.route_apply.tun_interface_state") as tun_state,
            ):
                service._verify_activation(load_settings(source))

            tun_state.assert_not_called()


if __name__ == "__main__":
    unittest.main()


def vpn_client(name, index, *, subnets, aliases=None):
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "domains": [],
        "internal_dns": None,
        "subnets": subnets,
        "aliases": aliases or [],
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
        from vpnhub.core import build_sing_box_config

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
            document["clients"][1]["subnets"] = ["10.2.0.0/24", "10.9.0.0/24"]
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
