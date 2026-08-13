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
            "version": "1.13.12",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
            "install_path": str(install_path),
        },
        "gluetun": {"image": "qmcgaw/gluetun:v3.41.3"},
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
