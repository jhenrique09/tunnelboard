import json
import tempfile
import unittest
from pathlib import Path

from vpnhub.errors import VpnHubError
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

            def reloader():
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


if __name__ == "__main__":
    unittest.main()
