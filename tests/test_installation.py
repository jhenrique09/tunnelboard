import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from vpnhub.installation import install_configured_sing_box
from vpnhub.singbox import InstallationResult


CONFIG = {
    "sing_box": {
        "version": "1.13.12",
        "tun_address": "172.19.0.1/30",
        "tun_mtu": 1500,
        "public_dns": "https://1.1.1.1/dns-query",
        "clash_api": "127.0.0.1:9090",
        "block_quic": True,
    },
    "gluetun": {"image": "qmcgaw/gluetun:v3.41.3"},
    "container_runtime": "auto",
    "clients": [],
}


class ConfiguredInstallationTestCase(unittest.TestCase):
    def test_candidate_version_and_generated_config_are_verified(self):
        calls = []

        def runner(arguments):
            calls.append(list(arguments))
            if arguments[-1] == "version":
                return subprocess.CompletedProcess(
                    arguments, 0, "sing-box version 1.13.12\n", ""
                )
            generated = Path(arguments[-1])
            self.assertEqual(json.loads(generated.read_text())["route"]["rules"][0]["action"], "sniff")
            return subprocess.CompletedProcess(arguments, 0, "", "")

        def installer(root, version, verifier):
            candidate = root / "candidate-sing-box"
            candidate.write_bytes(b"candidate")
            verifier(candidate)
            return InstallationResult(version, candidate, "asset.tar.gz", "a" * 64)

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "clients.json"
            config.write_text(json.dumps(CONFIG), encoding="utf-8")
            result = install_configured_sing_box(
                config, installer=installer, runner=runner
            )

        self.assertEqual(result.version, "1.13.12")
        self.assertEqual(calls[0][-1], "version")
        self.assertEqual(calls[1][1:3], ["check", "-c"])


if __name__ == "__main__":
    unittest.main()
