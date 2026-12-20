# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.images import record_store
from tunnelboard.runtime import RuntimeAdapter
from tunnelboard.uninstall_cleanup import cleanup_managed_runtime


TRUSTED_IMAGE = "sha256:" + "a" * 64


def write_config(root: Path) -> None:
    (root / "clients/alpha").mkdir(parents=True)
    (root / "clients/alpha/alpha.ovpn").write_text(
        "client\nremote 192.0.2.10 1194\n", encoding="utf-8"
    )
    (root / "clients.json").write_text(
        json.dumps(
            {
                "sing_box": {
                    "version": "1.13.14",
                    "tun_address": "172.19.0.1/30",
                    "tun_mtu": 1500,
                    "public_dns": "https://1.1.1.1/dns-query",
                    "clash_api": "127.0.0.1:9090",
                    "block_quic": True,
                },
                "container_runtime": "docker",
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
        ),
        encoding="utf-8",
    )


class CleanupRunner:
    def __init__(self, *, container_image: str = TRUSTED_IMAGE, diagnostics: str = ""):
        self.calls = []
        self.container_image = container_image
        self.diagnostics = diagnostics

    def __call__(self, arguments):
        command = list(arguments)
        self.calls.append(command)
        if command[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, TRUSTED_IMAGE + "\n", "")
        if command[1] == "ps":
            return subprocess.CompletedProcess(command, 0, self.diagnostics, "")
        if command[1] == "inspect":
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "state": {"Status": "running"},
                        "image": self.container_image,
                        "labels": {
                            "com.docker.compose.project": "tunnelboard-alpha"
                        },
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(command, 0, "", "")


class UninstallCleanupTestCase(unittest.TestCase):
    def test_cleanup_removes_only_proven_container_and_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("openvpn", TRUSTED_IMAGE)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner()

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(result.containers_removed, ("tunnelboard-alpha",))
            self.assertEqual(result.images_removed, ("tunnelboard/openvpn:1",))
            self.assertIn(
                ["docker", "rm", "--force", "tunnelboard-alpha"], runner.calls
            )
            self.assertIn(
                ["docker", "image", "rm", "tunnelboard/openvpn:1"], runner.calls
            )
            self.assertIsNone(record_store(root).entry("openvpn"))

    def test_cleanup_removes_labelled_diagnostics_containers_before_drivers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner(
                diagnostics="tunnelboard-diag-alpha-0123abcd\nunrelated\n"
            )

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(
                result.containers_removed,
                ("tunnelboard-diag-alpha-0123abcd", "tunnelboard-alpha"),
            )
            self.assertIn(
                ["docker", "rm", "--force", "tunnelboard-diag-alpha-0123abcd"],
                runner.calls,
            )
            self.assertFalse(
                any("unrelated" in command for command in runner.calls)
            )

    def test_cleanup_removes_the_recorded_shared_base_after_the_drivers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("base", "sha256:" + "f" * 64, layers="sha256:" + "f" * 64)
            record_store(root).record(
                "openvpn", TRUSTED_IMAGE, base_layers="sha256:" + "f" * 64
            )
            record_store(root).record(
                "diagnostics", "sha256:" + "d" * 64, base_layers="sha256:" + "f" * 64
            )
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner()

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(
                result.images_removed,
                (
                    "tunnelboard/openvpn:1",
                    "tunnelboard/diagnostics:1",
                    "tunnelboard/base:1",
                ),
            )
            self.assertIsNone(record_store(root).entry("base"))
            self.assertIsNone(record_store(root).entry("diagnostics"))

    def test_cleanup_removes_a_configured_container_with_a_replaced_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("openvpn", TRUSTED_IMAGE)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner(container_image="sha256:" + "b" * 64)

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(result.foreign_resources_preserved, ())
            self.assertIn(
                ["docker", "rm", "--force", "tunnelboard-alpha"], runner.calls
            )
            self.assertIn(
                ["docker", "image", "rm", "tunnelboard/openvpn:1"], runner.calls
            )

    def test_cleanup_without_user_configuration_is_a_noop(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)

            result = cleanup_managed_runtime(
                paths,
                runtime_resolver=lambda _preference: self.fail("runtime was resolved"),
            )

            self.assertEqual(result.containers_removed, ())
            self.assertEqual(result.images_removed, ())


if __name__ == "__main__":
    unittest.main()
