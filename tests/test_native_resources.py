# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import native_resources
from tunnelboard.desktop_packaging import write_json


class NativeDevelopmentResourcesTestCase(unittest.TestCase):
    def test_checkout_payload_is_built_once_and_rebuilt_after_go_source_changes(self):
        calls = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "routing-service"
            source.mkdir()
            go_source = source / "main.go"
            go_source.write_text("package main\n", encoding="utf-8")
            (root / "clients.example.json").write_text(
                json.dumps({"sing_box": {"version": "1.13.14"}}),
                encoding="utf-8",
            )

            def assemble(*, output_directory, target, commit, sing_box_version, **_options):
                calls.append((target.name, commit, sing_box_version))
                output_directory.mkdir(parents=True)
                windows = target.system == "Windows"
                service_name = "tunnelboard-routing-service.exe" if windows else "tunnelboard-routing-service"
                sing_box_name = "sing-box.exe" if windows else "sing-box"
                service = f"service-{len(calls)}".encode()
                sing_box = b"sing-box"
                (output_directory / service_name).write_bytes(service)
                (output_directory / sing_box_name).write_bytes(sing_box)
                target_name = {
                    "macos-arm64": "darwin/arm64",
                    "macos-x86_64": "darwin/amd64",
                    "linux-x86_64": "linux/amd64",
                    "linux-arm64": "linux/arm64",
                    "windows-x86_64": "windows/amd64",
                    "windows-arm64": "windows/arm64",
                }[target.name]
                document = {
                    "schema_version": 1,
                    "service_protocol_version": 1,
                    "target": target_name,
                    "source_commit": commit,
                    "routing_service": {
                        "name": "TunnelBoard Routing Service",
                        "filename": service_name,
                        "version": "18",
                        "target": target_name,
                        "size": len(service),
                        "sha256": hashlib.sha256(service).hexdigest(),
                    },
                    "sing_box": {
                        "name": "sing-box",
                        "filename": sing_box_name,
                        "version": sing_box_version,
                        "target": target_name,
                        "size": len(sing_box),
                        "sha256": hashlib.sha256(sing_box).hexdigest(),
                    },
                }
                write_json(output_directory / "routing-service.manifest.json", document)
                return document

            with patch.object(
                native_resources,
                "source_commit",
                return_value="a" * 40,
            ), patch.object(
                native_resources,
                "prepare_native_routing_resources",
                side_effect=assemble,
            ):
                self.assertTrue(
                    native_resources.prepare_development_native_resources(root)
                )
                self.assertFalse(
                    native_resources.prepare_development_native_resources(root)
                )
                go_source.write_text("package main\n// changed\n", encoding="utf-8")
                self.assertTrue(
                    native_resources.prepare_development_native_resources(root)
                )

            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][1:], ("a" * 40, "1.13.14"))
            catalogue = json.loads(
                (root / "native/routing-service/routing-service.manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(catalogue["routing_service"]["version"], "18")
            self.assertIn("development_source_sha256", catalogue)


if __name__ == "__main__":
    unittest.main()
