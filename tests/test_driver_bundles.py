# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import gzip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.driver_bundles import build_driver_bundles, driver_source_hashes
from tunnelboard.drivers import DRIVERS_BY_KIND
from tunnelboard.errors import TunnelBoardError
from tunnelboard.runtime import RuntimeAdapter


IMAGE_ID = "sha256:" + "a" * 64


class DriverBundlesTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.output = self.root / "output"
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")

    def tearDown(self):
        self.temporary.cleanup()

    def prepare_sources(self, kind="openvpn"):
        for relative in (
            "drivers/agent/src",
            "drivers/contract/src",
            "drivers/images/base",
            f"drivers/plugins/{kind}/src",
            f"drivers/images/{kind}",
        ):
            directory = self.root / relative
            directory.mkdir(parents=True)
            (directory / "source.txt").write_text(relative, encoding="utf-8")

    def test_source_hashes_cover_each_reviewed_build_subtree(self):
        self.prepare_sources()
        ignored = self.root / "drivers/agent/src/__pycache__/ignored.pyc"
        ignored.parent.mkdir()
        ignored.write_bytes(b"ignored")

        hashes = driver_source_hashes(self.root, DRIVERS_BY_KIND["openvpn"])

        self.assertEqual(len(hashes), 5)
        # Every driver builds FROM the shared base, so its sources count too.
        self.assertIn("drivers/images/base/source.txt", hashes)
        self.assertTrue(all(value.isalnum() and len(value) == 64 for value in hashes.values()))
        self.assertFalse(any("__pycache__" in name for name in hashes))

    def test_unsupported_target_is_rejected_before_runtime_work(self):
        with self.assertRaisesRegex(TunnelBoardError, "unsupported desktop target"):
            build_driver_bundles(
                root=self.root,
                output_directory=self.output,
                release_version="1.0",
                host_target="windows-i686",
                runtime=self.runtime,
                commit="b" * 40,
            )

    def test_build_exports_without_registry_and_writes_a_verified_manifest(self):
        self.prepare_sources()
        driver = DRIVERS_BY_KIND["openvpn"]
        commands = []

        def runner(arguments):
            command = list(arguments)
            commands.append(command)
            if "save" in command:
                archive = Path(command[command.index("--output") + 1])
                archive.write_bytes(b"docker archive")
                return subprocess.CompletedProcess(command, 0, "", "")
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch("tunnelboard.driver_bundles.DRIVERS", (driver,)), patch(
            "tunnelboard.driver_bundles.build_local_image", return_value=IMAGE_ID
        ), patch(
            "tunnelboard.driver_bundles.runtime_image_identity",
            return_value=(IMAGE_ID, "linux/arm64"),
        ):
            manifest_path = build_driver_bundles(
                root=self.root,
                output_directory=self.output,
                release_version="1.0",
                host_target="macos-arm64",
                runtime=self.runtime,
                runner=runner,
                commit="b" * 40,
            )

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        archive = self.output / manifest["images"][0]["archive_name"]
        with gzip.open(archive, "rb") as stream:
            self.assertEqual(stream.read(), b"docker archive")
        flattened = [item for command in commands for item in command]
        self.assertIn("save", flattened)
        self.assertNotIn("pull", flattened)
        self.assertNotIn("push", flattened)
        self.assertEqual(manifest["host_target"], "macos-arm64")
        self.assertEqual(manifest["images"][0]["image_platform"], "linux/arm64")
