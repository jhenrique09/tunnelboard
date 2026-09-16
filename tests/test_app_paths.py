# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.errors import TunnelBoardError


class ApplicationPathsTestCase(unittest.TestCase):
    def test_checkout_uses_one_root_for_resources_and_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = ApplicationPaths.detect(checkout_root=root, frozen=False)

            self.assertEqual(paths.environment, RuntimeEnvironment.CHECKOUT)
            self.assertEqual(paths.resources_root, root.resolve())
            self.assertEqual(paths.data_root, root.resolve())
            self.assertEqual(paths.web, root.resolve() / "web/build")
            self.assertEqual(paths.database, root.resolve() / "data/tunnelboard.sqlite3")

    def test_checkout_can_use_platform_data_without_moving_resources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout"
            home = root / "home"
            paths = ApplicationPaths.checkout_with_platform_data(
                checkout_root=checkout,
                system="Darwin",
                home=home,
            )

            self.assertEqual(paths.environment, RuntimeEnvironment.CHECKOUT)
            self.assertEqual(paths.resources_root, checkout.resolve())
            self.assertEqual(
                paths.data_root,
                (home / "Library/Application Support/TunnelBoard").resolve(),
            )
            self.assertEqual(paths.web, checkout.resolve() / "web/build")
            self.assertEqual(
                paths.database,
                paths.data_root / "data/tunnelboard.sqlite3",
            )

    def test_bundled_data_locations_are_platform_specific(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resources = root / "Bundle Resources"
            home = root / "Home With Spaces"
            cases = (
                (
                    "Darwin",
                    {},
                    home / "Library/Application Support/TunnelBoard",
                ),
                (
                    "Linux",
                    {},
                    home / ".local/share/tunnelboard",
                ),
                (
                    "Linux",
                    {"XDG_DATA_HOME": str(root / "XDG Data")},
                    root / "XDG Data/tunnelboard",
                ),
                (
                    "Windows",
                    {"LOCALAPPDATA": str(root / "Local App Data")},
                    root / "Local App Data/TunnelBoard",
                ),
            )
            for system, environ, expected in cases:
                with self.subTest(system=system, environ=environ):
                    paths = ApplicationPaths.detect(
                        frozen=True,
                        bundle_root=resources,
                        system=system,
                        home=home,
                        environ=environ,
                    )
                    self.assertEqual(paths.environment, RuntimeEnvironment.BUNDLED)
                    self.assertEqual(paths.resources_root, resources.resolve())
                    self.assertEqual(paths.data_root, expected.resolve())

    def test_macos_bundle_metadata_uses_the_resources_directory(self):
        resources = Path("/Applications/TunnelBoard.app/Contents/Frameworks")
        paths = ApplicationPaths(
            RuntimeEnvironment.BUNDLED,
            resources,
            Path("/tmp/tunnelboard-data"),
        )

        with patch("tunnelboard.app_paths.platform.system", return_value="Darwin"):
            self.assertEqual(
                paths.build_info,
                Path("/Applications/TunnelBoard.app/Contents/Resources/build-info.json"),
            )

    def test_first_use_is_atomic_private_and_never_overwrites_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resources = root / "resources"
            data = root / "data root"
            resources.mkdir()
            template = resources / "clients.example.json"
            template.write_text('{"clients": []}\n', encoding="utf-8")
            paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, resources, data)

            self.assertTrue(paths.initialize_data())
            self.assertEqual(paths.config.read_text(), '{"clients": []}\n')
            paths.config.write_text('{"preserved": true}\n', encoding="utf-8")
            stale = paths.staging / "stale.bin"
            stale.write_bytes(b"stale")

            self.assertFalse(paths.initialize_data())
            self.assertEqual(paths.config.read_text(), '{"preserved": true}\n')
            self.assertFalse(stale.exists())
            if os.name != "nt":
                self.assertEqual(paths.data_root.stat().st_mode & 0o777, 0o700)
                self.assertEqual(paths.config.stat().st_mode & 0o777, 0o600)

    def test_invalid_existing_configuration_path_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resources = root / "resources"
            data = root / "data"
            resources.mkdir()
            (resources / "clients.example.json").write_text("{}\n")
            data.mkdir()
            (data / "clients.json").mkdir()
            paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, resources, data)

            with self.assertRaisesRegex(TunnelBoardError, "invalid configuration path"):
                paths.initialize_data()

    def test_windows_requires_local_app_data(self):
        with self.assertRaisesRegex(TunnelBoardError, "LOCALAPPDATA"):
            ApplicationPaths.platform_data_root(system="Windows", environ={})
