# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/build-desktop.py"
SPEC = importlib.util.spec_from_file_location("build_desktop_script", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
BUILD_DESKTOP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD_DESKTOP)


class BuildDesktopScriptTestCase(unittest.TestCase):
    def test_defaults_to_frontend_version_and_root_out_directory(self):
        frontend_version = json.loads(
            (ROOT / "web/package.json").read_text(encoding="utf-8")
        )["version"]
        self.assertEqual(frontend_version, "dev")

        with patch.object(
            BUILD_DESKTOP,
            "build_desktop_release",
            return_value=ROOT / "out/manifest.json",
        ) as build, redirect_stdout(io.StringIO()):
            result = BUILD_DESKTOP.main(["--unsigned"])

        self.assertEqual(result, 0)
        build.assert_called_once_with(
            root=ROOT,
            output_directory=ROOT / "out",
            version=frontend_version,
            driver_images_directory=None,
            unsigned=True,
            native_package_formats=[],
            webview2_bootstrapper=None,
            setup_payload_directory=None,
            replace_existing=True,
        )

    def test_explicit_version_and_output_directory_override_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "release"
            with patch.object(
                BUILD_DESKTOP,
                "build_desktop_release",
                return_value=output / "manifest.json",
            ) as build, redirect_stdout(io.StringIO()):
                result = BUILD_DESKTOP.main(
                    [
                        "--version",
                        "2.3.4",
                        "--output-dir",
                        str(output),
                    ]
                )

        self.assertEqual(result, 0)
        self.assertEqual(build.call_args.kwargs["version"], "2.3.4")
        self.assertEqual(build.call_args.kwargs["output_directory"], output)
        self.assertFalse(build.call_args.kwargs["replace_existing"])

    def test_native_package_options_are_forwarded(self):
        bootstrapper = ROOT / "webview2.exe"
        with patch.object(
            BUILD_DESKTOP,
            "build_desktop_release",
            return_value=ROOT / "out/manifest.json",
        ) as build, redirect_stdout(io.StringIO()):
            result = BUILD_DESKTOP.main(
                [
                    "--unsigned",
                    "--native-package",
                    "msi",
                    "--native-package",
                    "setup",
                    "--webview2-bootstrapper",
                    str(bootstrapper),
                    "--setup-payload-dir",
                    str(ROOT / "payload"),
                ]
            )

        self.assertEqual(result, 0)
        self.assertEqual(build.call_args.kwargs["native_package_formats"], ["msi", "setup"])
        self.assertEqual(
            build.call_args.kwargs["setup_payload_directory"], ROOT / "payload"
        )
        self.assertEqual(build.call_args.kwargs["webview2_bootstrapper"], bootstrapper)
        self.assertTrue(build.call_args.kwargs["replace_existing"])

    def test_unsigned_build_with_supplied_driver_images_preserves_release_files(self):
        driver_images = ROOT / "driver-images"
        with patch.object(
            BUILD_DESKTOP,
            "build_desktop_release",
            return_value=ROOT / "out/manifest.json",
        ) as build, redirect_stdout(io.StringIO()):
            result = BUILD_DESKTOP.main(
                ["--unsigned", "--driver-images-dir", str(driver_images)]
            )

        self.assertEqual(result, 0)
        self.assertFalse(build.call_args.kwargs["replace_existing"])

    def test_frontend_version_rejects_a_missing_version(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "package.json"
            package.write_text("{}", encoding="utf-8")

            with self.assertRaisesRegex(
                BUILD_DESKTOP.TunnelBoardError,
                "version is missing or invalid",
            ):
                BUILD_DESKTOP.frontend_version(package)


if __name__ == "__main__":
    unittest.main()
