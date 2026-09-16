# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/ci/desktop-matrix.py"
BUILD_MATRICES = runpy.run_path(str(SCRIPT))["build_matrices"]
TARGETS = {
    "linux-x86_64": ("ubuntu-22.04", "amd64"),
    "linux-arm64": ("ubuntu-24.04-arm", "arm64"),
    "windows-x86_64": ("windows-2025", "amd64"),
    "windows-arm64": ("windows-11-arm", "arm64"),
    "macos-arm64": ("macos-26", "arm64"),
    "macos-x86_64": ("macos-26-intel", "amd64"),
}


class DesktopCiTestCase(unittest.TestCase):
    def test_push_builds_only_amd64_drivers_without_desktop_packages(self):
        matrices = BUILD_MATRICES("push")
        self.assertEqual(matrices["drivers"]["include"], [{
            "host_target": "linux-x86_64",
            "runner": "ubuntu-22.04",
            "python_architecture": "x64",
            "artifact": "driver-images-amd64",
        }])
        self.assertEqual(matrices["desktop"]["include"], [])
        self.assertEqual(matrices["rpm"]["include"], [])
        self.assertFalse(matrices["has_rpm"])

    def test_pull_requests_do_not_build_artifacts(self):
        matrices = BUILD_MATRICES("pull_request")
        for job in ("drivers", "desktop", "rpm"):
            self.assertEqual(matrices[job]["include"], [])
        self.assertFalse(matrices["has_rpm"])

    def test_each_manual_target_builds_only_its_native_bundle_and_driver(self):
        for target, (runner, architecture) in TARGETS.items():
            with self.subTest(target=target):
                matrices = BUILD_MATRICES("workflow_dispatch", target)
                desktop, = matrices["desktop"]["include"]
                driver, = matrices["drivers"]["include"]
                self.assertEqual(desktop["host_target"], target)
                self.assertEqual(desktop["runner"], runner)
                self.assertEqual(desktop["image_artifact"], driver["artifact"])
                self.assertEqual(driver["artifact"], f"driver-images-{architecture}")
                linux_target = "linux-arm64" if architecture == "arm64" else "linux-x86_64"
                self.assertEqual(driver["host_target"], linux_target)
                self.assertEqual(driver["runner"], TARGETS[linux_target][0])
                python_arch = "arm64" if architecture == "arm64" else "x64"
                self.assertEqual(desktop["python_architecture"], python_arch)
                self.assertEqual(driver["python_architecture"], python_arch)
                node_arch = "x64" if target == "windows-arm64" else python_arch
                self.assertEqual(desktop["node_architecture"], node_arch)
                linux = target.startswith("linux-")
                self.assertEqual(matrices["rpm"]["include"], [desktop] if linux else [])
                self.assertEqual(matrices["has_rpm"], linux)

    def test_all_manual_targets_share_two_driver_builds(self):
        matrices = BUILD_MATRICES("workflow_dispatch")
        self.assertEqual(
            {entry["host_target"] for entry in matrices["desktop"]["include"]},
            set(TARGETS),
        )
        self.assertEqual(len(matrices["desktop"]["include"]), 6)
        self.assertEqual(len(matrices["drivers"]["include"]), 2)
        self.assertEqual(
            {entry["artifact"] for entry in matrices["drivers"]["include"]},
            {"driver-images-amd64", "driver-images-arm64"},
        )
        self.assertEqual(
            {entry["host_target"] for entry in matrices["rpm"]["include"]},
            {"linux-x86_64", "linux-arm64"},
        )
        self.assertTrue(matrices["has_rpm"])

    def test_invalid_selection_fails_before_building(self):
        with self.assertRaises(ValueError):
            BUILD_MATRICES("workflow_dispatch", "unsupported")
        with self.assertRaises(ValueError):
            BUILD_MATRICES("unsupported")

    def test_entry_point_appends_machine_readable_github_outputs(self):
        for event, platform in (("push", ""), ("workflow_dispatch", "macos-arm64")):
            with self.subTest(event=event), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "outputs"
                output.write_text("existing=value\n", encoding="utf-8")
                subprocess.run(
                    [sys.executable, str(SCRIPT)],
                    env={**os.environ, "GITHUB_EVENT_NAME": event,
                         "CI_PLATFORM": platform, "GITHUB_OUTPUT": str(output)},
                    check=True,
                    capture_output=True,
                    text=True,
                )
                lines = output.read_text(encoding="utf-8").splitlines()
                self.assertEqual(lines[0], "existing=value")
                actual = dict(line.split("=", 1) for line in lines[1:])
                self.assertEqual(
                    {name: json.loads(value) for name, value in actual.items()},
                    BUILD_MATRICES(event, platform or "all"),
                )

    def test_workflow_connects_selection_outputs_and_skips_non_linux_rpm(self):
        source = (ROOT / ".github/workflows/desktop-ci.yml").read_text(encoding="utf-8")
        options = source.split("        options:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(
            {line.strip().removeprefix("- ") for line in options.splitlines()},
            {"all", *TARGETS},
        )
        self.assertIn("default: all", source)
        self.assertIn("CI_PLATFORM: ${{ inputs.platform }}", source)
        self.assertIn("run: python3 scripts/ci/desktop-matrix.py", source)
        for job, output in (("driver-images", "drivers"), ("desktop-bundle", "desktop"), ("rpm-package", "rpm")):
            body = source.split(f"  {job}:\n", 1)[1].split("\n\n  ", 1)[0]
            self.assertIn("prepare", body)
            self.assertIn(f"matrix: ${{{{ fromJSON(needs.prepare.outputs.{output}) }}}}", body)
            self.assertIn(f"{output}: ${{{{ steps.matrix.outputs.{output} }}}}", source)
        self.assertIn("needs.prepare.outputs.has_rpm == 'true'", source)
        self.assertIn("has_rpm: ${{ steps.matrix.outputs.has_rpm }}", source)
        self.assertIn("${{ github.event_name }}-${{ inputs.platform || 'automatic' }}", source)


if __name__ == "__main__":
    unittest.main()
