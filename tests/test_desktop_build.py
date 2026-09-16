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


class DesktopBuildTestCase(unittest.TestCase):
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

    def test_invalid_or_automatic_selection_fails_before_building(self):
        for event, platform in (
            ("push", "windows-x86_64"),
            ("pull_request", "windows-x86_64"),
            ("unsupported", "windows-x86_64"),
            ("workflow_dispatch", "unsupported"),
            ("workflow_dispatch", "all"),
            ("workflow_dispatch", ""),
        ):
            with self.subTest(event=event, platform=platform):
                with self.assertRaises(ValueError):
                    BUILD_MATRICES(event, platform)

    def test_entry_point_appends_machine_readable_github_outputs(self):
        for event, platform in (("workflow_dispatch", "windows-x86_64"), ("workflow_dispatch", "macos-arm64")):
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
                    BUILD_MATRICES(event, platform),
                )

    def test_workflow_connects_selection_outputs_and_skips_non_linux_rpm(self):
        source = (ROOT / ".github/workflows/desktop-build.yml").read_text(encoding="utf-8")
        options = source.split("        options:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(
            {line.strip().removeprefix("- ") for line in options.splitlines()},
            set(TARGETS),
        )
        self.assertIn("default: windows-x86_64", source)
        self.assertIn("CI_PLATFORM: ${{ inputs.platform }}", source)
        self.assertIn("run: python3 scripts/ci/desktop-matrix.py", source)
        for job, output in (("driver-images", "drivers"), ("desktop-bundle", "desktop"), ("rpm-package", "rpm")):
            body = source.split(f"  {job}:\n", 1)[1].split("\n\n  ", 1)[0]
            self.assertIn("prepare", body)
            self.assertIn(f"matrix: ${{{{ fromJSON(needs.prepare.outputs.{output}) }}}}", body)
            self.assertIn(f"{output}: ${{{{ steps.matrix.outputs.{output} }}}}", source)
        self.assertIn("needs.prepare.outputs.has_rpm == 'true'", source)
        self.assertIn("has_rpm: ${{ steps.matrix.outputs.has_rpm }}", source)
        self.assertIn("-${{ inputs.platform }}", source)

    def test_internal_build_is_manual_unsigned_and_never_publishes(self):
        source = (ROOT / ".github/workflows/desktop-build.yml").read_text(encoding="utf-8")
        trigger = source.split("on:\n", 1)[1].split("concurrency:", 1)[0]
        self.assertIn("  workflow_dispatch:", trigger)
        self.assertNotIn("  push:", trigger)
        self.assertNotIn("  pull_request:", trigger)
        self.assertNotIn("  release:", trigger)
        self.assertIn("contents: read", source)
        self.assertNotIn("contents: write", source)
        self.assertNotIn("secrets.", source)
        self.assertNotIn("gh release", source)
        self.assertNotIn("git tag", source)
        self.assertEqual(
            [line.strip() for line in source.splitlines() if "retention-days:" in line],
            ["retention-days: 1"] * 3,
        )
        driver_job = source.split("  driver-images:\n", 1)[1].split("  desktop-bundle:\n", 1)[0]
        self.assertIn("needs: [prepare, validate]", driver_job)
        commands = [line for line in source.splitlines() if "scripts/build-desktop.py" in line]
        self.assertEqual(len(commands), 4)
        for command in commands:
            self.assertIn("--unsigned", command)


if __name__ == "__main__":
    unittest.main()
