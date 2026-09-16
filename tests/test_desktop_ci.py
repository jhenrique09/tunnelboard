# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


class DesktopCiTestCase(unittest.TestCase):
    def test_ci_runs_only_validation_for_automatic_and_manual_events(self):
        source = (ROOT / ".github/workflows/desktop-ci.yml").read_text(encoding="utf-8")
        trigger = source.split("concurrency:", 1)[0]
        self.assertIn('push:\n    branches:\n      - "**"', trigger)
        self.assertIn("  pull_request:", trigger)
        self.assertIn("  workflow_dispatch:", trigger)
        jobs = source.split("jobs:\n", 1)[1]
        self.assertEqual(re.findall(r"^  ([a-z-]+):$", jobs, re.MULTILINE), ["validate"])
        self.assertNotIn("    if:", jobs)
        for command in (
            "python -m unittest discover -s tests -v",
            "python -m py_compile tunnelboard.py",
            "python tunnelboard.py gen --skip-host-checks",
            "npm --prefix web run check",
            "npm --prefix web test",
            "npm --prefix web run build",
            "go test -race ./...",
        ):
            with self.subTest(command=command):
                self.assertIn("run: " + command, jobs)
        self.assertNotIn("actions/upload-artifact@", source)
        self.assertNotIn("run: python scripts/build-", source)
        self.assertNotIn("inputs.platform", source)

    def test_release_keeps_driver_and_package_builds_behind_validation(self):
        source = (ROOT / ".github/workflows/desktop-release.yml").read_text(encoding="utf-8")
        driver_job = source.split("  driver-images:\n", 1)[1].split("  package:\n", 1)[0]
        self.assertIn("needs: [prepare, validate]", driver_job)
        self.assertIn("scripts/build-driver-bundles.py", driver_job)
        for target in ("linux-x86_64", "linux-arm64"):
            self.assertIn("host_target: " + target, driver_job)
        for job in ("package", "rpm-package"):
            body = source.split(f"  {job}:\n", 1)[1].split("\n\n  ", 1)[0]
            self.assertIn("driver-images]", body)
            self.assertIn("scripts/build-desktop.py", body)
            self.assertIn("actions/upload-artifact@", body)


if __name__ == "__main__":
    unittest.main()
