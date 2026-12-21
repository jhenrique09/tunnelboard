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
        validation = (ROOT / ".github/workflows/desktop-validate.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(
            re.findall(r"^  ([a-z-]+):$", jobs, re.MULTILINE),
            ["validate", "python-minimum", "routing-service-windows"],
        )
        # A same-repository pull request reuses its push run; forks run their own.
        self.assertEqual(
            re.findall(r"^    if: (.+)$", jobs, re.MULTILINE),
            [
                "github.event_name != 'pull_request' || "
                "github.event.pull_request.head.repo.full_name != github.repository"
            ]
            * 3,
        )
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
                self.assertIn("run: " + command, validation)
        minimum = jobs.split("  python-minimum:\n", 1)[1].split("\n\n  ", 1)[0]
        self.assertIn('python-version: "3.11"', minimum)
        self.assertIn("run: python -m unittest discover -s tests", minimum)
        self.assertNotIn("actions/upload-artifact@", source)
        self.assertNotIn("run: python scripts/build-", source)
        self.assertNotIn("inputs.platform", source)

    def test_pull_requests_run_for_every_validated_input(self):
        source = (ROOT / ".github/workflows/desktop-ci.yml").read_text(encoding="utf-8")
        paths = source.split("  pull_request:\n", 1)[1].split("  workflow_dispatch:", 1)[0]
        for path in (
            "tests/**",
            "tunnelboard.py",
            "scripts/native_resources.py",
            "scripts/check-rpm.py",
            "clients.example.json",
            "routing-service/**",
        ):
            with self.subTest(path=path):
                self.assertIn(f'      - "{path}"', paths)

    def test_validation_vets_every_routing_service_platform(self):
        reusable = (ROOT / ".github/workflows/desktop-validate.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("on:\n  workflow_call:\n", reusable)
        self.assertIn("for goos in linux windows darwin; do", reusable)
        self.assertIn('GOOS="$goos" go vet ./...', reusable)
        self.assertIn("cache: pip", reusable)
        # Every desktop workflow runs the one shared validation job.
        for name in ("desktop-ci.yml", "desktop-build.yml", "desktop-release.yml"):
            source = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            validate = source.split("  validate:\n", 1)[1].split("\n\n  ", 1)[0]
            with self.subTest(workflow=name):
                self.assertIn("uses: ./.github/workflows/desktop-validate.yml", validate)
                self.assertNotIn("steps:", validate)
        source = (ROOT / ".github/workflows/desktop-ci.yml").read_text(encoding="utf-8")
        windows = source.split("  routing-service-windows:\n", 1)[1]
        self.assertIn("runs-on: windows-2025", windows)
        self.assertIn("run: go test ./...", windows)

    def test_manual_build_jobs_carry_no_redundant_conditions(self):
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertNotIn("github.event_name == 'workflow_dispatch'", source)
                self.assertNotIn("needs: [prepare, validate, driver-images]", source)

    def test_release_keeps_driver_and_package_builds_behind_validation(self):
        source = (ROOT / ".github/workflows/desktop-release.yml").read_text(encoding="utf-8")
        driver_job = source.split("  driver-images:\n", 1)[1].split("  package:\n", 1)[0]
        self.assertIn("needs: [prepare, validate]", driver_job)
        self.assertIn("scripts/build-driver-bundles.py", driver_job)
        # The driver architectures come from the selected release platforms.
        self.assertIn("matrix: ${{ fromJSON(needs.prepare.outputs.drivers) }}", driver_job)
        for job in ("package", "rpm-package"):
            body = source.split(f"  {job}:\n", 1)[1].split("\n\n  ", 1)[0]
            self.assertIn("driver-images]", body)
            self.assertIn("scripts/build-desktop.py", body)
            self.assertIn("actions/upload-artifact@", body)


if __name__ == "__main__":
    unittest.main()
