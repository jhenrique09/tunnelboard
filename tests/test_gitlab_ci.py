# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import os
import re
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
GITLAB_CI = ROOT / ".gitlab-ci.yml"
CI_SCRIPTS = (
    "validate-python.sh",
    "validate-routing-service.sh",
    "validate-web.sh",
)


class GitLabCiTestCase(unittest.TestCase):
    def test_gitlab_pipeline_coexists_with_github_actions(self):
        source = GITLAB_CI.read_text(encoding="utf-8")

        self.assertTrue((ROOT / ".github/workflows/desktop-ci.yml").is_file())
        self.assertTrue((ROOT / ".github/workflows/desktop-release.yml").is_file())
        self.assertIn("validate:python:", source)
        self.assertIn("validate:web:", source)
        self.assertIn("validate:routing-service:", source)
        self.assertNotIn("github.", source.lower())

    def test_gitlab_runs_only_validation_without_artifacts(self):
        source = GITLAB_CI.read_text(encoding="utf-8")
        jobs = re.findall(r"^(validate:[a-z-]+):$", source, re.MULTILINE)
        self.assertEqual(set(jobs), {
            "validate:python", "validate:web", "validate:routing-service",
        })
        self.assertIn("stages:\n  - validate\n", source)
        self.assertNotIn("artifacts:", source)
        self.assertNotIn("stage: drivers", source)
        self.assertNotIn("stage: package", source)
        self.assertNotIn("scripts/ci/build-", source)
        self.assertNotIn("docker:", source)

    def test_gitlab_ci_scripts_are_executable_and_parse_as_bash(self):
        for name in CI_SCRIPTS:
            path = ROOT / "scripts/ci" / name
            with self.subTest(script=name):
                self.assertTrue(path.is_file())
                self.assertTrue(os.access(path, os.X_OK))
                result = subprocess.run(
                    ["bash", "-n", str(path)],
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_every_ci_script_is_used_by_a_pipeline(self):
        pipelines = GITLAB_CI.read_text(encoding="utf-8") + "".join(
            path.read_text(encoding="utf-8")
            for path in (ROOT / ".github/workflows").glob("*.yml")
        )
        for path in sorted((ROOT / "scripts/ci").iterdir()):
            if path.name in ("build-linux-deb.sh", "build-linux-rpm.sh"):
                # Still read by tests/test_build_lock.py; removed with that test.
                continue
            with self.subTest(script=path.name):
                self.assertIn(f"scripts/ci/{path.name}", pipelines)

    def test_github_ci_validates_gitlab_pipeline_changes(self):
        source = (ROOT / ".github/workflows/desktop-ci.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn('      - ".gitlab-ci.yml"', source)
        self.assertIn('      - "scripts/ci/**"', source)

    def test_obsolete_ci_runs_are_cancelled_without_interrupting_releases(self):
        gitlab = GITLAB_CI.read_text(encoding="utf-8")
        github_ci = (ROOT / ".github/workflows/desktop-ci.yml").read_text(
            encoding="utf-8"
        )
        github_release = (ROOT / ".github/workflows/desktop-release.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn("auto_cancel:\n    on_new_commit: interruptible", gitlab)
        self.assertIn("interruptible: true", gitlab)
        self.assertIn("github.ref", github_ci)
        self.assertNotIn("github.run_id", github_ci)
        self.assertIn("cancel-in-progress: true", github_ci)
        self.assertIn("cancel-in-progress: false", github_release)


if __name__ == "__main__":
    unittest.main()
