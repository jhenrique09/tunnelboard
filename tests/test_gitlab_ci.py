# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import os
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
GITLAB_CI = ROOT / ".gitlab-ci.yml"
CI_SCRIPTS = (
    "build-driver-images.sh",
    "build-linux-deb.sh",
    "build-linux-rpm.sh",
    "install-go.sh",
    "install-node.sh",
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
        self.assertIn('CI_VERSION: "0.0.0-ci.${CI_PIPELINE_IID}"', source)
        self.assertNotIn("github.", source.lower())

    def test_gitlab_pipeline_uses_native_saas_linux_architectures(self):
        source = GITLAB_CI.read_text(encoding="utf-8")

        self.assertIn("saas-linux-small-amd64", source)
        self.assertIn("saas-linux-small-arm64", source)
        for target in ("linux-x86_64", "linux-arm64"):
            self.assertIn(f"driver-images:{target}:", source)
            self.assertIn(f"HOST_TARGET: {target}", source)
            self.assertIn(f"DRIVER_IMAGES_DIR: driver-images/{target}", source)
            self.assertIn(f"package:deb:{target}:", source)
            self.assertIn(f"package:rpm:{target}:", source)

    def test_gitlab_branches_build_drivers_but_packages_are_manual(self):
        source = GITLAB_CI.read_text(encoding="utf-8")
        manual_package = source.split(".manual-package:", 1)[1].split(
            "validate:python:", 1
        )[0]
        driver_jobs = source.split(".driver-images:", 1)[1].split(
            "driver-images:linux-x86_64:", 1
        )[0]

        self.assertIn('$CI_PIPELINE_SOURCE == "web"', manual_package)
        self.assertNotIn("$CI_DEFAULT_BRANCH", manual_package)
        self.assertNotIn("$CI_COMMIT_TAG", manual_package)
        self.assertTrue(manual_package.rstrip().endswith("- when: never"))
        self.assertNotIn("extends: .manual-package", driver_jobs)
        self.assertIn("extends: .manual-package", source)

    def test_gitlab_driver_archives_remain_local_artifacts(self):
        source = GITLAB_CI.read_text(encoding="utf-8")
        scripts = "\n".join(
            (ROOT / "scripts/ci" / name).read_text(encoding="utf-8")
            for name in CI_SCRIPTS
        )

        self.assertIn('DOCKER_HOST: "tcp://docker:2375"', source)
        self.assertIn('"--mtu=1400"', source)
        self.assertNotIn("docker push", scripts)
        self.assertNotIn("docker pull", scripts)
        self.assertNotIn("install-routing-service", scripts)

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

    def test_downloaded_gitlab_toolchains_are_checksum_verified(self):
        node = (ROOT / "scripts/ci/install-node.sh").read_text(encoding="utf-8")
        go = (ROOT / "scripts/ci/install-go.sh").read_text(encoding="utf-8")

        self.assertIn("SHASUMS256.txt", node)
        self.assertIn("sha256sum --check", node)
        self.assertIn("candidate[\"sha256\"]", go)
        self.assertIn("sha256sum --check", go)
        self.assertNotIn("curl |", node + go)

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
