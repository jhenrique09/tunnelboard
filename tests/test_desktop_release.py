# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import re
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/ci/release-matrix.py"
WORKFLOW = ROOT / ".github/workflows/desktop-release.yml"
BUILD = runpy.run_path(str(SCRIPT))["build_release_matrices"]
ALL_TARGETS = {
    "linux-x86_64",
    "linux-arm64",
    "windows-x86_64",
    "windows-arm64",
    "macos-arm64",
    "macos-x86_64",
}
MACOS_TARGETS = {"macos-arm64", "macos-x86_64"}


def job(source, name):
    """Return one job's body, up to the next top-level job."""
    return re.split(r"\n\n  [a-z-]+:\n", source.split(f"\n  {name}:\n", 1)[1], maxsplit=1)[0]


class ReleaseMatrixTestCase(unittest.TestCase):
    def test_all_platforms_release_every_target_and_both_rpms(self):
        matrices = BUILD("workflow_dispatch", "all")
        packages = matrices["packages"]["include"]
        self.assertEqual({entry["host_target"] for entry in packages}, ALL_TARGETS)
        self.assertEqual(matrices["targets"].split(), [e["host_target"] for e in packages])
        self.assertEqual(matrices["platforms"], "all")
        self.assertTrue(matrices["has_rpm"])
        self.assertEqual(
            {entry["artifact"] for entry in matrices["drivers"]["include"]},
            {"release-driver-images-amd64", "release-driver-images-arm64"},
        )

    def test_macos_selects_only_macos_packages_and_the_drivers_they_consume(self):
        matrices = BUILD("workflow_dispatch", "macos")
        packages = matrices["packages"]["include"]
        self.assertEqual({entry["host_target"] for entry in packages}, MACOS_TARGETS)
        self.assertEqual(set(matrices["targets"].split()), MACOS_TARGETS)
        self.assertEqual(matrices["platforms"], "macos")
        self.assertFalse(matrices["has_rpm"])
        by_target = {entry["host_target"]: entry for entry in packages}
        self.assertEqual(by_target["macos-arm64"]["runner"], "macos-26")
        self.assertEqual(by_target["macos-arm64"]["image_artifact"], "release-driver-images-arm64")
        self.assertEqual(by_target["macos-x86_64"]["runner"], "macos-26-intel")
        self.assertEqual(by_target["macos-x86_64"]["image_artifact"], "release-driver-images-amd64")
        # Apple silicon consumes the arm64 images and Intel the amd64 images, so
        # a macOS-only release still builds both, and nothing else.
        drivers = matrices["drivers"]["include"]
        self.assertEqual(
            {entry["artifact"] for entry in drivers},
            {entry["image_artifact"] for entry in packages},
        )
        self.assertEqual(
            {entry["host_target"] for entry in drivers}, {"linux-x86_64", "linux-arm64"}
        )

    def test_package_entries_match_the_native_build_table(self):
        desktop = runpy.run_path(str(ROOT / "scripts/ci/desktop-matrix.py"))["TARGETS"]
        expected = {target: (runner, py, node) for target, runner, py, node in desktop}
        for entry in BUILD("workflow_dispatch", "all")["packages"]["include"]:
            with self.subTest(target=entry["host_target"]):
                self.assertEqual(
                    (entry["runner"], entry["python_architecture"], entry["node_architecture"]),
                    expected[entry["host_target"]],
                )
                architecture = "arm64" if entry["host_target"].endswith("-arm64") else "amd64"
                self.assertEqual(
                    entry["image_artifact"], f"release-driver-images-{architecture}"
                )

    def test_only_a_manual_dispatch_may_narrow_a_release(self):
        # A tag push or any other trigger always releases every platform.
        for platforms in ("", "all"):
            with self.subTest(platforms=platforms):
                matrices = BUILD("push", platforms)
                self.assertEqual(matrices["platforms"], "all")
                self.assertEqual(set(matrices["targets"].split()), ALL_TARGETS)
        for event, platforms in (
            ("push", "macos"),
            ("workflow_dispatch", ""),
            ("workflow_dispatch", "linux"),
            ("workflow_dispatch", "windows"),
            ("workflow_dispatch", "macos-arm64"),
            ("workflow_dispatch", "MACOS"),
        ):
            with self.subTest(event=event, platforms=platforms):
                with self.assertRaises(ValueError):
                    BUILD(event, platforms)

    def test_entry_point_appends_machine_readable_github_outputs(self):
        for platforms in ("all", "macos"):
            with self.subTest(platforms=platforms), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "outputs"
                output.write_text("existing=value\n", encoding="utf-8")
                subprocess.run(
                    [sys.executable, str(SCRIPT)],
                    env={**os.environ, "GITHUB_EVENT_NAME": "workflow_dispatch",
                         "RELEASE_PLATFORMS": platforms, "GITHUB_OUTPUT": str(output)},
                    check=True,
                    capture_output=True,
                    text=True,
                )
                lines = output.read_text(encoding="utf-8").splitlines()
                self.assertEqual(lines[0], "existing=value")
                actual = dict(line.split("=", 1) for line in lines[1:])
                expected = BUILD("workflow_dispatch", platforms)
                self.assertEqual(actual.pop("platforms"), expected.pop("platforms"))
                self.assertEqual(actual.pop("targets"), expected.pop("targets"))
                self.assertEqual(
                    {name: json.loads(value) for name, value in actual.items()}, expected
                )


class ReleaseWorkflowPlatformTestCase(unittest.TestCase):
    def setUp(self):
        self.source = WORKFLOW.read_text(encoding="utf-8")

    def test_dispatch_offers_all_by_default_or_macos(self):
        trigger = self.source.split("permissions:", 1)[0]
        platforms = trigger.split("      platforms:\n", 1)[1]
        self.assertIn("        required: true\n", platforms)
        self.assertIn("        default: all\n", platforms)
        self.assertIn("        type: choice\n", platforms)
        options = platforms.split("        options:\n", 1)[1]
        self.assertEqual(
            [line.strip() for line in options.splitlines() if line.strip()],
            ["- all", "- macos"],
        )
        self.assertNotIn("  push:", trigger)
        # One version serializes regardless of the platform selection.
        self.assertIn("group: desktop-release-${{ inputs.version }}\n", self.source)

    def test_prepare_selects_the_matrices_from_the_input(self):
        prepare = job(self.source, "prepare")
        self.assertIn("RELEASE_PLATFORMS: ${{ inputs.platforms }}", prepare)
        self.assertIn("run: python3 scripts/ci/release-matrix.py", prepare)
        for output in ("platforms", "targets", "drivers", "packages", "has_rpm"):
            with self.subTest(output=output):
                self.assertIn(f"{output}: ${{{{ steps.matrix.outputs.{output} }}}}", prepare)

    def test_build_jobs_follow_the_selection_and_keep_the_approval(self):
        for name, output in (("driver-images", "drivers"), ("package", "packages")):
            with self.subTest(job=name):
                body = job(self.source, name)
                self.assertIn(
                    f"matrix: ${{{{ fromJSON(needs.prepare.outputs.{output}) }}}}", body
                )
                self.assertNotIn("\n    if:", body)
        rpm = job(self.source, "rpm-package")
        self.assertIn("    if: needs.prepare.outputs.has_rpm == 'true'\n", rpm)
        for name in ("package", "rpm-package", "publish"):
            with self.subTest(job=name):
                self.assertIn("    environment: desktop-release\n", job(self.source, name))

    def test_publish_tolerates_only_the_macos_rpm_skip(self):
        publish = job(self.source, "publish")
        self.assertIn("    needs: [prepare, package, rpm-package, linux-install]\n", publish)
        condition = publish.split("    if: >-\n", 1)[1].split("    runs-on:", 1)[0]
        self.assertEqual(
            " ".join(condition.split()),
            "!cancelled() && needs.prepare.result == 'success' "
            "&& needs.package.result == 'success' "
            "&& ((needs.rpm-package.result == 'success' "
            "&& needs.linux-install.result == 'success') "
            "|| (needs.prepare.outputs.platforms == 'macos' "
            "&& needs.rpm-package.result == 'skipped'))",
        )
        self.assertNotIn("always()", publish)

    def test_publish_verifies_every_built_artifact(self):
        publish = job(self.source, "publish")
        self.assertIn(
            "      - if: needs.prepare.outputs.has_rpm == 'true'\n"
            "        uses: actions/download-artifact@",
            publish,
        )
        verify = publish.split("- name: Require verified release artifacts\n", 1)[1].split(
            "      - name:", 1
        )[0]
        self.assertIn("RELEASE_TARGETS: ${{ needs.prepare.outputs.targets }}", verify)
        self.assertIn("set -euo pipefail", verify)
        for target in sorted(MACOS_TARGETS):
            with self.subTest(target=target):
                self.assertIn(
                    f"'.target == \"{target}\" and .version == $version and "
                    ".channel == \"release\" and .source_commit == $commit and "
                    ".signed == false and .notarized == false'",
                    verify,
                )
        self.assertIn("for target in $RELEASE_TARGETS; do", verify)
        self.assertIn("jq -er '.artifact_size'", verify)
        self.assertIn("jq -er '.artifact_sha256'", verify)
        self.assertIn("sha256sum --strict --check -- *.SHA256SUMS", verify)
        self.assertIn("Unexpected file in a macOS-only release", verify)
        # The macOS-only branch exits before the other platforms' checks, which
        # remain mandatory for a full release.
        macos, full = verify.split("            all) ;;\n", 1)
        self.assertIn("exit 0", macos)
        for check in (
            '.target == "windows-x86_64" and .version == $version and .channel == "release" '
            "and .source_commit == $commit and .signed == false",
            '.target == "linux-arm64" and .version == $version and .source_commit == $commit '
            'and .package.format == "rpm" and .package.signed == false',
            '.package.format == "setup" and .package.signed == false',
            '.package.format == "deb" and .package.signed == false',
        ):
            with self.subTest(check=check):
                self.assertIn(check, full)
                self.assertNotIn(check, macos)
        # Setup installs the MSI, which is tested but never published.
        self.assertNotIn('.package.format == "msi"', verify)
        provenance = publish.split("- name: Verify authenticated Linux provenance\n", 1)[1].split(
            "      - name:", 1
        )[0]
        self.assertTrue(
            provenance.startswith("        if: needs.prepare.outputs.platforms == 'all'\n")
        )
        # `gh attestation verify` accepts one file, so each artifact has its own call.
        self.assertEqual(provenance.count("gh attestation verify"), 1)
        self.assertIn('gh attestation verify "$artifact" --repo "$GITHUB_REPOSITORY"', provenance)
        for pattern in ("tunnelboard-*-linux-*.tar.gz", "tunnelboard_*.deb", "*.rpm"):
            with self.subTest(pattern=pattern):
                self.assertIn(f"release-artifacts/{pattern}", provenance)

    def test_a_release_is_unsigned_and_says_so(self):
        self.assertNotIn("secrets.", self.source)
        self.assertNotIn(".signed == true", self.source)
        builds = [line for line in self.source.splitlines() if "scripts/build-desktop.py" in line]
        self.assertEqual(len(builds), 4)
        for line in builds:
            with self.subTest(line=line.strip()):
                self.assertIn("--unsigned", line)
        self.assertIn(
            "The packages in this release are not signed.", job(self.source, "publish")
        )

    def test_macos_release_notes_state_the_scope(self):
        publish = job(self.source, "publish")
        step = publish.split("- name: Publish immutable GitHub Release\n", 1)[1]
        self.assertIn("GH_REPO: ${{ github.repository }}", step)
        self.assertIn('macos_only_notice="This release contains unsigned macOS artifacts only."', step)
        self.assertIn("not signed or notarized by Apple", step)
        self.assertIn("Linux and Windows packages are not included in this release.", step)
        self.assertIn('notes+=(--notes-file "$notes_file")', step)
        self.assertIn('--generate-notes \\\n              "${notes[@]}"', step)
        # A retried draft must match the requested platform set.
        self.assertIn('grep -qxF "$macos_only_notice"', step)
        self.assertIn("holds a non-macOS asset", step)
        self.assertIn("was created as a macOS-only release", step)


if __name__ == "__main__":
    unittest.main()
