# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet

from tunnelboard import build_lock
from tunnelboard.errors import TunnelBoardError

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / build_lock.LOCK_RELATIVE_PATH
WORKFLOWS = ROOT / ".github/workflows"


class BuildLockTest(unittest.TestCase):
    def setUp(self):
        self.lock_text = LOCK.read_text(encoding="utf-8")
        self.entries = build_lock.locked_requirements(self.lock_text)
        self.pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_every_locked_distribution_is_an_exact_pin_with_hashes(self):
        self.assertGreater(len(self.entries), 20)
        blocks = self.lock_text.split("\n")
        for index, line in enumerate(blocks):
            if line and line[0].isalnum():
                with self.subTest(requirement=line):
                    self.assertTrue(line.rstrip().endswith("\\"))
                    self.assertTrue(blocks[index + 1].strip().startswith("--hash=sha256:"))

    def test_the_lock_matches_every_exact_pin_in_the_locked_extras(self):
        locked = {(entry.name, entry.version) for entry in self.entries}
        extras = self.pyproject["project"]["optional-dependencies"]
        for extra in build_lock.LOCKED_EXTRAS:
            for raw in extras[extra]:
                requirement = Requirement(raw)
                name = build_lock.canonical_name(requirement.name)
                if name == build_lock.UNLOCKED_PACKAGE:
                    continue
                if requirement.marker is not None and not any(
                    requirement.marker.evaluate(
                        {
                            "python_version": build_lock.LOCK_PYTHON_VERSION,
                            "python_full_version": f"{build_lock.LOCK_PYTHON_VERSION}.0",
                            "sys_platform": platform,
                        }
                    )
                    for platform in ("darwin", "linux", "win32")
                ):
                    # The lock is for the build interpreter only.
                    continue
                specifiers = list(requirement.specifier)
                with self.subTest(requirement=raw):
                    self.assertEqual(len(specifiers), 1)
                    self.assertEqual(specifiers[0].operator, "==")
                    self.assertIn((name, specifiers[0].version), locked)

    def test_the_lock_carries_the_build_backends_and_never_the_unhashable_requirements(self):
        names = {entry.name: entry.version for entry in self.entries}
        self.assertNotIn("pywebview", names)
        self.assertNotIn("tunnelboard", names)
        self.assertIn("setuptools-scm", names)
        backend = Requirement(self.pyproject["build-system"]["requires"][0])
        self.assertIn(names["setuptools"], SpecifierSet(str(backend.specifier)))

    def test_install_commands_never_resolve_outside_the_lock(self):
        commands = build_lock.install_commands(ROOT, "python")

        self.assertEqual(len(commands), 3)
        self.assertIn("--require-hashes", commands[0])
        self.assertIn(str(LOCK), commands[0])
        for command in commands:
            self.assertIn("--no-deps", command)
        for command in commands[1:]:
            self.assertIn("--no-build-isolation", command)
        self.assertRegex(
            commands[1][-1],
            r"^pywebview @ git\+https://github\.com/r0x0r/pywebview\.git@[0-9a-f]{40}$",
        )
        self.assertEqual(commands[2][-2:], ["-e", str(ROOT)])

    def test_pywebview_must_be_pinned_to_one_full_commit(self):
        document = '[project.optional-dependencies]\ndesktop = ["pywebview @ git+https://example.com/pywebview.git@main"]\n'
        with self.assertRaisesRegex(TunnelBoardError, "full commit"):
            build_lock.pywebview_requirement(document)

    def test_an_environment_that_differs_from_the_lock_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / build_lock.LOCK_RELATIVE_PATH).parent.mkdir(parents=True)
            (root / build_lock.LOCK_RELATIVE_PATH).write_text(
                "alpha==1.0 \\\n    --hash=sha256:00\n"
                "beta==2.0 ; sys_platform == 'never' \\\n    --hash=sha256:00\n",
                encoding="utf-8",
            )
            commit = "a" * 40
            (root / "pyproject.toml").write_text(
                "[project.optional-dependencies]\n"
                f'desktop = ["pywebview @ git+https://example.com/pywebview.git@{commit}"]\n',
                encoding="utf-8",
            )
            versions = {"alpha": "1.1"}
            installed = {"alpha", "pip", "pywebview"}
            with (
                patch.object(build_lock, "_installed_version", versions.get),
                patch.object(build_lock, "_installed_pywebview_commit", return_value=commit),
                patch.object(build_lock, "_installed_distributions", lambda: installed),
            ):
                with self.assertRaisesRegex(TunnelBoardError, r"alpha 1\.1 \(locked 1\.0\)") as raised:
                    build_lock.verify_locked_environment(root)
                self.assertNotIn("beta", str(raised.exception))
                self.assertIn(build_lock.INSTALL_COMMAND, str(raised.exception))

                versions["alpha"] = "1.0.0"
                build_lock.verify_locked_environment(root)

                self.assertNotIn("virtual environment", str(raised.exception))
                installed.add("unreviewed-package")
                with self.assertRaisesRegex(
                    TunnelBoardError, "unreviewed-package \\(not in the lock\\)"
                ) as raised:
                    build_lock.verify_locked_environment(root)
                # Installing over the environment cannot remove a package.
                self.assertIn("in a new virtual environment", str(raised.exception))
                installed.discard("unreviewed-package")

            with (
                patch.object(build_lock, "_installed_version", versions.get),
                patch.object(build_lock, "_installed_pywebview_commit", return_value="b" * 40),
                patch.object(build_lock, "_installed_distributions", lambda: installed),
            ):
                with self.assertRaisesRegex(TunnelBoardError, "pywebview"):
                    build_lock.verify_locked_environment(root)

    def test_only_artifact_builds_install_from_the_lock(self):
        for name in ("desktop-build.yml", "desktop-release.yml"):
            workflow = (WORKFLOWS / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertNotIn('pip install -e ".[desktop,packaging]"', workflow)
                self.assertEqual(
                    workflow.count("scripts/install-locked-build-environment.py"), 2
                )
                # The hosted interpreter can carry packages of its own (certifi
                # on macOS), so the artifact jobs install the lock into a fresh
                # virtual environment placed first on PATH.
                package = workflow.split("\n  rpm-package:\n", 1)[0]
                create = package.index("venv.create(")
                self.assertIn('os.environ["GITHUB_PATH"]', package[create:])
                self.assertLess(
                    create, package.index("python scripts/install-locked-build-environment.py")
                )
        validation = (WORKFLOWS / "desktop-validate.yml").read_text(encoding="utf-8")
        self.assertIn('pip install -e ".[browser,desktop,dev,packaging]"', validation)


if __name__ == "__main__":
    unittest.main()
