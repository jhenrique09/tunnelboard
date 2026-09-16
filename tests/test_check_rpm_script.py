# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "check_rpm", ROOT / "scripts/check-rpm.py"
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load the RPM validation script")
CHECK_RPM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK_RPM)


class CheckRpmScriptTestCase(unittest.TestCase):
    def test_accepts_only_the_exact_fedora_blocked_findings(self):
        output = "\n".join(
            f"tunnelboard.aarch64: E: {finding}"
            for finding in CHECK_RPM.REVIEWED_BLOCKED_FINDINGS
        )

        self.assertEqual(CHECK_RPM.validation_exit_code(64, output), 0)
        self.assertEqual(
            CHECK_RPM.rpmlint_errors(output),
            CHECK_RPM.REVIEWED_BLOCKED_FINDINGS,
        )

    def test_rejects_an_unreviewed_error(self):
        output = (
            "tunnelboard.aarch64: E: zero-length "
            "/usr/lib64/tunnelboard/_internal/lib/gdk-pixbuf/loaders.cache"
        )

        self.assertEqual(CHECK_RPM.validation_exit_code(64, output), 64)

    def test_rejects_a_reviewed_category_at_another_path(self):
        output = (
            "tunnelboard.aarch64: E: statically-linked-binary "
            "/usr/lib64/tunnelboard/_internal/unexpected"
        )

        self.assertEqual(CHECK_RPM.validation_exit_code(64, output), 64)

    def test_preserves_a_non_lint_command_failure(self):
        self.assertEqual(CHECK_RPM.validation_exit_code(2, "rpmlint crashed"), 2)

    def test_main_forces_an_available_utf8_locale_for_rpmlint(self):
        with (
            patch.object(CHECK_RPM.shutil, "which", return_value="/usr/bin/rpmlint"),
            patch.object(
                CHECK_RPM.subprocess,
                "run",
                return_value=SimpleNamespace(returncode=0, stdout="clean\n"),
            ) as run,
        ):
            self.assertEqual(CHECK_RPM.main(["artifact.rpm"]), 0)

        environment = run.call_args.kwargs["env"]
        self.assertEqual(environment["LANG"], "C.UTF-8")
        self.assertEqual(environment["LC_ALL"], "C.UTF-8")


if __name__ == "__main__":
    unittest.main()
