#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run rpmlint while strictly reviewing Fedora-blocked false positives."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence


ROOT = Path(__file__).resolve().parent.parent
RPMLINT_POLICY = ROOT / "packaging/linux/tunnelboard.rpmlintrc"
ERROR_RE = re.compile(r"^[^:\n]+: E: (?P<finding>.+)$", re.MULTILINE)
REVIEWED_BLOCKED_FINDINGS = frozenset(
    {
        "statically-linked-binary /usr/lib64/tunnelboard/_internal/native/"
        "routing-service/tunnelboard-routing-service",
        "missing-call-to-setgroups-before-setuid "
        "/usr/lib64/tunnelboard/_internal/libblkid.so.1",
        "missing-call-to-setgroups-before-setuid "
        "/usr/lib64/tunnelboard/_internal/libmount.so.1",
    }
)


def rpmlint_errors(output: str) -> frozenset[str]:
    """Return every error finding from rpmlint's package-prefixed output."""

    return frozenset(match.group("finding") for match in ERROR_RE.finditer(output))


def validation_exit_code(returncode: int, output: str) -> int:
    """Accept only exact reviewed findings that Fedora prevents filtering."""

    if returncode == 0:
        return 0
    errors = rpmlint_errors(output)
    if errors and errors <= REVIEWED_BLOCKED_FINDINGS:
        return 0
    return returncode or 1


def main(arguments: Sequence[str] | None = None) -> int:
    package_arguments = list(arguments if arguments is not None else sys.argv[1:])
    if not package_arguments:
        print("usage: check-rpm.py RPM [RPM ...]", file=sys.stderr)
        return 2
    executable = shutil.which("rpmlint")
    if executable is None:
        print("Error: rpmlint is not installed", file=sys.stderr)
        return 127
    command = [
        executable,
        "--rpmlintrc",
        str(RPMLINT_POLICY),
        *package_arguments,
    ]
    try:
        environment = dict(os.environ)
        environment.update({"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
        result = subprocess.run(
            command,
            cwd=ROOT,
            env=environment,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except OSError as error:
        print(f"Error: could not execute rpmlint: {error}", file=sys.stderr)
        return 127
    sys.stdout.write(result.stdout)
    exit_code = validation_exit_code(result.returncode, result.stdout)
    if result.returncode != 0 and exit_code == 0:
        count = len(rpmlint_errors(result.stdout))
        print(
            f"Accepted {count} reviewed Fedora-blocked rpmlint finding(s).",
            file=sys.stderr,
        )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
