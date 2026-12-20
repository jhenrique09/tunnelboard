#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Regenerate packaging/requirements/desktop-build.lock with uv.

The lock is universal: one file, with environment markers, for every desktop
target. Every entry carries SHA-256 hashes. pywebview is left out because its
pinned git commit cannot carry a hash; the project itself is never in the lock.
Run this after changing a pin in the `desktop` or `packaging` extras.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.build_lock import (  # noqa: E402
    LOCK_INPUT_RELATIVE_PATH,
    LOCK_PYTHON_VERSION,
    LOCK_RELATIVE_PATH,
    LOCKED_EXTRAS,
    UNLOCKED_PACKAGE,
)


def main() -> int:
    uv = shutil.which("uv")
    if uv is None:
        print("Error: uv is required to regenerate the lock", file=sys.stderr)
        return 1
    command = [
        uv, "pip", "compile", "pyproject.toml", LOCK_INPUT_RELATIVE_PATH.as_posix(),
        *(argument for extra in LOCKED_EXTRAS for argument in ("--extra", extra)),
        "--universal", "--python-version", LOCK_PYTHON_VERSION,
        "--generate-hashes", "--no-emit-package", UNLOCKED_PACKAGE,
        "--custom-compile-command", "python scripts/lock-desktop-build.py",
        "--output-file", LOCK_RELATIVE_PATH.as_posix(),
    ]
    return subprocess.run(command, cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
