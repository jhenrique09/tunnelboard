#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Install the hash-locked environment that desktop artifacts are built in.

Run it with the interpreter that will build: it installs
packaging/requirements/desktop-build.lock with every hash required, then pywebview
from the commit pyproject.toml pins and the project from this checkout, both
without dependencies and without build isolation, so nothing is resolved outside
the lock. Development installs are unaffected.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.build_lock import install_commands  # noqa: E402


def main() -> int:
    for command in install_commands(ROOT, sys.executable):
        result = subprocess.run(command, cwd=ROOT, check=False)
        if result.returncode != 0:
            return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
