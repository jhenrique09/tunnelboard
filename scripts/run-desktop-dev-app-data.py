#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run desktop HMR against the existing platform AppData."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def main(arguments: list[str] | None = None) -> int:
    command = [
        sys.executable,
        str(ROOT / "scripts/run-desktop-dev.py"),
        "--app-data",
        *(arguments or []),
    ]
    return subprocess.run(command, cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
