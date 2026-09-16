#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the compiled SPA in pywebview from a source checkout."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.desktop import main as desktop_main
from scripts.native_resources import prepare_development_native_resources


def build_frontend(*, root: Path = ROOT, runner=subprocess.run) -> None:
    """Produce the static desktop SPA before an explicit checkout launch."""

    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise SystemExit("Error: npm is required to build the desktop frontend")
    environment = dict(os.environ)
    environment["TUNNELBOARD_FRONTEND_MODE"] = "desktop"
    result = runner(
        [npm, "--prefix", "web", "run", "build"],
        cwd=root,
        env=environment,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit("Error: the desktop frontend build failed")
    if not (root / "web/build/index.html").is_file():
        raise SystemExit(
            "Error: the desktop frontend build did not produce web/build/index.html"
        )


def main(arguments: list[str] | None = None) -> int:
    if not getattr(sys, "frozen", False):
        prepare_development_native_resources(ROOT)
        build_frontend()
    return desktop_main(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
