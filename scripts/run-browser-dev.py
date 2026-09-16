#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run FastAPI reload and Vite HMR as one browser-development group."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.app_paths import ApplicationPaths
from scripts.native_resources import prepare_development_native_resources


def terminate(processes: list[subprocess.Popen[bytes]]) -> None:
    for process in processes:
        if process.poll() is None:
            process.terminate()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and any(
        process.poll() is None for process in processes
    ):
        time.sleep(0.05)
    for process in processes:
        if process.poll() is None:
            process.kill()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--app-data",
        action="store_true",
        help="use existing platform AppData instead of checkout-local data",
    )
    return parser


def main(arguments: list[str] | None = None) -> int:
    options = build_parser().parse_args(arguments)
    prepare_development_native_resources(ROOT)
    api_factory = "tunnelboard.api:create_app"
    if options.app_data:
        paths = ApplicationPaths.checkout_with_platform_data(checkout_root=ROOT)
        if not paths.config.is_file():
            raise SystemExit(
                f"Error: platform AppData configuration not found: {paths.config}"
            )
        api_factory = "tunnelboard.api:create_app_data_development_app"
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise SystemExit("Error: npm is unavailable")
    environment = dict(os.environ)
    environment["TUNNELBOARD_FRONTEND_MODE"] = "browser"
    commands = [
        [
            sys.executable,
            "-m",
            "uvicorn",
            api_factory,
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            "8844",
            "--reload",
        ],
        [npm, "--prefix", "web", "run", "dev", "--", "--host", "127.0.0.1"],
    ]
    processes = [
        subprocess.Popen(command, cwd=ROOT, env=environment) for command in commands
    ]

    def stop(_signal, _frame):
        terminate(processes)

    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, stop)
    try:
        while True:
            for process in processes:
                code = process.poll()
                if code is not None:
                    return code
            time.sleep(0.2)
    finally:
        terminate(processes)


if __name__ == "__main__":
    raise SystemExit(main())
