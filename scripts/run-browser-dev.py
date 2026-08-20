#!/usr/bin/env python3
"""Run FastAPI reload and Vite HMR as one browser-development group."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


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


def main() -> int:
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
            "tunnelboard.api:create_app",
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
