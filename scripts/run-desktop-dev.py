#!/usr/bin/env python3
"""Run Vite HMR and restart the pywebview process when Python changes."""

from __future__ import annotations

import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IGNORED_PARTS = {
    ".git",
    ".venv",
    "node_modules",
    "build",
    "dist",
    "data",
    "generated",
    "clients",
}


def terminate(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def main() -> int:
    try:
        from watchfiles import watch
    except ImportError as error:
        raise SystemExit("Error: install the dev dependency group") from error
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise SystemExit("Error: npm is unavailable")
    environment = dict(os.environ)
    environment["TUNNELBOARD_FRONTEND_MODE"] = "desktop"
    vite = subprocess.Popen(
        [
            npm,
            "--prefix",
            "web",
            "run",
            "dev",
            "--",
            "--host",
            "127.0.0.1",
            "--mode",
            "desktop",
        ],
        cwd=ROOT,
        env=environment,
    )
    desktop: subprocess.Popen[bytes] | None = None
    changes: queue.Queue[bool] = queue.Queue()
    stop_event = threading.Event()

    def watch_python() -> None:
        def selected(_change, path: str) -> bool:
            candidate = Path(path)
            return candidate.suffix == ".py" and not any(
                part in IGNORED_PARTS for part in candidate.parts
            )

        for _changes in watch(ROOT / "tunnelboard", watch_filter=selected, stop_event=stop_event):
            changes.put(True)

    watcher = threading.Thread(target=watch_python, name="tunnelboard-dev-watch", daemon=True)
    watcher.start()

    def start_desktop() -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [
                sys.executable,
                "-m",
                "tunnelboard.desktop",
                "--dev-url",
                "http://127.0.0.1:5173/",
            ],
            cwd=ROOT,
            env=environment,
        )

    def stop(_signal, _frame):
        stop_event.set()
        terminate(desktop)
        terminate(vite)

    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, stop)
    try:
        time.sleep(0.5)
        desktop = start_desktop()
        while True:
            if vite.poll() is not None:
                return vite.returncode or 1
            if desktop.poll() is not None:
                return desktop.returncode or 1
            try:
                changes.get(timeout=0.2)
            except queue.Empty:
                continue
            terminate(desktop)
            while not changes.empty():
                changes.get_nowait()
            desktop = start_desktop()
    finally:
        stop_event.set()
        terminate(desktop)
        terminate(vite)
        watcher.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main())
