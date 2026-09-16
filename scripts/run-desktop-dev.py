#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run Vite HMR and restart the pywebview process when Python changes."""

from __future__ import annotations

import argparse
import os
import queue
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.app_paths import ApplicationPaths
from scripts.native_resources import prepare_development_native_resources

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
VITE_URL = "http://127.0.0.1:5173/"
VITE_PAGE_MODULE = "src/routes/+page.svelte"
VITE_START_TIMEOUT_SECONDS = 30.0
VITE_RETRY_INTERVAL_SECONDS = 0.1


def terminate(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    if os.name == "nt":
        terminated = subprocess.run(
            ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if terminated.returncode != 0 and process.poll() is None:
            process.terminate()
    else:
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def wait_for_vite(
    process: subprocess.Popen[bytes],
    *,
    url: str = VITE_URL,
    timeout: float = VITE_START_TIMEOUT_SECONDS,
    opener: Callable[..., Any] = urlopen,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> None:
    """Wait until Vite can transform the SPA page, not merely return its shell."""
    deadline = clock() + timeout
    readiness_url = f"{url.rstrip('/')}/{VITE_PAGE_MODULE}"
    while True:
        returncode = process.poll()
        if returncode is not None:
            raise RuntimeError(f"Vite exited before becoming ready (status {returncode})")
        remaining = deadline - clock()
        if remaining <= 0:
            raise RuntimeError(
                f"Vite did not render {url} within {timeout:.0f} seconds"
            )
        try:
            with opener(readiness_url, timeout=min(1.0, remaining)) as response:
                status = int(getattr(response, "status", 200))
                if 200 <= status < 300 and response.read(1):
                    return
        except (OSError, TimeoutError, URLError):
            pass
        sleeper(min(VITE_RETRY_INTERVAL_SECONDS, remaining))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--app-data",
        action="store_true",
        help="use existing platform AppData instead of checkout-local data",
    )
    return parser


def vite_command(npm: str) -> list[str]:
    return [
        npm,
        "--prefix",
        "web",
        "run",
        "dev",
        "--",
        "--host",
        "127.0.0.1",
        "--strictPort",
        "--mode",
        "desktop",
    ]


def vite_port_in_use(
    url: str = VITE_URL,
    *,
    connector: Callable[..., Any] = socket.create_connection,
) -> bool:
    parsed = urlparse(url)
    if parsed.hostname is None or parsed.port is None:
        raise RuntimeError(f"Vite URL has no host port: {url}")
    try:
        connection = connector((parsed.hostname, parsed.port), timeout=0.2)
    except OSError:
        return False
    connection.close()
    return True


def main(arguments: list[str] | None = None) -> int:
    options = build_parser().parse_args(arguments)
    print(f"[desktop-dev] Sources: {ROOT}", flush=True)
    print(f"[desktop-dev] Python: {sys.executable}", flush=True)
    print(f"[desktop-dev] Frontend: {VITE_URL} (live source reload)", flush=True)
    print(
        "[desktop-dev] Data: " + ("platform AppData" if options.app_data else "checkout"),
        flush=True,
    )
    prepare_development_native_resources(ROOT)
    if options.app_data:
        paths = ApplicationPaths.checkout_with_platform_data(checkout_root=ROOT)
        if not paths.config.is_file():
            raise SystemExit(
                f"Error: platform AppData configuration not found: {paths.config}"
            )
    try:
        from watchfiles import watch
    except ImportError as error:
        raise SystemExit("Error: install the dev dependency group") from error
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        raise SystemExit("Error: npm is unavailable")
    if vite_port_in_use():
        print(
            f"Error: {VITE_URL} is already in use; stop the previous desktop "
            "development launcher and retry.",
            file=sys.stderr,
        )
        return 1
    environment = dict(os.environ)
    environment["TUNNELBOARD_FRONTEND_MODE"] = "desktop"
    vite = subprocess.Popen(
        vite_command(npm),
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
        command = [
            sys.executable,
            "-m",
            "tunnelboard.desktop",
            "--dev-url",
            VITE_URL,
        ]
        if options.app_data:
            command.append("--app-data")
        return subprocess.Popen(
            command,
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
        try:
            wait_for_vite(vite)
        except RuntimeError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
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
