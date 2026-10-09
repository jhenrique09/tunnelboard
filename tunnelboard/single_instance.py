# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Recoverable single-instance lock and file-based activation signal."""

from __future__ import annotations

import json
import os
import platform
import secrets
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from .errors import TunnelBoardError


class SingleInstance:
    """Coordinate desktop activation without opening a network listener."""

    def __init__(self, runtime_root: Path, *, poll_interval: float = 0.25) -> None:
        self.root = runtime_root.resolve()
        self.lock_path = self.root / "desktop.lock"
        self.activation_path = self.root / "activate.request"
        self.poll_interval = poll_interval
        self.identifier = secrets.token_urlsafe(24)
        self._owned = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def acquire(self) -> bool:
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.root.chmod(0o700)
        for _attempt in range(2):
            try:
                descriptor = os.open(
                    self.lock_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except FileExistsError:
                if self._existing_process_is_alive():
                    return False
                self._remove_stale_lock()
                continue
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump({"pid": os.getpid(), "instance": self.identifier}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            self._owned = True
            return True
        return False

    def activate_existing(self) -> None:
        if not self._existing_process_is_alive():
            raise TunnelBoardError("the existing desktop instance is unavailable")
        temporary = self.activation_path.with_name(
            f".{self.activation_path.name}.{os.getpid()}"
        )
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(f"{time.time_ns()}\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.activation_path)
        finally:
            temporary.unlink(missing_ok=True)

    def watch(self, callback: Callable[[], None]) -> None:
        if not self._owned or self._thread is not None:
            raise TunnelBoardError("single-instance activation watcher is unavailable")

        def run() -> None:
            while not self._stop.wait(self.poll_interval):
                try:
                    self.activation_path.unlink()
                except FileNotFoundError:
                    continue
                except OSError:
                    continue
                callback()

        self._thread = threading.Thread(
            target=run,
            name="tunnelboard-desktop-activation",
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        self.activation_path.unlink(missing_ok=True)
        if self._owned and self._lock_is_ours():
            self.lock_path.unlink(missing_ok=True)
        self._owned = False

    def _existing_process_is_alive(self) -> bool:
        try:
            document = json.loads(self.lock_path.read_text(encoding="utf-8"))
            pid = document.get("pid")
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                return False
            os.kill(pid, 0)
            return not self._macos_pid_was_reused(pid)
        except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError, json.JSONDecodeError):
            return False
        except OSError:
            return False

    def _macos_pid_was_reused(self, pid: int) -> bool:
        if platform.system() != "Darwin":
            return False
        try:
            result = subprocess.run(
                ["ps", "-p", str(pid), "-o", "lstart="],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                return False
            started = datetime.strptime(
                result.stdout.strip(), "%a %b %d %H:%M:%S %Y"
            ).timestamp()
            return started > self.lock_path.stat().st_mtime + 1
        except (OSError, ValueError):
            return False

    def _remove_stale_lock(self) -> None:
        if self.lock_path.is_symlink():
            raise TunnelBoardError("refusing a symlink desktop instance lock")
        self.lock_path.unlink(missing_ok=True)

    def _lock_is_ours(self) -> bool:
        try:
            document = json.loads(self.lock_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        instance = document.get("instance") if isinstance(document, dict) else None
        return isinstance(instance, str) and secrets.compare_digest(
            instance, self.identifier
        )
