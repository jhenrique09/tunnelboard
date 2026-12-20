# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Single-instance lock held by the operating system and a file-based activation signal."""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable, Protocol

from .errors import TunnelBoardError


class FileLock(Protocol):
    def try_lock(self, descriptor: int) -> bool: ...
    def unlock(self, descriptor: int) -> None: ...


class PosixFileLock:
    """``flock`` on the open lock file; the kernel releases it when the process dies."""

    def __init__(self, fcntl_module: Any = None) -> None:
        if fcntl_module is None:
            import fcntl as fcntl_module
        self.fcntl = fcntl_module

    def try_lock(self, descriptor: int) -> bool:
        try:
            self.fcntl.flock(descriptor, self.fcntl.LOCK_EX | self.fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError):
            return False
        return True

    def unlock(self, descriptor: int) -> None:
        self.fcntl.flock(descriptor, self.fcntl.LOCK_UN)


class WindowsFileLock:
    """A one-byte ``msvcrt`` region lock; Windows releases it with the handle."""

    def __init__(self, msvcrt_module: Any = None) -> None:
        if msvcrt_module is None:
            import msvcrt as msvcrt_module
        self.msvcrt = msvcrt_module

    def try_lock(self, descriptor: int) -> bool:
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            self.msvcrt.locking(descriptor, self.msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def unlock(self, descriptor: int) -> None:
        os.lseek(descriptor, 0, os.SEEK_SET)
        self.msvcrt.locking(descriptor, self.msvcrt.LK_UNLCK, 1)


def default_file_lock() -> FileLock:
    return WindowsFileLock() if os.name == "nt" else PosixFileLock()


class SingleInstance:
    """Coordinate desktop activation without opening a network listener.

    Ownership is an OS lock held on ``desktop.lock`` for the life of the process,
    never a PID probe: a PID can be reused after a crash or a reboot, and on
    Windows ``os.kill(pid, 0)`` signals or terminates the process it names. The
    lock file is never deleted, because removing it while another process opens
    it would let two instances lock two different files.
    """

    def __init__(
        self,
        runtime_root: Path,
        *,
        poll_interval: float = 0.25,
        file_lock: FileLock | None = None,
    ) -> None:
        self.root = runtime_root.resolve()
        self.lock_path = self.root / "desktop.lock"
        self.activation_path = self.root / "activate.request"
        self.poll_interval = poll_interval
        self.identifier = secrets.token_urlsafe(24)
        self.file_lock = file_lock or default_file_lock()
        self._descriptor: int | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def _owned(self) -> bool:
        return self._descriptor is not None

    def acquire(self) -> bool:
        if self._owned:
            return True
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.root.chmod(0o700)
        if self.lock_path.is_symlink():
            raise TunnelBoardError("refusing a symlink desktop instance lock")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as error:
            raise TunnelBoardError(
                f"the desktop instance lock is unavailable: {self.lock_path}"
            ) from error
        try:
            if not self.file_lock.try_lock(descriptor):
                os.close(descriptor)
                return False
        except BaseException:
            os.close(descriptor)
            raise
        self._descriptor = descriptor
        self._record_owner(descriptor)
        # A request left by an earlier session must not pop the window of a
        # tray-only start.
        self.activation_path.unlink(missing_ok=True)
        return True

    def _record_owner(self, descriptor: int) -> None:
        """Write the owner for diagnostics only; ownership is the OS lock."""
        content = json.dumps({"pid": os.getpid(), "instance": self.identifier}).encode()
        try:
            # Keep byte 0 (the Windows lock region) and write after it.
            os.ftruncate(descriptor, 1)
            os.lseek(descriptor, 1, os.SEEK_SET)
            os.write(descriptor, content)
            os.fsync(descriptor)
        except OSError:
            pass

    def activate_existing(self) -> None:
        """Ask the instance that holds the lock to show its window."""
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
        descriptor = self._descriptor
        self._descriptor = None
        if descriptor is None:
            return
        self.activation_path.unlink(missing_ok=True)
        try:
            self.file_lock.unlock(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)
