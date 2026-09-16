# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private, redacted production output for the desktop application."""

from __future__ import annotations

import os
import re
import threading
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import date, timedelta
from pathlib import Path
from typing import Callable, Iterator, TextIO

from .app_paths import ApplicationPaths
from .errors import TunnelBoardError
from .diagnostic_logging import DiagnosticRedactor


LOG_RETENTION_DAYS = 3
LOG_NAME = re.compile(r"application-(\d{4}-\d{2}-\d{2})\.log\Z")


def _private_directory(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise TunnelBoardError(f"desktop log directory is invalid: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        path.chmod(0o700)


class RedactingDailyLog:
    """Write to the current daily log and discard credential-shaped content."""

    encoding = "utf-8"
    errors = "replace"

    def __init__(
        self,
        directory: Path,
        *,
        today: Callable[[], date] = date.today,
    ) -> None:
        self.directory = directory
        self.today = today
        self._day: date | None = None
        self._stream: TextIO | None = None
        self._redactor = DiagnosticRedactor()
        self._lock = threading.Lock()

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        with self._lock:
            self._ensure_stream()
            assert self._stream is not None
            return self._stream.fileno()

    def write(self, value: str) -> int:
        if not isinstance(value, str):
            value = str(value)
        with self._lock:
            self._ensure_stream()
            assert self._stream is not None
            self._stream.write(self._redact(value))
        return len(value)

    def flush(self) -> None:
        with self._lock:
            if self._stream is not None:
                self._stream.flush()

    def close(self) -> None:
        with self._lock:
            if self._stream is not None:
                self._stream.close()
                self._stream = None

    def _ensure_stream(self) -> None:
        current = self.today()
        if current == self._day and self._stream is not None:
            return
        if self._stream is not None:
            self._stream.close()
        self._prune(current)
        path = self.directory / f"application-{current.isoformat()}.log"
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise TunnelBoardError(f"desktop log path is invalid: {path}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
        if os.name != "nt":
            os.fchmod(descriptor, 0o600)
        self._stream = os.fdopen(descriptor, "a", encoding="utf-8", buffering=1)
        self._day = current

    def _prune(self, current: date) -> None:
        cutoff = current - timedelta(days=LOG_RETENTION_DAYS - 1)
        for path in self.directory.glob("application-*.log"):
            match = LOG_NAME.fullmatch(path.name)
            if match is None:
                continue
            if path.is_symlink() or not path.is_file():
                raise TunnelBoardError(f"desktop log path is invalid: {path}")
            try:
                logged_on = date.fromisoformat(match.group(1))
            except ValueError:
                continue
            if logged_on < cutoff:
                path.unlink()
            elif os.name != "nt":
                path.chmod(0o600)

    def _redact(self, value: str) -> str:
        return self._redactor.redact(value)


@contextmanager
def desktop_output(
    paths: ApplicationPaths,
    *,
    today: Callable[[], date] = date.today,
) -> Iterator[RedactingDailyLog | None]:
    """Keep checkout output on the console and packaged output in private AppData."""
    if not paths.bundled:
        yield None
        return
    for directory in (paths.data_root, paths.data, paths.logs):
        _private_directory(directory)
    stream = RedactingDailyLog(paths.logs, today=today)
    try:
        with redirect_stdout(stream), redirect_stderr(stream):
            yield stream
    finally:
        stream.close()
