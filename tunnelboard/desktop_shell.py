# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Bounded terminal sessions owned by one desktop window."""

from __future__ import annotations

import base64
import binascii
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Callable

from .errors import TunnelBoardError


MAX_SHELL_SESSIONS = 4
MAX_SHELL_READ_BYTES = 64 * 1024
MAX_SHELL_WRITE_BYTES = 64 * 1024
MIN_ROWS = 5
MAX_ROWS = 200
MIN_COLUMNS = 10
MAX_COLUMNS = 500


@dataclass
class DesktopShellSession:
    identifier: str
    owner: str
    process: Any
    closed: bool = False

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.process.close()
        except (EOFError, OSError):
            pass


class DesktopShellManager:
    """Map opaque handles to fixed container-shell processes."""

    def __init__(self, opener: Callable[[str], Any]) -> None:
        self.opener = opener
        self._sessions: dict[str, DesktopShellSession] = {}
        self._opening = 0
        self._lock = threading.Lock()

    def open(self, client: str, owner: str) -> str:
        if not isinstance(client, str) or not client:
            raise TunnelBoardError("client must be a non-empty string")
        # Reserve the slot before the slow open, so concurrent opens cannot all
        # pass the check and exceed the limit.
        with self._lock:
            if len(self._sessions) + self._opening >= MAX_SHELL_SESSIONS:
                raise TunnelBoardError("too many desktop terminal sessions are open")
            self._opening += 1
        try:
            process = self.opener(client)
        except BaseException:
            with self._lock:
                self._opening -= 1
            raise
        identifier = secrets.token_urlsafe(32)
        with self._lock:
            self._opening -= 1
            self._sessions[identifier] = DesktopShellSession(
                identifier, owner, process
            )
        return identifier

    def read(self, identifier: str, owner: str, maximum: int = 4096) -> dict[str, object]:
        if not isinstance(maximum, int) or isinstance(maximum, bool) or not 1 <= maximum <= MAX_SHELL_READ_BYTES:
            raise TunnelBoardError("terminal read size is outside the allowed range")
        session = self._owned(identifier, owner)
        chunk = session.process.read(maximum)
        if not isinstance(chunk, bytes):
            raise TunnelBoardError("terminal returned invalid output")
        if not chunk:
            self.close(identifier, owner)
        return {
            "data": base64.b64encode(chunk).decode("ascii"),
            "eof": not chunk,
        }

    def write(self, identifier: str, owner: str, encoded: object) -> dict[str, int]:
        if not isinstance(encoded, str) or len(encoded) > (MAX_SHELL_WRITE_BYTES * 4 // 3) + 8:
            raise TunnelBoardError("terminal input is invalid or too large")
        try:
            content = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as error:
            raise TunnelBoardError("terminal input is not valid base64") from error
        if len(content) > MAX_SHELL_WRITE_BYTES:
            raise TunnelBoardError("terminal input is too large")
        written = self._owned(identifier, owner).process.write(content)
        return {"written": len(content) if written is None else int(written)}

    def resize(self, identifier: str, owner: str, rows: object, columns: object) -> None:
        if (
            not isinstance(rows, int)
            or isinstance(rows, bool)
            or not MIN_ROWS <= rows <= MAX_ROWS
            or not isinstance(columns, int)
            or isinstance(columns, bool)
            or not MIN_COLUMNS <= columns <= MAX_COLUMNS
        ):
            raise TunnelBoardError("terminal dimensions are outside the allowed range")
        self._owned(identifier, owner).process.resize(rows, columns)

    def close(self, identifier: str, owner: str) -> None:
        with self._lock:
            session = self._sessions.get(identifier)
            if session is None or not secrets.compare_digest(session.owner, owner):
                raise TunnelBoardError("terminal session is unavailable to this window")
            self._sessions.pop(identifier)
        session.close()

    def close_owner(self, owner: str) -> None:
        with self._lock:
            selected = [
                session
                for session in self._sessions.values()
                if secrets.compare_digest(session.owner, owner)
            ]
            for session in selected:
                self._sessions.pop(session.identifier, None)
        for session in selected:
            session.close()

    def _owned(self, identifier: object, owner: str) -> DesktopShellSession:
        if not isinstance(identifier, str):
            raise TunnelBoardError("invalid terminal session")
        with self._lock:
            session = self._sessions.get(identifier)
        if session is None or not secrets.compare_digest(session.owner, owner) or session.closed:
            raise TunnelBoardError("terminal session is unavailable to this window")
        return session
