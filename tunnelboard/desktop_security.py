# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Security primitives shared by the pywebview desktop adapters."""

from __future__ import annotations

import base64
import binascii
import os
import re
import secrets
import shutil
import threading
from dataclasses import dataclass
from pathlib import Path

from .clients import MAX_BUNDLE_BYTES, MAX_PROFILE_BYTES, MAX_SUPPORT_FILES
from .connection_archives import MAX_ARCHIVE_BYTES
from .errors import TunnelBoardError


CORRELATION_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
UPLOAD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
MAX_UPLOAD_CHUNK_BYTES = 256 * 1024


class DesktopSession:
    """One in-memory pywebview session token with constant-time validation."""

    def __init__(self, token: str | None = None) -> None:
        self._token = token or secrets.token_urlsafe(32)
        self._active = True

    @property
    def token(self) -> str:
        if not self._active:
            raise TunnelBoardError("the desktop session has ended")
        return self._token

    def validate(self, supplied: object) -> None:
        valid_shape = isinstance(supplied, str) and len(supplied) == len(self._token)
        candidate = supplied if valid_shape else "\0" * len(self._token)
        if not self._active or not secrets.compare_digest(candidate, self._token):
            raise TunnelBoardError("invalid desktop session")

    def revoke(self) -> None:
        self._active = False
        self._token = secrets.token_urlsafe(32)


def validate_correlation_id(value: object) -> str:
    if not isinstance(value, str) or not CORRELATION_RE.fullmatch(value):
        raise TunnelBoardError("invalid correlation id")
    return value


def validate_base_name(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 255:
        raise TunnelBoardError("upload name must be a non-empty base name")
    if Path(value).name != value or value in {".", ".."} or "\\" in value:
        raise TunnelBoardError("upload name must not contain a path")
    return value


@dataclass
class _Upload:
    identifier: str
    name: str
    path: Path
    limit: int
    expected_size: int
    size: int = 0
    complete: bool = False


class DesktopUploadStore:
    """Receive bounded base64 chunks into owner-only staging files."""

    def __init__(self, staging_root: Path) -> None:
        self.root = staging_root.resolve() / "desktop-uploads"
        self._ensure_root()
        self._uploads: dict[str, _Upload] = {}
        self._lock = threading.Lock()
        self.clear()

    def _ensure_root(self) -> None:
        """Create the private upload directory, again if something removed it."""
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.root.chmod(0o700)

    def begin(self, name: object, expected_size: object, kind: object) -> str:
        filename = validate_base_name(name)
        if not isinstance(expected_size, int) or isinstance(expected_size, bool):
            raise TunnelBoardError("upload size must be an integer")
        limits = {
            "profile": MAX_PROFILE_BYTES,
            "support": MAX_BUNDLE_BYTES,
            "archive": MAX_ARCHIVE_BYTES,
        }
        limit = limits.get(kind, -1)
        if kind not in limits or not 0 <= expected_size <= limit:
            raise TunnelBoardError("upload size exceeds the allowed limit")
        with self._lock:
            if len(self._uploads) >= MAX_SUPPORT_FILES + 1:
                raise TunnelBoardError("too many desktop uploads are active")
            identifier = secrets.token_urlsafe(32)
            self._ensure_root()
            path = self.root / identifier
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
            self._uploads[identifier] = _Upload(
                identifier, filename, path, limit, expected_size
            )
            return identifier

    def append(self, identifier: object, encoded: object, *, final: bool) -> dict[str, object]:
        if not isinstance(identifier, str) or not UPLOAD_ID_RE.fullmatch(identifier):
            raise TunnelBoardError("invalid upload id")
        if not isinstance(encoded, str) or len(encoded) > (MAX_UPLOAD_CHUNK_BYTES * 4 // 3) + 8:
            raise TunnelBoardError("upload chunk is invalid or too large")
        try:
            content = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as error:
            raise TunnelBoardError("upload chunk is not valid base64") from error
        if len(content) > MAX_UPLOAD_CHUNK_BYTES:
            raise TunnelBoardError("upload chunk is too large")
        with self._lock:
            upload = self._uploads.get(identifier)
            if upload is None or upload.complete:
                raise TunnelBoardError("unknown or completed upload")
            if upload.size + len(content) > upload.limit:
                self._discard_locked(identifier)
                raise TunnelBoardError("upload exceeds the allowed limit")
            with upload.path.open("ab") as stream:
                stream.write(content)
                stream.flush()
            upload.size += len(content)
            if final:
                if upload.size != upload.expected_size:
                    self._discard_locked(identifier)
                    raise TunnelBoardError("upload size does not match its declaration")
                upload.complete = True
            return {"upload_id": identifier, "size": upload.size, "complete": upload.complete}

    def consume(self, identifier: object) -> tuple[str, bytes]:
        if not isinstance(identifier, str) or not UPLOAD_ID_RE.fullmatch(identifier):
            raise TunnelBoardError("invalid upload id")
        with self._lock:
            upload = self._uploads.get(identifier)
            if upload is None or not upload.complete:
                raise TunnelBoardError("upload is incomplete or unknown")
            try:
                content = upload.path.read_bytes()
                if len(content) != upload.size or len(content) > upload.limit:
                    raise TunnelBoardError("staged upload changed unexpectedly")
                return upload.name, content
            finally:
                self._discard_locked(identifier)

    def cancel(self, identifier: object) -> None:
        if not isinstance(identifier, str) or not UPLOAD_ID_RE.fullmatch(identifier):
            raise TunnelBoardError("invalid upload id")
        with self._lock:
            self._discard_locked(identifier)

    def clear(self) -> None:
        with self._lock:
            self._uploads.clear()
            try:
                entries = tuple(self.root.iterdir())
            except FileNotFoundError:
                return
            for entry in entries:
                try:
                    if entry.is_symlink() or entry.is_file():
                        entry.unlink()
                    elif entry.is_dir():
                        shutil.rmtree(entry)
                except FileNotFoundError:
                    continue

    def _discard_locked(self, identifier: str) -> None:
        upload = self._uploads.pop(identifier, None)
        if upload is not None:
            upload.path.unlink(missing_ok=True)
