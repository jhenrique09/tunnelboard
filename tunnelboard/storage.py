# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Atomic local configuration persistence."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable

from .core import load_settings
from .errors import TunnelBoardError
from .routing_history import RoutingHistoryError, RoutingHistoryStore, canonical_snapshot, routing_sha256, source_sha256_bytes


# Windows refuses to replace a file another process holds open without delete
# sharing (an editor, an indexer, an antivirus scan) with a sharing violation,
# reported as PermissionError. Such a hold is normally brief.
REPLACE_RETRY_SECONDS = 2.0
REPLACE_RETRY_INTERVAL = 0.05


def replace_file(source: Path, destination: Path, *, windows: bool | None = None) -> None:
    """`os.replace`, retried briefly on Windows while the target is held open."""
    retry = os.name == "nt" if windows is None else windows
    deadline = time.monotonic() + REPLACE_RETRY_SECONDS
    while True:
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if not retry or time.monotonic() >= deadline:
                raise
            time.sleep(REPLACE_RETRY_INTERVAL)


ConfigDocument = dict[str, object]
ConfigMutation = Callable[[ConfigDocument], ConfigDocument]


class ConfigRepository:
    """Read and atomically replace the local JSON source of truth."""

    def __init__(self, path: Path, history: RoutingHistoryStore | None = None) -> None:
        self.path = path.resolve()
        self._lock = threading.RLock()
        self.history = history
        self._action = threading.local()

    @contextmanager
    def action(self, code: str, reference: str | None = None):
        with self._lock:
            previous = getattr(self._action, "value", None)
            state = {
                "action": (code, reference),
                "document": self.read(),
                "created": [],
            }
            self._action.value = state
            try:
                yield
            except Exception:
                if self.history is not None and self.read() == state["document"]:
                    self.history.discard_pending(state["created"])
                    self.history.ensure_current(self.read(), self.source_sha256())
                raise
            finally:
                self._action.value = previous

    @contextmanager
    def locked(self):
        with self._lock:
            yield

    def initialize_history(self):
        """The revision describing the saved configuration, recording one if needed.

        When the newest revision already describes the file on disk, nothing has
        to be written and it is returned without taking the repository lock, so a
        dashboard snapshot never waits behind a long route activation. Writes
        replace the file atomically, so the file read here is always whole.
        """
        if self.history is None:
            return None
        try:
            latest = self.history.latest()
            if latest is not None and latest.source_sha256 == self.source_sha256():
                return latest
        except (RoutingHistoryError, TunnelBoardError):
            pass
        with self._lock:
            return self.history.ensure_current(self.read(), self.source_sha256())

    def source_sha256(self) -> str:
        try:
            return source_sha256_bytes(self.path.read_bytes())
        except OSError as error:
            raise TunnelBoardError(f"configuration file not found: {self.path}") from error

    def read(self) -> ConfigDocument:
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as error:
            raise TunnelBoardError(f"configuration file not found: {self.path}") from error
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise TunnelBoardError(f"invalid JSON in {self.path}: {error}") from error
        if not isinstance(document, dict):
            raise TunnelBoardError("configuration must be a JSON object")
        return document

    def replace(
        self,
        document: ConfigDocument,
        *,
        action: str | None = None,
        action_reference: str | None = None,
    ) -> None:
        with self._lock:
            self._replace_with_history_locked(document, action, action_reference)

    def mutate(
        self,
        mutation: ConfigMutation,
        *,
        action: str | None = None,
        action_reference: str | None = None,
    ) -> ConfigDocument:
        with self._lock:
            updated = mutation(self.read())
            self._replace_with_history_locked(updated, action, action_reference)
            return updated

    def _replace_with_history_locked(
        self,
        document: ConfigDocument,
        action: str | None,
        action_reference: str | None,
    ) -> None:
        if self.history is None:
            self._replace_locked(document)
            return
        current = self.read()
        previous_hash = self.source_sha256()
        latest = self.history.ensure_current(current, previous_hash)
        current_snapshot = canonical_snapshot(current)
        candidate_snapshot = canonical_snapshot(document)
        if routing_sha256(current_snapshot) == routing_sha256(candidate_snapshot):
            self._replace_locked(document)
            self.history.ensure_current(document, self.source_sha256())
            return
        action_state = getattr(self._action, "value", None)
        selected = (
            (action, action_reference)
            if action
            else action_state["action"] if action_state else None
        )
        code, reference = selected or ("configuration_changed", None)
        encoded = self._encoded(document)
        candidate_hash = source_sha256_bytes(encoded)
        revision = self.history.prepare(
            action=code,
            action_reference=reference,
            snapshot=candidate_snapshot,
            source_sha256=candidate_hash,
            previous_source_sha256=previous_hash,
        )
        try:
            self._replace_locked(document)
        except Exception:
            self.history.discard_prepared(revision.id)
            raise
        commit_error: Exception | None = None
        for _attempt in range(2):
            try:
                self.history.commit(revision.id)
                if action_state is not None:
                    action_state["created"].append(revision.id)
                return
            except Exception as error:
                commit_error = error
        raise RoutingHistoryError(
            "configuration_saved_history_pending"
        ) from commit_error

    def _replace_locked(self, document: ConfigDocument) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", dir=self.path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(self._encoded(document))
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            load_settings(temporary)
            replace_file(temporary, self.path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise

    @staticmethod
    def _encoded(document: ConfigDocument) -> bytes:
        return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
