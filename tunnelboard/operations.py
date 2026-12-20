# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Persistent local operation tracking and bounded background execution."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable

from .errors import TunnelBoardError, operator_message_of
from .diagnostic_logging import report_exception
from .localization import Message, message


@dataclass(frozen=True)
class OperationRecord:
    id: str
    kind: str
    status: str
    step: str
    message_code: str
    message_arguments: dict[str, object]
    result: dict[str, object] | None
    error_code: str | None
    error_arguments: dict[str, object] | None
    created_at: str
    updated_at: str
    # An interactive login is a long operation with a pause in the middle, which
    # this model already expresses. The challenge rides here as a typed field so
    # the UI that already polls the record needs no new transport.
    challenge: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


# Settled operations are history for the interface, not an audit log.
OPERATION_RETENTION_DAYS = 30
OPERATION_RETENTION_COUNT = 500


class OperationStore:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        self._initialize()
        self.prune()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS operations (
                        id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        status TEXT NOT NULL,
                        step TEXT NOT NULL,
                        message TEXT NOT NULL DEFAULT '',
                        result_json TEXT,
                        error TEXT,
                        message_code TEXT,
                        message_arguments_json TEXT,
                        error_code TEXT,
                        error_arguments_json TEXT,
                        challenge_json TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(operations)")
                }
                for name, declaration in (
                    ("challenge_json", "TEXT"),
                    ("message_code", "TEXT"),
                    ("message_arguments_json", "TEXT"),
                    ("error_code", "TEXT"),
                    ("error_arguments_json", "TEXT"),
                ):
                    if name not in columns:
                        connection.execute(
                            f"ALTER TABLE operations ADD COLUMN {name} {declaration}"
                        )

    def prune(
        self,
        *,
        retention_days: int = OPERATION_RETENTION_DAYS,
        keep: int = OPERATION_RETENTION_COUNT,
    ) -> int:
        """Delete settled operations that are old, or beyond the newest ``keep``."""
        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat()
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    DELETE FROM operations
                    WHERE status IN ('succeeded', 'failed')
                      AND (
                        updated_at < ?
                        OR id NOT IN (
                            SELECT id FROM operations
                            WHERE status IN ('succeeded', 'failed')
                            ORDER BY updated_at DESC LIMIT ?
                        )
                      )
                    """,
                    (cutoff, keep),
                )
        return cursor.rowcount

    def abandon_running(self) -> int:
        """Fail the operations a departed process left behind, and say why.

        An operation is carried out by a thread in this process, so one that is still
        marked running when a process starts cannot be advancing: whatever owned it is
        gone — a crash, or the development reloader restarting the application while it
        worked. Left as running, the interface waits for a step that will never come,
        which looks exactly like an operation that is merely slow.
        """
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    UPDATE operations
                    SET status = 'failed', step = 'failed', message = '', error = NULL,
                        message_code = 'operation.failed',
                        message_arguments_json = '{}',
                        error_code = 'operation.interrupted',
                        error_arguments_json = '{}',
                        challenge_json = NULL, updated_at = ?
                    WHERE status IN ('queued', 'running')
                    """,
                    (datetime.now(UTC).isoformat(),),
                )
        return cursor.rowcount

    def create(self, kind: str) -> OperationRecord:
        now = datetime.now(UTC).isoformat()
        operation = OperationRecord(
            id=str(uuid.uuid4()),
            kind=kind,
            status="queued",
            step="queued",
            message_code="operation.queued",
            message_arguments={},
            result=None,
            error_code=None,
            error_arguments=None,
            created_at=now,
            updated_at=now,
        )
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO operations
                        (id, kind, status, step, message, result_json, error,
                         message_code, message_arguments_json, error_code,
                         error_arguments_json, challenge_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, '', NULL, NULL, ?, '{}', NULL, NULL, NULL, ?, ?)
                    """,
                    (
                        operation.id,
                        operation.kind,
                        operation.status,
                        operation.step,
                        operation.message_code,
                        operation.created_at,
                        operation.updated_at,
                    ),
                )
        return operation

    def update(
        self,
        operation_id: str,
        *,
        status: str,
        step: str,
        operator_message: Message,
        result: dict[str, object] | None = None,
        operator_error: Message | None = None,
        challenge: dict[str, object] | None = None,
    ) -> OperationRecord:
        updated_at = datetime.now(UTC).isoformat()
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    UPDATE operations
                    SET status = ?, step = ?, message = '', result_json = ?, error = NULL,
                        message_code = ?, message_arguments_json = ?,
                        error_code = ?, error_arguments_json = ?, challenge_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        step,
                        json.dumps(result) if result is not None else None,
                        operator_message.code,
                        json.dumps(dict(operator_message.arguments)),
                        operator_error.code if operator_error else None,
                        json.dumps(dict(operator_error.arguments))
                        if operator_error
                        else None,
                        json.dumps(challenge) if challenge is not None else None,
                        updated_at,
                        operation_id,
                    ),
                )
                if cursor.rowcount != 1:
                    raise TunnelBoardError(f"unknown operation: {operation_id}")
        return self.get(operation_id)

    def get(self, operation_id: str) -> OperationRecord:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM operations WHERE id = ?", (operation_id,)
            ).fetchone()
        if row is None:
            raise TunnelBoardError(f"unknown operation: {operation_id}")
        return OperationRecord(
            id=row["id"],
            kind=row["kind"],
            status=row["status"],
            step=row["step"],
            message_code=row["message_code"] or "operation.failed",
            message_arguments=(
                json.loads(row["message_arguments_json"])
                if row["message_arguments_json"]
                else {}
            ),
            result=json.loads(row["result_json"]) if row["result_json"] else None,
            error_code=row["error_code"],
            error_arguments=(
                json.loads(row["error_arguments_json"])
                if row["error_arguments_json"]
                else None
            ),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            challenge=(
                json.loads(row["challenge_json"]) if row["challenge_json"] else None
            ),
        )


OperationUpdate = Callable[..., None]
OperationWork = Callable[[OperationUpdate], dict[str, object]]


# A start operation holds its worker for as long as the operator takes to sign in,
# which is minutes for a browser or a one-time code. Two workers meant two pending
# sign-ins queued every other operation behind them: a route reapply, a stop, or a
# container removal sat in "queued" with the connection controls disabled until a
# sign-in finished or timed out. Operations are mostly waiting on subprocesses and
# polls, so a generous bound costs idle threads and nothing else.
DEFAULT_OPERATION_WORKERS = 16


class OperationExecutor:
    def __init__(
        self, store: OperationStore, max_workers: int = DEFAULT_OPERATION_WORKERS
    ) -> None:
        self.store = store
        # Daemon threads bounded by a semaphore rather than a thread pool: a pool's
        # workers are joined at interpreter exit, so quitting waited for a pending
        # sign-in for minutes. An operation cut short by the exit is marked
        # interrupted by the next process (`abandon_running`).
        self._slots = threading.BoundedSemaphore(max_workers)
        self._active: set[str] = set()
        self._lock = threading.Lock()
        self._stopping = threading.Event()

    def submit(self, kind: str, work: OperationWork) -> OperationRecord:
        if self._stopping.is_set():
            raise TunnelBoardError("TunnelBoard is shutting down")
        operation = self.store.create(kind)
        with self._lock:
            self._active.add(operation.id)
        thread = threading.Thread(
            target=self._worker,
            args=(operation.id, kind, work),
            name=f"tunnelboard-operation-{kind}",
            daemon=True,
        )
        try:
            thread.start()
        except RuntimeError as error:
            self._settle_failed(operation.id, message("operation.interrupted"))
            with self._lock:
                self._active.discard(operation.id)
            raise TunnelBoardError("the operation could not be started") from error
        return operation

    def active(self) -> bool:
        """Whether any submitted operation has not settled yet."""
        with self._lock:
            return bool(self._active)

    def _worker(self, operation_id: str, kind: str, work: OperationWork) -> None:
        try:
            with self._slots:
                if self._stopping.is_set():
                    # Never started: settled rather than left queued.
                    self._settle_failed(operation_id, message("operation.interrupted"))
                    return
                self._run(operation_id, kind, work)
        finally:
            with self._lock:
                self._active.discard(operation_id)

    def _settle_failed(self, operation_id: str, operator_error: Message) -> None:
        """Mark an operation failed; retried once, because it must not stay running."""
        for attempt in range(2):
            try:
                self.store.update(
                    operation_id,
                    status="failed",
                    step="failed",
                    operator_message=message("operation.failed"),
                    operator_error=operator_error if attempt == 0 else message("error.internal"),
                    challenge=None,
                )
                return
            except Exception as error:
                if attempt == 1:
                    report_exception(
                        error, context=f"[operation {operation_id}] could not be settled"
                    )

    def _run(self, operation_id: str, kind: str, work: OperationWork) -> None:
        current_step = "queued"

        def update(
            step: str,
            message_code: str,
            message_arguments: dict[str, object] | None = None,
            challenge: dict[str, object] | None = None,
        ) -> None:
            nonlocal current_step
            current_step = step
            self.store.update(
                operation_id,
                status="running",
                step=step,
                operator_message=Message(message_code, message_arguments or {}),
                challenge=challenge,
            )

        try:
            update("starting", "operation.started")
            result = work(update)
            # A settled operation keeps no challenge. It is single-use and already
            # spent, and its sign-in address has no reason to sit in the local
            # database for the life of the record.
            self.store.update(
                operation_id,
                status="succeeded",
                step="complete",
                operator_message=message("operation.completed"),
                result=result,
                challenge=None,
            )
        except Exception as error:
            # An unexpected exception is not the operator's request being
            # invalid; a wrapped cause keeps its own message.
            operator_error = operator_message_of(error) or message(
                "error.invalid_request"
                if isinstance(error, TunnelBoardError)
                else "error.internal"
            )
            self._settle_failed(operation_id, operator_error)
            report_exception(
                error,
                context=f"[operation {operation_id}] {kind} failed (last step: {current_step})",
            )

    def shutdown(self) -> None:
        """Accept no new operations; queued ones settle as interrupted."""
        self._stopping.set()
