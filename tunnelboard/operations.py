"""Persistent local operation tracking and bounded background execution."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import closing
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from .errors import TunnelBoardError


@dataclass(frozen=True)
class OperationRecord:
    id: str
    kind: str
    status: str
    step: str
    message: str
    result: dict[str, object] | None
    error: str | None
    created_at: str
    updated_at: str
    # An interactive login is a long operation with a pause in the middle, which
    # this model already expresses. The challenge rides here as a typed field so
    # the UI that already polls the record needs no new transport.
    challenge: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def sanitize_message(value: object, limit: int = 500) -> str:
    text = " ".join(str(value).replace("\x00", "").splitlines()).strip()
    return text[:limit]


class OperationStore:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        self._initialize()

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
                        message TEXT NOT NULL,
                        result_json TEXT,
                        error TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(operations)")
                }
                if "challenge_json" not in columns:
                    connection.execute(
                        "ALTER TABLE operations ADD COLUMN challenge_json TEXT"
                    )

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
                    SET status = 'failed', step = 'failed', message = ?, error = ?,
                        challenge_json = NULL, updated_at = ?
                    WHERE status IN ('queued', 'running')
                    """,
                    (
                        "Operation failed",
                        "the operation was interrupted before it completed; "
                        "the application restarted while it was running",
                        datetime.now(UTC).isoformat(),
                    ),
                )
        return cursor.rowcount

    def create(self, kind: str) -> OperationRecord:
        now = datetime.now(UTC).isoformat()
        operation = OperationRecord(
            str(uuid.uuid4()),
            kind,
            "queued",
            "queued",
            "Waiting to start",
            None,
            None,
            now,
            now,
        )
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO operations
                        (id, kind, status, step, message, result_json, error, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        operation.id,
                        operation.kind,
                        operation.status,
                        operation.step,
                        operation.message,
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
        message: str,
        result: dict[str, object] | None = None,
        error: str | None = None,
        challenge: dict[str, object] | None = None,
    ) -> OperationRecord:
        updated_at = datetime.now(UTC).isoformat()
        with closing(self._connect()) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    UPDATE operations
                    SET status = ?, step = ?, message = ?, result_json = ?, error = ?,
                        challenge_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        step,
                        sanitize_message(message),
                        json.dumps(result) if result is not None else None,
                        sanitize_message(error) if error else None,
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
            message=row["message"],
            result=json.loads(row["result_json"]) if row["result_json"] else None,
            error=row["error"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            challenge=(
                json.loads(row["challenge_json"]) if row["challenge_json"] else None
            ),
        )


OperationUpdate = Callable[..., None]
OperationWork = Callable[[OperationUpdate], dict[str, object]]


class OperationExecutor:
    def __init__(self, store: OperationStore, max_workers: int = 2) -> None:
        self.store = store
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="tunnelboard-operation"
        )
        self._futures: dict[str, Future[None]] = {}
        self._lock = threading.Lock()

    def submit(self, kind: str, work: OperationWork) -> OperationRecord:
        operation = self.store.create(kind)
        future = self._executor.submit(self._run, operation.id, work)
        with self._lock:
            self._futures[operation.id] = future
        future.add_done_callback(lambda _future: self._forget(operation.id))
        return operation

    def _run(self, operation_id: str, work: OperationWork) -> None:
        def update(
            step: str, message: str, challenge: dict[str, object] | None = None
        ) -> None:
            self.store.update(
                operation_id,
                status="running",
                step=step,
                message=message,
                challenge=challenge,
            )

        try:
            update("starting", "Operation started")
            result = work(update)
            # A settled operation keeps no challenge. It is single-use and already
            # spent, and its sign-in address has no reason to sit in the local
            # database for the life of the record.
            self.store.update(
                operation_id,
                status="succeeded",
                step="complete",
                message="Operation completed",
                result=result,
                challenge=None,
            )
        except Exception as error:
            self.store.update(
                operation_id,
                status="failed",
                step="failed",
                message="Operation failed",
                error=str(error),
                challenge=None,
            )

    def _forget(self, operation_id: str) -> None:
        with self._lock:
            self._futures.pop(operation_id, None)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=False)
