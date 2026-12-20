# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private, bounded history for route-relevant configuration revisions."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import uuid
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .core import parse_clients
from .errors import TunnelBoardError


MAX_ROUTING_REVISIONS = 50
MAX_ROUTING_REVISION_AGE_DAYS = 90
MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024


class RoutingHistoryError(TunnelBoardError):
    """A repairable history integrity failure that blocks route writes."""


class UnavailableRoutingHistoryStore:
    """Fail-closed history dependency while unrelated read-only status remains usable."""

    def __init__(self, path: Path, error: Exception) -> None:
        self.path = path
        self.error = error

    def __getattr__(self, _name: str):
        def unavailable(*_args, **_kwargs):
            raise RoutingHistoryError(
                "routing history is unavailable or corrupt; route changes are blocked"
            ) from self.error
        return unavailable


@dataclass(frozen=True)
class RoutingRevision:
    id: str
    created_at: str
    action: str
    action_reference: str | None
    snapshot: tuple[dict[str, Any], ...]
    source_sha256: str
    routing_sha256: str
    previous_revision_id: str | None
    journal_state: str
    activation_state: str
    activated_at: str | None
    outcome: dict[str, Any] | None

    def summary(self) -> dict[str, object]:
        route_count = sum(len(client["routes"]) for client in self.snapshot)
        dns_count = sum(client["internal_dns"] is not None for client in self.snapshot)
        service_count = sum(len(client["services"]) for client in self.snapshot)
        return {
            "id": self.id,
            "created_at": self.created_at,
            "action": self.action,
            "action_reference": self.action_reference,
            "connection_count": len(self.snapshot),
            "route_count": route_count,
            "internal_dns_count": dns_count,
            "service_count": service_count,
            "activation_state": self.activation_state,
            "activated_at": self.activated_at,
        }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def source_sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_snapshot(document: dict[str, object]) -> tuple[dict[str, Any], ...]:
    """Return deterministic routing state while excluding all secret-bearing fields."""
    parsed = parse_clients(document.get("clients", []))
    snapshot: list[dict[str, Any]] = []
    for client in parsed:
        services = [asdict(service) for service in client.services]
        snapshot.append(
            {
                "name": client.name,
                "index": client.index,
                "routes": [
                    {
                        "kind": route.type,
                        "value": route.value,
                        **({"alias": route.alias} if route.alias else {}),
                        **({"origin": route.origin} if route.origin else {}),
                    }
                    for route in client.routes
                ],
                "internal_dns": client.internal_dns,
                "services": services,
            }
        )
    return tuple(snapshot)


def encode_snapshot(snapshot: Iterable[dict[str, Any]]) -> str:
    encoded = json.dumps(list(snapshot), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    if len(encoded.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
        raise RoutingHistoryError("routing snapshot exceeds the configuration size limit")
    return encoded


def routing_sha256(snapshot: Iterable[dict[str, Any]]) -> str:
    projected = []
    for client in snapshot:
        routes = client.get("routes", [])
        domains = {
            route.get("value")
            for route in routes
            if isinstance(route, dict) and route.get("kind") == "domain"
        }
        routed_services = []
        for service in client.get("services", []):
            if not isinstance(service, dict):
                continue
            host = service.get("host")
            identifier = service.get("id")
            if not isinstance(host, str) or not isinstance(identifier, str):
                continue
            try:
                ipaddress.ip_address(host)
            except ValueError:
                covered = any(
                    host.endswith(f".{pattern[2:]}")
                    if isinstance(pattern, str) and pattern.startswith("*.")
                    else host == pattern
                    for pattern in domains
                )
                if covered and host not in domains:
                    routed_services.append({"id": identifier, "host": host})
        projected.append(
            {
                "name": client.get("name"),
                "index": client.get("index"),
                "routes": routes,
                "internal_dns": client.get("internal_dns"),
                "services": routed_services,
            }
        )
    return hashlib.sha256(encode_snapshot(projected).encode("utf-8")).hexdigest()


class RoutingHistoryStore:
    """SQLite revision store with a two-phase configuration replacement journal."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            self._initialize()
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history is unavailable or corrupt") from error

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS routing_revisions (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    action TEXT NOT NULL,
                    action_reference TEXT,
                    snapshot_json TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    routing_sha256 TEXT NOT NULL,
                    previous_revision_id TEXT,
                    previous_source_sha256 TEXT,
                    journal_state TEXT NOT NULL CHECK(journal_state IN ('prepared', 'committed')),
                    activation_state TEXT NOT NULL DEFAULT 'pending'
                        CHECK(activation_state IN ('pending', 'activated', 'failed', 'partial', 'unknown')),
                    activated_at TEXT,
                    outcome_json TEXT
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS routing_revisions_created_idx "
                "ON routing_revisions(created_at DESC)"
            )
            # Revisions are ordered by insertion (rowid) and activations by this
            # sequence, never by wall-clock time: a clock that steps back must not
            # make an older revision look like the latest one.
            columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(routing_revisions)")
            }
            if "activation_sequence" not in columns:
                connection.execute(
                    "ALTER TABLE routing_revisions ADD COLUMN activation_sequence INTEGER"
                )

    def prepare(
        self,
        *,
        action: str,
        action_reference: str | None,
        snapshot: tuple[dict[str, Any], ...],
        source_sha256: str,
        previous_source_sha256: str,
    ) -> RoutingRevision:
        revision_id = uuid.uuid4().hex
        created_at = utc_now()
        snapshot_json = encode_snapshot(snapshot)
        try:
            with closing(self._connect()) as connection, connection:
                prepared = connection.execute(
                    "SELECT id FROM routing_revisions WHERE journal_state = 'prepared' LIMIT 1"
                ).fetchone()
                if prepared is not None:
                    raise RoutingHistoryError("routing history reconciliation is pending")
                previous = connection.execute(
                    "SELECT id FROM routing_revisions WHERE journal_state = 'committed' "
                    "ORDER BY rowid DESC LIMIT 1"
                ).fetchone()
                connection.execute(
                    """INSERT INTO routing_revisions
                    (id, created_at, action, action_reference, snapshot_json,
                     source_sha256, routing_sha256, previous_revision_id,
                     previous_source_sha256, journal_state, activation_state)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'prepared', 'pending')""",
                    (
                        revision_id,
                        created_at,
                        action,
                        action_reference,
                        snapshot_json,
                        source_sha256,
                        routing_sha256(snapshot),
                        previous["id"] if previous else None,
                        previous_source_sha256,
                    ),
                )
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history is unavailable or corrupt") from error
        return self.get(revision_id, include_prepared=True)

    def commit(self, revision_id: str) -> RoutingRevision:
        try:
            with closing(self._connect()) as connection, connection:
                row = connection.execute(
                    "SELECT journal_state FROM routing_revisions WHERE id = ?",
                    (revision_id,),
                ).fetchone()
                if row is None:
                    raise RoutingHistoryError("prepared routing revision is missing")
                if row["journal_state"] == "prepared":
                    connection.execute(
                        "UPDATE routing_revisions SET journal_state = 'committed' WHERE id = ?",
                        (revision_id,),
                    )
            self.prune()
            return self.get(revision_id)
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history commit failed") from error

    def discard_prepared(self, revision_id: str) -> None:
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute(
                    "DELETE FROM routing_revisions WHERE id = ? AND journal_state = 'prepared'",
                    (revision_id,),
                )
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history cleanup failed") from error

    def discard_pending(self, revision_ids: list[str]) -> None:
        """Remove revisions from an application transaction that fully rolled back."""
        if not revision_ids:
            return
        try:
            with closing(self._connect()) as connection, connection:
                connection.executemany(
                    "DELETE FROM routing_revisions WHERE id = ? "
                    "AND activation_state IN ('pending', 'unknown')",
                    ((revision_id,) for revision_id in revision_ids),
                )
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history rollback cleanup failed") from error

    def reconcile(self, current_source_sha256: str) -> None:
        try:
            with closing(self._connect()) as connection, connection:
                rows = connection.execute(
                    "SELECT id, source_sha256, previous_source_sha256 FROM routing_revisions "
                    "WHERE journal_state = 'prepared' ORDER BY rowid"
                ).fetchall()
                for row in rows:
                    if current_source_sha256 == row["source_sha256"]:
                        connection.execute(
                            "UPDATE routing_revisions SET journal_state = 'committed' WHERE id = ?",
                            (row["id"],),
                        )
                    elif current_source_sha256 == row["previous_source_sha256"]:
                        connection.execute("DELETE FROM routing_revisions WHERE id = ?", (row["id"],))
                    else:
                        raise RoutingHistoryError(
                            "configuration and routing history disagree; route changes are blocked"
                        )
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history reconciliation failed") from error

    def ensure_current(
        self,
        document: dict[str, object],
        source_sha256: str,
        *,
        baseline_action: str = "baseline_created",
    ) -> RoutingRevision:
        self.reconcile(source_sha256)
        snapshot = canonical_snapshot(document)
        current_routing_hash = routing_sha256(snapshot)
        latest = self.latest()
        if latest is None:
            revision = self.prepare(
                action=baseline_action,
                action_reference=None,
                snapshot=snapshot,
                source_sha256=source_sha256,
                previous_source_sha256=source_sha256,
            )
            return self.commit(revision.id)
        if latest.routing_sha256 != current_routing_hash:
            revision = self.prepare(
                action="external_configuration_detected",
                action_reference=None,
                snapshot=snapshot,
                source_sha256=source_sha256,
                previous_source_sha256=latest.source_sha256,
            )
            return self.commit(revision.id)
        if latest.source_sha256 != source_sha256:
            try:
                with closing(self._connect()) as connection, connection:
                    connection.execute(
                        "UPDATE routing_revisions SET source_sha256 = ? WHERE id = ?",
                        (source_sha256, latest.id),
                    )
            except sqlite3.DatabaseError as error:
                raise RoutingHistoryError("routing history bookkeeping failed") from error
            return self.get(latest.id)
        return latest

    def latest(self) -> RoutingRevision | None:
        return self._one(
            "SELECT * FROM routing_revisions WHERE journal_state = 'committed' "
            "ORDER BY rowid DESC LIMIT 1"
        )

    def last_activated(self) -> RoutingRevision | None:
        return self._one(
            "SELECT * FROM routing_revisions WHERE journal_state = 'committed' "
            "AND activation_state IN ('activated', 'partial') "
            "ORDER BY COALESCE(activation_sequence, 0) DESC, activated_at DESC, rowid DESC "
            "LIMIT 1"
        )

    def get(self, revision_id: str, *, include_prepared: bool = False) -> RoutingRevision:
        clause = "" if include_prepared else " AND journal_state = 'committed'"
        revision = self._one(
            f"SELECT * FROM routing_revisions WHERE id = ?{clause}", (revision_id,)
        )
        if revision is None:
            raise TunnelBoardError("routing revision was not found")
        return revision

    def list(self, *, limit: int = 20, offset: int = 0) -> tuple[list[dict[str, object]], int]:
        if not 1 <= limit <= 50 or not 0 <= offset <= 10_000:
            raise TunnelBoardError("routing history pagination is outside the allowed range")
        try:
            with closing(self._connect()) as connection, connection:
                total = connection.execute(
                    "SELECT COUNT(*) FROM routing_revisions WHERE journal_state = 'committed'"
                ).fetchone()[0]
                rows = connection.execute(
                    "SELECT * FROM routing_revisions WHERE journal_state = 'committed' "
                    "ORDER BY rowid DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history is unavailable or corrupt") from error
        return [self._from_row(row).summary() for row in rows], total

    def mark_activation(
        self, revision_id: str, state: str, outcome: dict[str, Any] | None = None
    ) -> None:
        if state not in {"activated", "failed", "partial"}:
            raise ValueError("invalid routing activation state")
        encoded = json.dumps(outcome, separators=(",", ":"), sort_keys=True) if outcome else None
        try:
            with closing(self._connect()) as connection, connection:
                row = connection.execute(
                    "SELECT activation_state, outcome_json FROM routing_revisions "
                    "WHERE id = ? AND journal_state = 'committed'",
                    (revision_id,),
                ).fetchone()
                if row is None:
                    raise RoutingHistoryError("routing revision activation target is missing")
                if state == "failed" and row["activation_state"] in {"activated", "partial"}:
                    # The revision is still what is installed: a failed attempt to
                    # apply it again is recorded beside its activation, not over it.
                    try:
                        previous = json.loads(row["outcome_json"]) if row["outcome_json"] else {}
                    except json.JSONDecodeError:
                        previous = {}
                    if not isinstance(previous, dict):
                        previous = {}
                    previous["last_failed_attempt"] = {"at": utc_now(), "outcome": outcome or {}}
                    connection.execute(
                        "UPDATE routing_revisions SET outcome_json = ? WHERE id = ?",
                        (json.dumps(previous, separators=(",", ":"), sort_keys=True), revision_id),
                    )
                    return
                activated = state in {"activated", "partial"}
                cursor = connection.execute(
                    "UPDATE routing_revisions SET activation_state = ?, activated_at = ?, "
                    "outcome_json = ?, activation_sequence = CASE WHEN ? THEN "
                    "(SELECT COALESCE(MAX(activation_sequence), 0) + 1 FROM routing_revisions) "
                    "ELSE activation_sequence END "
                    "WHERE id = ? AND journal_state = 'committed'",
                    (
                        state,
                        utc_now() if activated else None,
                        encoded,
                        1 if activated else 0,
                        revision_id,
                    ),
                )
                if cursor.rowcount != 1:
                    raise RoutingHistoryError("routing revision activation target is missing")
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing activation outcome could not be recorded") from error

    def mark_unknown(self, revision_id: str) -> None:
        try:
            with closing(self._connect()) as connection, connection:
                connection.execute(
                    "UPDATE routing_revisions SET activation_state = 'unknown' WHERE id = ?",
                    (revision_id,),
                )
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing baseline state could not be recorded") from error

    def prune(self) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=MAX_ROUTING_REVISION_AGE_DAYS)).isoformat()
        try:
            with closing(self._connect()) as connection, connection:
                protected = {
                    row[0]
                    for row in connection.execute(
                        "SELECT id FROM routing_revisions WHERE journal_state = 'committed' "
                        "ORDER BY rowid DESC LIMIT 1"
                    ).fetchall()
                }
                protected.update(
                    row[0]
                    for row in connection.execute(
                        "SELECT id FROM routing_revisions WHERE activation_state IN ('activated', 'partial') "
                        "ORDER BY COALESCE(activation_sequence, 0) DESC, activated_at DESC, "
                        "rowid DESC LIMIT 1"
                    ).fetchall()
                )
                rows = connection.execute(
                    "SELECT id, created_at FROM routing_revisions WHERE journal_state = 'committed' "
                    "ORDER BY rowid DESC"
                ).fetchall()
                remove = [
                    row["id"] for index, row in enumerate(rows)
                    if row["id"] not in protected and (index >= MAX_ROUTING_REVISIONS or row["created_at"] < cutoff)
                ]
                connection.executemany(
                    "DELETE FROM routing_revisions WHERE id = ?", ((value,) for value in remove)
                )
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history retention failed") from error

    def _one(self, query: str, parameters: tuple[object, ...] = ()) -> RoutingRevision | None:
        try:
            with closing(self._connect()) as connection, connection:
                row = connection.execute(query, parameters).fetchone()
        except sqlite3.DatabaseError as error:
            raise RoutingHistoryError("routing history is unavailable or corrupt") from error
        return self._from_row(row) if row is not None else None

    @staticmethod
    def _from_row(row: sqlite3.Row) -> RoutingRevision:
        try:
            snapshot = tuple(json.loads(row["snapshot_json"]))
            outcome = json.loads(row["outcome_json"]) if row["outcome_json"] else None
        except (TypeError, json.JSONDecodeError) as error:
            raise RoutingHistoryError("routing history contains invalid structured data") from error
        return RoutingRevision(
            id=row["id"], created_at=row["created_at"], action=row["action"],
            action_reference=row["action_reference"], snapshot=snapshot,
            source_sha256=row["source_sha256"], routing_sha256=row["routing_sha256"],
            previous_revision_id=row["previous_revision_id"], journal_state=row["journal_state"],
            activation_state=row["activation_state"], activated_at=row["activated_at"], outcome=outcome,
        )
