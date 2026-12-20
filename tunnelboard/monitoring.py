# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Persistent VPN health transitions derived from safe container observations."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from .containers import ContainerObservation


@dataclass(frozen=True)
class VpnState:
    client: str
    status: str
    health: str | None
    socks_reachable: bool
    container_started_at: str | None
    connected_since: str | None
    last_healthy_at: str | None
    last_disconnected_at: str | None
    consecutive_failures: int
    restart_count: int
    error: str | None
    operator_error_code: str | None
    operator_error_arguments: dict[str, str | int | float | bool] | None
    updated_at: str

    def to_dict(self) -> dict[str, object]:
        document = asdict(self)
        document.pop("error", None)
        return document


@dataclass(frozen=True)
class VpnTransition:
    kind: str


# Observations that count as a failure. A stopped connection is not failing, and a
# connection that is connecting, waiting for a sign-in, or answering to a name it
# cannot prove is neither failing nor healthy, so it keeps the count it had.
FAILURE_STATUSES = frozenset({"failed", "degraded", "unknown"})


def _consecutive_failures(status: str, previous: "VpnState | None") -> int:
    if status in {"connected", "stopped"}:
        return 0
    prior = previous.consecutive_failures if previous is not None else 0
    return prior + 1 if status in FAILURE_STATUSES else prior


# A healthy connection refreshes `last_healthy_at` on every observation; storing
# that more often than this rewrote the row every few seconds for each connection.
LAST_HEALTHY_WRITE_INTERVAL_SECONDS = 60.0


def _healthy_time_is_due(previous: "VpnState", state: "VpnState") -> bool:
    if previous.last_healthy_at == state.last_healthy_at:
        return False
    if previous.last_healthy_at is None or state.last_healthy_at is None:
        return True
    try:
        elapsed = (
            datetime.fromisoformat(state.last_healthy_at)
            - datetime.fromisoformat(previous.last_healthy_at)
        ).total_seconds()
    except ValueError:
        return True
    return not 0 <= elapsed < LAST_HEALTHY_WRITE_INTERVAL_SECONDS


def _persisted_values(state: "VpnState") -> tuple[object, ...]:
    """The stored columns of a state, except the time it was written.

    `error` is never stored, so it is not compared either. `last_healthy_at` is
    compared separately, with a write interval.
    """
    return (
        state.status,
        state.health,
        int(state.socks_reachable),
        state.container_started_at,
        state.connected_since,
        state.last_disconnected_at,
        state.consecutive_failures,
        state.restart_count,
        state.operator_error_code,
        "{}" if state.operator_error_code else None,
    )


class VpnStateStore:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        self._lock = threading.Lock()
        self._expected_reconnections: dict[str, bool] = {}
        self._notified_authentication: dict[str, str] = {}
        self._pending_stopped_notifications: set[str] = set()
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS vpn_state (
                        client TEXT PRIMARY KEY,
                        status TEXT NOT NULL,
                        health TEXT,
                        socks_reachable INTEGER NOT NULL,
                        container_started_at TEXT,
                        connected_since TEXT,
                        last_healthy_at TEXT,
                        last_disconnected_at TEXT,
                        consecutive_failures INTEGER NOT NULL,
                        restart_count INTEGER NOT NULL,
                        error TEXT,
                        operator_error_code TEXT,
                        operator_error_arguments TEXT,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                columns = {
                    row[1]
                    for row in connection.execute("PRAGMA table_info(vpn_state)")
                }
                if "operator_error_code" not in columns:
                    connection.execute(
                        "ALTER TABLE vpn_state ADD COLUMN operator_error_code TEXT"
                    )
                if "operator_error_arguments" not in columns:
                    connection.execute(
                        "ALTER TABLE vpn_state ADD COLUMN operator_error_arguments TEXT"
                    )
        # Monitoring writes while the API reads; write-ahead logging lets readers
        # proceed during a write. The mode is stored in the database file.
        with closing(self._connect()) as connection:
            try:
                connection.execute("PRAGMA journal_mode=WAL")
            except sqlite3.DatabaseError:
                pass

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def observe(self, client: str, observation: ContainerObservation) -> VpnState:
        state, _transition = self.observe_with_transition(client, observation)
        return state

    def observe_with_transition(
        self, client: str, observation: ContainerObservation, *, notify_authentication: bool = True
    ) -> tuple[VpnState, VpnTransition | None]:
        """Persist one snapshot and report a deduplicated operator event."""

        with self._lock:
            return self._observe_with_transition(
                client, observation, notify_authentication=notify_authentication
            )

    def _observe_with_transition(
        self, client: str, observation: ContainerObservation, *, notify_authentication: bool = True
    ) -> tuple[VpnState, VpnTransition | None]:
        previous = self.get(client)
        reconnect_expected = self._expected_reconnections.get(client)
        now = datetime.now(UTC).isoformat()
        connected = observation.status == "connected"
        was_connected = previous is not None and previous.status == "connected"
        # A restart inside the container raises its restart count; a recreate
        # starts a new container with its own start time and a count back at zero.
        reconnected_between_observations = bool(
            connected
            and was_connected
            and previous is not None
            and (
                observation.restart_count > previous.restart_count
                or (
                    previous.container_started_at is not None
                    and observation.container_started_at is not None
                    and observation.container_started_at != previous.container_started_at
                )
            )
        )
        connected_since = (
            previous.connected_since
            if connected and was_connected and not reconnected_between_observations
            else now if connected else None
        )
        last_healthy = now if connected else previous.last_healthy_at if previous else None
        last_disconnected = (
            now
            if (not connected and was_connected) or reconnected_between_observations
            else previous.last_disconnected_at if previous else None
        )
        failures = _consecutive_failures(observation.status, previous)
        error = " ".join((observation.error or "").splitlines())[:500] or None
        operator_error_code = (
            f"driver.error.{observation.error_code}"
            if observation.error_code and observation.error_code != "none"
            else "error.container_inspection_failed"
            if error and observation.identity == "ours"
            else None
        )
        operator_error_arguments: dict[str, str | int | float | bool] | None = (
            {} if operator_error_code else None
        )
        state = VpnState(
            client=client,
            status=observation.status,
            health=observation.health,
            socks_reachable=observation.socks_reachable,
            container_started_at=observation.container_started_at,
            connected_since=connected_since,
            last_healthy_at=last_healthy,
            last_disconnected_at=last_disconnected,
            consecutive_failures=failures,
            restart_count=observation.restart_count,
            error=error,
            operator_error_code=operator_error_code,
            operator_error_arguments=operator_error_arguments,
            updated_at=now,
        )
        # An observation that changes nothing is not written: a stopped connection
        # is observed every few seconds and would otherwise rewrite its row each
        # time. The returned state still carries this observation's time, which is
        # what the dashboard shows as "updated"; the stored `updated_at` is the time
        # of the last change. A connected connection stores its newest healthy time
        # at most once a minute.
        changed = (
            previous is None
            or _persisted_values(previous) != _persisted_values(state)
            or _healthy_time_is_due(previous, state)
        )
        if changed:
            self._write(state)
        transition = None
        challenge_id = str((observation.challenge or {}).get("id", ""))
        if observation.status != "auth_required":
            self._notified_authentication.pop(client, None)
        if (
            observation.status == "auth_required"
            and notify_authentication
            and self._notified_authentication.get(client) != challenge_id
        ):
            self._notified_authentication[client] = challenge_id
            transition = VpnTransition("authentication_required")
        elif connected and reconnect_expected is True:
            self._expected_reconnections.pop(client, None)
            self._pending_stopped_notifications.discard(client)
            transition = VpnTransition("reconnected")
        elif reconnected_between_observations:
            transition = VpnTransition("reconnected")
        elif connected and not was_connected:
            self._pending_stopped_notifications.discard(client)
            transition = VpnTransition(
                "reconnected"
                if previous is not None and previous.status == "degraded"
                else "connected"
            )
        elif observation.status == "stopped" and client in self._pending_stopped_notifications:
            self._pending_stopped_notifications.discard(client)
            transition = VpnTransition("stopped")
        elif observation.status == "stopped" and reconnect_expected is not None:
            self._expected_reconnections[client] = True
        elif (
            observation.status == "stopped"
            and previous is not None
            and previous.status != "stopped"
            and reconnect_expected is None
        ):
            transition = VpnTransition("stopped")
        elif was_connected and observation.status in {"degraded", "failed", "unknown"}:
            transition = VpnTransition("disconnected")
        return state, transition

    def _write(self, state: VpnState) -> None:
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO vpn_state (
                        client, status, health, socks_reachable, container_started_at,
                        connected_since, last_healthy_at, last_disconnected_at,
                        consecutive_failures, restart_count, error,
                        operator_error_code, operator_error_arguments, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(client) DO UPDATE SET
                        status=excluded.status,
                        health=excluded.health,
                        socks_reachable=excluded.socks_reachable,
                        container_started_at=excluded.container_started_at,
                        connected_since=excluded.connected_since,
                        last_healthy_at=excluded.last_healthy_at,
                        last_disconnected_at=excluded.last_disconnected_at,
                        consecutive_failures=excluded.consecutive_failures,
                        restart_count=excluded.restart_count,
                        error=excluded.error,
                        operator_error_code=excluded.operator_error_code,
                        operator_error_arguments=excluded.operator_error_arguments,
                        updated_at=excluded.updated_at
                    """,
                    (
                        state.client,
                        state.status,
                        state.health,
                        int(state.socks_reachable),
                        state.container_started_at,
                        state.connected_since,
                        state.last_healthy_at,
                        state.last_disconnected_at,
                        state.consecutive_failures,
                        state.restart_count,
                        None,
                        state.operator_error_code,
                        "{}" if state.operator_error_code else None,
                        state.updated_at,
                    ),
                )

    def reconnection_expected(self, client: str) -> bool:
        """Whether a TunnelBoard-initiated activation expects this connection to reconnect."""
        with self._lock:
            return client in self._expected_reconnections

    def expect_reconnections(self, clients: tuple[str, ...]) -> None:
        """Mark connections that route activation is about to stop and recreate."""
        with self._lock:
            self._expected_reconnections.update((client, False) for client in clients)

    def confirm_expected_reconnections(self, clients: tuple[str, ...]) -> None:
        """Allow reconnection only after route activation confirms every stop."""
        with self._lock:
            for client in clients:
                if client in self._expected_reconnections:
                    self._expected_reconnections[client] = True

    def cancel_expected_reconnection(self, client: str) -> None:
        """Restore a stopped notification when route recreation did not succeed."""
        with self._lock:
            if client not in self._expected_reconnections:
                return
            self._expected_reconnections.pop(client, None)
            previous = self.get(client)
            if previous is not None and previous.status == "stopped":
                self._pending_stopped_notifications.add(client)

    def get(self, client: str) -> VpnState | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM vpn_state WHERE client = ?", (client,)
            ).fetchone()
        if row is None:
            return None
        return VpnState(
            client=row["client"],
            status=row["status"],
            health=row["health"],
            socks_reachable=bool(row["socks_reachable"]),
            container_started_at=row["container_started_at"],
            connected_since=row["connected_since"],
            last_healthy_at=row["last_healthy_at"],
            last_disconnected_at=row["last_disconnected_at"],
            consecutive_failures=row["consecutive_failures"],
            restart_count=row["restart_count"],
            error=row["error"],
            operator_error_code=row["operator_error_code"],
            operator_error_arguments=(
                {} if row["operator_error_code"] else None
            ),
            updated_at=row["updated_at"],
        )

    def delete(self, client: str) -> None:
        with self._lock:
            self._expected_reconnections.pop(client, None)
            self._notified_authentication.pop(client, None)
            self._pending_stopped_notifications.discard(client)
            with closing(self._connect()) as connection:
                with connection:
                    connection.execute("DELETE FROM vpn_state WHERE client = ?", (client,))
