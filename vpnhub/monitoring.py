"""Persistent VPN health transitions derived from safe container observations."""

from __future__ import annotations

import sqlite3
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
    updated_at: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class VpnStateStore:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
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
                        updated_at TEXT NOT NULL
                    )
                    """
                )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def observe(self, client: str, observation: ContainerObservation) -> VpnState:
        previous = self.get(client)
        now = datetime.now(UTC).isoformat()
        connected = observation.status == "connected"
        was_connected = previous is not None and previous.status == "connected"
        connected_since = (
            previous.connected_since if connected and was_connected else now if connected else None
        )
        last_healthy = now if connected else previous.last_healthy_at if previous else None
        last_disconnected = (
            now
            if not connected and was_connected
            else previous.last_disconnected_at if previous else None
        )
        failures = 0 if connected else (previous.consecutive_failures + 1 if previous else 1)
        error = " ".join((observation.error or "").splitlines())[:500] or None
        with closing(self._connect()) as connection:
            with connection:
                connection.execute(
                    """
                    INSERT INTO vpn_state (
                        client, status, health, socks_reachable, container_started_at,
                        connected_since, last_healthy_at, last_disconnected_at,
                        consecutive_failures, restart_count, error, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        updated_at=excluded.updated_at
                    """,
                    (
                        client,
                        observation.status,
                        observation.health,
                        int(observation.socks_reachable),
                        observation.container_started_at,
                        connected_since,
                        last_healthy,
                        last_disconnected,
                        failures,
                        observation.restart_count,
                        error,
                        now,
                    ),
                )
        return self.get(client)  # type: ignore[return-value]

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
            updated_at=row["updated_at"],
        )

    def delete(self, client: str) -> None:
        with closing(self._connect()) as connection:
            with connection:
                connection.execute("DELETE FROM vpn_state WHERE client = ?", (client,))
