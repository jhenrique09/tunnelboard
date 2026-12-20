# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Favorite-service reachability probes, latest-result persistence, and scheduling."""

from __future__ import annotations

import ipaddress
import random
import socket
import sqlite3
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Literal

from .core import Client, FavoriteService, Settings, service_route_is_covered
from .destination_diagnostics import (
    ClashObservedPathInspector,
    DefaultConnectionInspector,
    DefaultHostProbe,
    DefaultInstalledRouteInspector,
    DefaultSocksProbe,
    DestinationSpec,
    HostProbe,
    ObservedPathInspector,
    SocksProbe,
)
from .errors import TunnelBoardError


ProbeStatus = Literal["available", "unavailable", "blocked", "not_tested"]
INFRASTRUCTURE_CATEGORIES = frozenset(
    {"routing_pending", "provider_unavailable", "connection_unavailable"}
)


@dataclass(frozen=True)
class ServiceProbeResult:
    status: ProbeStatus
    category: str | None
    started_at: str
    completed_at: str
    elapsed_ms: int
    route_revision: str
    expected_outbound_observed: bool | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ServiceProbeStateStore:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS service_probe_state (
                    client TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    category TEXT,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    elapsed_ms INTEGER NOT NULL,
                    route_revision TEXT NOT NULL,
                    expected_outbound_observed INTEGER,
                    PRIMARY KEY (client, service_id)
                )"""
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def put(self, client: str, service_id: str, result: ServiceProbeResult) -> None:
        observed = (
            None
            if result.expected_outbound_observed is None
            else int(result.expected_outbound_observed)
        )
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """INSERT INTO service_probe_state
                (client, service_id, status, category, started_at, completed_at,
                 elapsed_ms, route_revision, expected_outbound_observed)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client, service_id) DO UPDATE SET
                    status=excluded.status, category=excluded.category,
                    started_at=excluded.started_at, completed_at=excluded.completed_at,
                    elapsed_ms=excluded.elapsed_ms, route_revision=excluded.route_revision,
                    expected_outbound_observed=excluded.expected_outbound_observed""",
                (
                    client,
                    service_id,
                    result.status,
                    result.category,
                    result.started_at,
                    result.completed_at,
                    result.elapsed_ms,
                    result.route_revision,
                    observed,
                ),
            )

    def get(self, client: str, service_id: str) -> ServiceProbeResult | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM service_probe_state WHERE client = ? AND service_id = ?",
                (client, service_id),
            ).fetchone()
        if row is None:
            return None
        observed = row["expected_outbound_observed"]
        return ServiceProbeResult(
            row["status"],
            row["category"],
            row["started_at"],
            row["completed_at"],
            row["elapsed_ms"],
            row["route_revision"],
            None if observed is None else bool(observed),
        )

    def delete_service(self, client: str, service_id: str) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "DELETE FROM service_probe_state WHERE client = ? AND service_id = ?",
                (client, service_id),
            )

    def delete_connection(self, client: str) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute("DELETE FROM service_probe_state WHERE client = ?", (client,))

    def rename_connection(self, previous: str, current: str) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "DELETE FROM service_probe_state WHERE client = ?", (current,)
            )
            connection.execute(
                "UPDATE service_probe_state SET client = ? WHERE client = ?",
                (current, previous),
            )


class ServiceProbeService:
    def __init__(
        self,
        provider_inspector: Callable[[Settings], object],
        installed_routes,
        connection_inspector,
        host_probe: HostProbe,
        observed_path: ObservedPathInspector,
        state: ServiceProbeStateStore,
        route_revision: Callable[[], str],
        *,
        timeout: float = 4.0,
        clock: Callable[[], float] = time.monotonic,
        utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        socks: SocksProbe | None = None,
        correlation_attempts: int = 4,
        correlation_interval: float = 0.25,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.provider_inspector = provider_inspector
        # The host TUN completes a TCP handshake for any sniff-routed name before
        # the tunnel has reached the destination, so the host connect alone does
        # not prove the service accepts. A connect through the owner's SOCKS5
        # endpoint does.
        self.socks = socks or DefaultSocksProbe()
        self.correlation_attempts = max(1, correlation_attempts)
        self.correlation_interval = correlation_interval
        self.sleep = sleep
        self.installed_routes = installed_routes
        self.connection_inspector = connection_inspector
        self.host = host_probe
        self.observed_path = observed_path
        self.state = state
        self.route_revision = route_revision
        self.timeout = timeout
        self.clock = clock
        self.utc_clock = utc_clock

    def probe(
        self,
        settings: Settings,
        client: Client,
        service: FavoriteService,
        *,
        cancelled: threading.Event | None = None,
    ) -> ServiceProbeResult:
        cancellation = cancelled or threading.Event()
        started_at = self.utc_clock().isoformat()
        started = self.clock()
        revision = self.route_revision()

        def finish(
            status: ProbeStatus, category: str | None, observed: bool | None = None
        ) -> ServiceProbeResult:
            result = ServiceProbeResult(
                status,
                category,
                started_at,
                self.utc_clock().isoformat(),
                max(0, round((self.clock() - started) * 1_000)),
                revision,
                observed,
            )
            self.state.put(client.name, service.id, result)
            return result

        self._check(cancellation)
        if not service_route_is_covered(service.host, client.domains, client.subnets):
            return finish("blocked", "routing_pending")
        if self.installed_routes.inspect(settings, client).state != "current":
            return finish("blocked", "routing_pending")
        provider = self.provider_inspector(settings)
        if not bool(getattr(provider, "ready", False)):
            return finish("blocked", "provider_unavailable")
        observation = self.connection_inspector.inspect(settings, client)
        if observation.status != "connected":
            return finish("blocked", "connection_unavailable")
        self._check(cancellation)
        if not _is_ip(service.host):
            try:
                dns = self.host.dns(service.host, self.timeout)
                if dns.address_count < 1:
                    return finish("unavailable", "host_dns_failed")
            except (OSError, TunnelBoardError, TimeoutError):
                return finish("unavailable", "host_dns_failed")
        self._check(cancellation)
        try:
            self.socks.tcp(client, service.host, service.port, self.timeout)
        except Exception as error:
            return finish("unavailable", _tcp_category(error))
        self._check(cancellation)
        try:
            previous = self.observed_path.snapshot(settings, self.timeout)
        except (OSError, TunnelBoardError, TimeoutError):
            previous = frozenset()
            controller_ready = False
        else:
            controller_ready = True
        tcp_started_at = time.time()
        connection = None
        try:
            connection = self.host.tcp(service.host, service.port, self.timeout)
        except Exception as error:
            return finish("unavailable", _tcp_category(error))
        try:
            self._check(cancellation)
            if not controller_ready:
                return finish("unavailable", "path_unverified", None)
            destination = DestinationSpec(
                "ip" if _is_ip(service.host) else "domain",
                service.host,
                service.port,
                service.protocol if service.protocol in {"http", "https"} else None,
                service.address,
            )
            try:
                # The controller can list a connection shortly after it opens.
                for attempt in range(self.correlation_attempts):
                    if attempt:
                        self._check(cancellation)
                        self.sleep(self.correlation_interval)
                    path = self.observed_path.correlate(
                        settings,
                        destination,
                        client.tag,
                        previous,
                        tcp_started_at,
                        self.timeout,
                    )
                    if path.state != "missing":
                        break
            except (OSError, TunnelBoardError, TimeoutError):
                return finish("unavailable", "path_unverified", None)
            if path.state != "matched":
                return finish("unavailable", "path_unverified", False)
            return finish("available", None, True)
        finally:
            connection.close()

    @staticmethod
    def _check(cancelled: threading.Event) -> None:
        if cancelled.is_set():
            raise TunnelBoardError("Service probe was cancelled")


def _tcp_category(error: BaseException) -> str:
    cause = error.__cause__ or error
    if isinstance(cause, ConnectionRefusedError):
        return "tcp_refused"
    if isinstance(cause, (TimeoutError, socket.timeout)):
        return "tcp_timeout"
    return "tcp_failed"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class ServiceProbeScheduler:
    """Run opted-in probes with per-service exclusion and bounded concurrency."""

    def __init__(
        self,
        configured: Callable[[], tuple[tuple[str, str, int], ...]],
        runner: Callable[[str, str, threading.Event], ServiceProbeResult],
        *,
        max_workers: int = 3,
        clock: Callable[[], float] = time.monotonic,
        jitter: Callable[[float, float], float] = random.uniform,
        tick_seconds: float = 1.0,
    ) -> None:
        self.configured = configured
        self.runner = runner
        self.clock = clock
        self.jitter = jitter
        self.tick_seconds = tick_seconds
        self.executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="service-probe"
        )
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self._next: dict[tuple[str, str], float] = {}
        self._failures: dict[tuple[str, str], int] = {}
        self._inflight: dict[tuple[str, str], tuple[Future[ServiceProbeResult], threading.Event]] = {}
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="service-probe-scheduler", daemon=True)
        self._thread.start()

    def refresh(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        with self._lock:
            for _future, cancellation in self._inflight.values():
                cancellation.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.executor.shutdown(wait=False, cancel_futures=True)

    def run_due(self) -> None:
        configured = {(client, service): interval for client, service, interval in self.configured()}
        now = self.clock()
        with self._lock:
            removed = set(self._next) - set(configured)
            for key in removed:
                self._next.pop(key, None)
                self._failures.pop(key, None)
                active = self._inflight.get(key)
                if active is not None:
                    active[1].set()
            for key, interval in configured.items():
                self._next.setdefault(key, now + self._delay(interval, 0))
                if key in self._inflight or now < self._next[key]:
                    continue
                cancellation = threading.Event()
                future = self.executor.submit(self.runner, key[0], key[1], cancellation)
                self._inflight[key] = (future, cancellation)
                future.add_done_callback(
                    lambda completed, selected=key, seconds=interval: self._completed(
                        selected, seconds, completed
                    )
                )

    def _completed(
        self, key: tuple[str, str], interval: int, future: Future[ServiceProbeResult]
    ) -> None:
        try:
            result = future.result()
        except Exception:
            infrastructure_failure = True
        else:
            infrastructure_failure = result.category in INFRASTRUCTURE_CATEGORIES
        with self._lock:
            self._inflight.pop(key, None)
            failures = self._failures.get(key, 0)
            failures = min(3, failures + 1) if infrastructure_failure else 0
            self._failures[key] = failures
            self._next[key] = self.clock() + self._delay(interval, failures)
        self._wake.set()

    def _delay(self, interval: int, failures: int) -> float:
        base = float(interval * (2**failures))
        return max(float(interval), self.jitter(base * 0.9, base * 1.1))

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_due()
            except Exception:
                pass
            self._wake.wait(self.tick_seconds)
            self._wake.clear()


def default_service_probe_service(
    containers,
    provider_factory,
    state: ServiceProbeStateStore,
    route_revision: Callable[[], str],
) -> ServiceProbeService:
    return ServiceProbeService(
        lambda settings: provider_factory(settings).inspect(),
        DefaultInstalledRouteInspector(),
        DefaultConnectionInspector(containers),
        DefaultHostProbe(),
        ClashObservedPathInspector(),
        state,
        route_revision,
    )
