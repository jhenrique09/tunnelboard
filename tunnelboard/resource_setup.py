# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Atomic first-resource setup and revision-bound host-path verification."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .application_models import FirstResourceSetupInput
from .core import local_interface_networks, new_service_id, parse_clients, service_route_is_covered
from .destination_diagnostics import DestinationSpec, parse_destination
from .errors import RouteConflictError, TunnelBoardError
from .favorite_services import FavoriteServiceService, service_to_dict
from .routes import RouteService, RouteValue, client_routes, preview_routes
from .route_review import diff_snapshots
from .routing_history import RoutingHistoryStore, utc_now
from .storage import ConfigDocument, ConfigRepository


@dataclass(frozen=True)
class LocalOverlapWarning:
    route: str
    local_network: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class FirstResourcePreview:
    client: str
    routes: tuple[RouteValue, ...]
    conflicts: tuple[dict[str, str], ...]
    local_overlaps: tuple[LocalOverlapWarning, ...]
    destination: DestinationSpec | None
    internal_dns: str | None
    changed_fields: tuple[str, ...]
    removed_fields: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "client": self.client,
            "routes": [route.to_dict() for route in self.routes],
            "conflicts": list(self.conflicts),
            "local_overlaps": [warning.to_dict() for warning in self.local_overlaps],
            "destination": self.destination.to_dict() if self.destination else None,
            "internal_dns": self.internal_dns,
            "changed_fields": list(self.changed_fields),
            "removed_fields": list(self.removed_fields),
            "testable": self.destination is not None and self.destination.port is not None,
        }


class ResourceVerificationStore:
    """Keep the latest explicit setup test without putting observations in config."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS resource_setup_tests (
                    client TEXT PRIMARY KEY,
                    revision_id TEXT NOT NULL,
                    destination_json TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    tested_at TEXT NOT NULL
                )
                """
            )

    def record(
        self,
        client: str,
        revision_id: str,
        destination: Mapping[str, object],
        outcome: str,
    ) -> dict[str, object]:
        tested_at = utc_now()
        encoded = json.dumps(dict(destination), separators=(",", ":"), sort_keys=True)
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """INSERT INTO resource_setup_tests
                (client, revision_id, destination_json, outcome, tested_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(client) DO UPDATE SET
                    revision_id = excluded.revision_id,
                    destination_json = excluded.destination_json,
                    outcome = excluded.outcome,
                    tested_at = excluded.tested_at""",
                (client, revision_id, encoded, outcome, tested_at),
            )
        return {
            "revision_id": revision_id,
            "destination": dict(destination),
            "outcome": outcome,
            "tested_at": tested_at,
        }

    def latest(self, client: str) -> dict[str, object] | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT revision_id, destination_json, outcome, tested_at "
                "FROM resource_setup_tests WHERE client = ?",
                (client,),
            ).fetchone()
        if row is None:
            return None
        try:
            destination = json.loads(row["destination_json"])
        except json.JSONDecodeError:
            return None
        if not isinstance(destination, dict):
            return None
        return {
            "revision_id": row["revision_id"],
            "destination": destination,
            "outcome": row["outcome"],
            "tested_at": row["tested_at"],
        }


class FirstResourceSetupService:
    def __init__(
        self,
        repository: ConfigRepository,
        history: RoutingHistoryStore,
        *,
        pending: Callable[[], bool],
        local_networks: Callable[
            [], Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]
        ] = local_interface_networks,
        favorite_services: FavoriteServiceService | None = None,
    ) -> None:
        self.repository = repository
        self.history = history
        self.pending = pending
        self.local_networks = local_networks
        self.favorite_services = favorite_services or FavoriteServiceService(repository)

    def preview(self, target: str, request: FirstResourceSetupInput) -> dict[str, object]:
        document = self.repository.read()
        route = request.route
        preview = preview_routes(
            document, target, route.kind, route.value, route.end, route.alias
        )
        destination = self._destination(request)
        requested_dns = self._internal_dns(request.internal_dns)
        if request.service is not None:
            self.favorite_services.preview(target, request.service.to_dict())
        parsed_owner = next(
            client
            for client in parse_clients(document.get("clients", []))
            if client.name == target
        )
        internal_dns = (
            parsed_owner.internal_dns if request.internal_dns is None else requested_dns
        )
        existing_routes = set(client_routes(parsed_owner))
        changed = []
        removed = []
        if any(route not in existing_routes for route in preview.routes) or preview.conflicts:
            changed.append("routes")
        if parsed_owner.internal_dns != internal_dns:
            changed.append("internal_dns")
            if internal_dns is None:
                removed.append("internal_dns")
        current_setup = setup_metadata(document, target)
        current_destination = current_setup.get("destination") if current_setup else None
        if destination is not None and current_destination != destination.to_dict():
            changed.append("setup_destination")
        elif destination is None and current_setup is not None:
            changed.append("setup_destination")
            removed.append("setup_destination")
        if request.service is not None:
            changed.append("services")
        result = FirstResourcePreview(
            target,
            preview.routes,
            preview.conflicts,
            self._local_overlaps(preview.routes),
            destination,
            internal_dns,
            tuple(changed),
            tuple(removed),
        )
        return result.to_dict()

    def save(self, target: str, request: FirstResourceSetupInput) -> dict[str, object]:
        route = request.route
        requested = tuple(
            RouteValue(item.kind, item.value, item.alias)
            for item in preview_routes(
                self.repository.read(), target, route.kind, route.value, route.end, route.alias
            ).routes
        )
        destination = self._destination(request)
        internal_dns = self._internal_dns(request.internal_dns)
        service_value = request.service.to_dict() if request.service is not None else None
        service_id = new_service_id() if service_value is not None else None
        saved_service = None
        before = self.repository.initialize_history()
        acknowledged_transfers: list[dict[str, object]] = []

        def mutation(document: ConfigDocument) -> ConfigDocument:
            current = preview_routes(
                document, target, route.kind, route.value, route.end, route.alias
            )
            if current.conflicts and not route.transfer:
                conflict = current.conflicts[0]
                raise RouteConflictError(
                    conflict["requested"], conflict["owner"], conflict["existing"]
                )
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise TunnelBoardError("clients must be a JSON array")
            if route.transfer:
                acknowledged_transfers.extend(
                    {
                        "route": {
                            "kind": requested_route.kind,
                            "value": requested_route.value,
                            **({"alias": requested_route.alias} if requested_route.alias else {}),
                        },
                        "from_connection": conflict["owner"],
                        "to_connection": target,
                    }
                    for conflict in current.conflicts
                    for requested_route in requested
                    if requested_route.value == conflict["requested"]
                    or requested_route.alias == conflict["requested"]
                )
                RouteService._remove_conflicts(clients, target, requested)
            owner = RouteService._owner(document, target)
            RouteService._add_owned_routes(
                owner, target, route.kind, requested, route.alias
            )
            # None leaves the saved resolver unchanged; an empty value clears it.
            if request.internal_dns is not None:
                if internal_dns is None:
                    owner.pop("internal_dns", None)
                else:
                    owner["internal_dns"] = internal_dns
            if destination is None:
                owner.pop("resource_setup", None)
            else:
                owner["resource_setup"] = {"destination": destination.to_dict()}
            nonlocal saved_service
            if service_value is not None:
                saved_service = self.favorite_services.add_to_document(
                    document,
                    target,
                    service_value,
                    identifier=service_id,
                )
            parse_clients(clients)
            return document

        updated = self.repository.mutate(
            mutation,
            action="first_resource_configured",
            action_reference=target,
        )
        revision = self.repository.initialize_history()
        if revision is None:
            raise TunnelBoardError("routing history is unavailable")
        changes = diff_snapshots(before.snapshot if before else None, revision.snapshot)
        updated_owner = next(
            client
            for client in parse_clients(updated.get("clients", []))
            if client.name == target
        )
        return {
            "client": target,
            "revision_id": revision.id,
            "added": changes["added"],
            "removed": changes["removed"],
            "transfers": acknowledged_transfers or changes["transfers"],
            "destination": destination.to_dict() if destination else None,
            "internal_dns": updated_owner.internal_dns,
            "service": (
                service_to_dict(
                    saved_service,
                    routing_complete=service_route_is_covered(
                        saved_service.host,
                        updated_owner.domains,
                        updated_owner.subnets,
                    ),
                )
                if saved_service is not None
                else None
            ),
            "activation_pending": self.pending(),
        }

    @staticmethod
    def _internal_dns(value: str | None) -> str | None:
        """Normalize a requested resolver; ``None`` and blank both yield ``None``.

        Callers distinguish the two through the raw request value: ``None`` keeps
        the saved resolver and a blank string clears it.
        """
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as error:
            raise TunnelBoardError("internal DNS must be one IPv4 or IPv6 address") from error

    @staticmethod
    def _destination(request: FirstResourceSetupInput) -> DestinationSpec | None:
        if request.destination is None or not request.destination.strip():
            if request.destination_port is not None:
                raise TunnelBoardError("a test port requires a destination")
            return None
        return parse_destination(request.destination, request.destination_port)

    def _local_overlaps(
        self, routes: tuple[RouteValue, ...]
    ) -> tuple[LocalOverlapWarning, ...]:
        try:
            local = tuple(self.local_networks())
        except Exception:
            return ()
        warnings: list[LocalOverlapWarning] = []
        for route in routes:
            if route.kind == "domain":
                continue
            candidate = ipaddress.ip_network(route.value)
            for network in local:
                if candidate.version == network.version and candidate.overlaps(network):
                    warnings.append(LocalOverlapWarning(route.value, str(network)))
        return tuple(warnings)


def setup_metadata(document: ConfigDocument, client: str) -> dict[str, object] | None:
    clients = document.get("clients")
    if not isinstance(clients, list):
        return None
    owner = next(
        (item for item in clients if isinstance(item, dict) and item.get("name") == client),
        None,
    )
    if not isinstance(owner, dict):
        return None
    setup = owner.get("resource_setup")
    return setup if isinstance(setup, dict) else None


def derive_resource_setup_state(
    *,
    route_count: int,
    has_services: bool,
    routes_pending: bool,
    destination: object,
    last_test: Mapping[str, object] | None,
    current_revision_id: str | None,
) -> tuple[str, bool]:
    test_is_current = bool(
        last_test
        and current_revision_id
        and last_test.get("revision_id") == current_revision_id
        and last_test.get("destination") == destination
    )
    testable = (
        isinstance(destination, dict)
        and isinstance(destination.get("host"), str)
        and isinstance(destination.get("port"), int)
    )
    if route_count == 0 and not has_services:
        return "needs_destination", test_is_current
    if routes_pending:
        return "routes_pending", test_is_current
    if test_is_current and last_test and last_test.get("outcome") == "reachable":
        return "verified", True
    if testable:
        return "ready_to_test", test_is_current
    return "configured_unverified", test_is_current
