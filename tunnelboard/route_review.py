# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Semantic review and safe restoration of saved routing revisions."""

from __future__ import annotations

import json
from typing import Any, Callable

from .core import Client, load_settings, parse_clients
from .credentials import CredentialStore, CredentialStoreReadiness
from .errors import RouteReviewStaleError, TunnelBoardError
from .localization import Message
from .routing_history import RoutingHistoryStore, RoutingRevision, canonical_snapshot
from .storage import ConfigRepository


def _route_key(route: dict[str, Any]) -> tuple[str, str, str | None]:
    return (str(route.get("kind")), str(route.get("value")), route.get("alias"))


def diff_snapshots(
    previous: tuple[dict[str, Any], ...] | None,
    current: tuple[dict[str, Any], ...],
) -> dict[str, object]:
    if previous is None:
        return {
            "previous_unknown": True,
            "added": [], "removed": [], "transfers": [],
            "internal_dns_changes": [], "service_changes": [], "origin_changes": [],
        }
    old_routes = {
        _route_key(route): client["name"]
        for client in previous for route in client["routes"]
    }
    new_routes = {
        _route_key(route): client["name"]
        for client in current for route in client["routes"]
    }
    transfers = []
    for key in sorted(old_routes.keys() & new_routes.keys()):
        if old_routes[key] != new_routes[key]:
            transfers.append({
                "route": _route_dict(key),
                "from_connection": old_routes[key],
                "to_connection": new_routes[key],
            })
    transferred = {_route_key(item["route"]) for item in transfers}
    added = [
        {"connection": owner, "route": _route_dict(key)}
        for key, owner in sorted(new_routes.items())
        if key not in old_routes and key not in transferred
    ]
    removed = [
        {"connection": owner, "route": _route_dict(key)}
        for key, owner in sorted(old_routes.items())
        if key not in new_routes and key not in transferred
    ]
    old_origins = {
        (client["name"], _route_key(route)): route.get("origin") or "manual"
        for client in previous for route in client["routes"]
    }
    origin_changes = [
        {
            "connection": connection,
            "route": _route_dict(key),
            "before": old_origins[(connection, key)],
            "after": origin,
        }
        for (connection, key), origin in sorted(
            (
                ((client["name"], _route_key(route)), route.get("origin") or "manual")
                for client in current for route in client["routes"]
            ),
            key=lambda item: (item[0][0], item[0][1][0], item[0][1][1], item[0][1][2] or ""),
        )
        if (connection, key) in old_origins and old_origins[(connection, key)] != origin
    ]
    old_clients = {(item["name"], item["index"]): item for item in previous}
    new_clients = {(item["name"], item["index"]): item for item in current}
    dns_changes = []
    service_changes = []
    for identity in sorted(old_clients.keys() | new_clients.keys()):
        old = old_clients.get(identity)
        new = new_clients.get(identity)
        old_dns = old.get("internal_dns") if old else None
        new_dns = new.get("internal_dns") if new else None
        if old_dns != new_dns:
            dns_changes.append({"connection": identity[0], "before": old_dns, "after": new_dns})
        old_services = old.get("services", []) if old else []
        new_services = new.get("services", []) if new else []
        if old_services != new_services:
            service_changes.append({
                "connection": identity[0], "before": old_services, "after": new_services
            })
    return {
        "previous_unknown": False,
        "added": added,
        "removed": removed,
        "transfers": transfers,
        "internal_dns_changes": dns_changes,
        "service_changes": service_changes,
        "origin_changes": origin_changes,
    }


def _route_dict(key: tuple[str, str, str | None]) -> dict[str, str]:
    return {"kind": key[0], "value": key[1], **({"alias": key[2]} if key[2] else {})}


class RouteChangeReviewService:
    def __init__(
        self,
        repository: ConfigRepository,
        history: RoutingHistoryStore,
        *,
        active_connections: Callable[[tuple[Client, ...]], tuple[str, ...]],
        credential_store: CredentialStore,
        provider_info: Callable[[], dict[str, Any]],
        route_status: Callable[[], dict[str, Any]],
        displayed_connections: Callable[[tuple[Client, ...]], tuple[str, ...]] | None = None,
    ) -> None:
        self.repository = repository
        self.history = history
        self.active_connections = active_connections
        # What the review shows may come from a quicker check; applying never does.
        self.displayed_connections = displayed_connections or active_connections
        self.credential_store = credential_store
        self.provider_info = provider_info
        self.route_status = route_status

    def review(self, *, history_limit: int = 10) -> dict[str, object]:
        # The configuration lock covers only the saved revision and the settings
        # it describes; the runtime inspection, vault reads and provider checks
        # below can take seconds and would block every edit.
        with self.repository.locked():
            saved = self.repository.initialize_history()
            if saved is None:
                raise TunnelBoardError("routing history is unavailable")
            activated = self.history.last_activated()
            settings = load_settings(self.repository.path)
            recent, _total = self.history.list(limit=history_limit)
        active = self.displayed_connections(settings.clients)
        interruptions = [self._interruption(client, settings.clients) for client in active]
        provider = self.provider_info()
        status = self.route_status()
        return {
            "saved_revision_id": saved.id,
            "activated_revision_id": activated.id if activated else None,
            "saved_revision_unknown": False,
            "activated_revision_unknown": activated is None,
            "changes": diff_snapshots(activated.snapshot if activated else None, saved.snapshot),
            "interruptions": interruptions,
            "interruption_names": list(active),
            "provider": provider,
            "provider_ready": bool(provider.get("ready")),
            "drift": status,
            "recent_revisions": recent,
        }

    def validate_apply(
        self,
        expected_revision_id: str,
        acknowledged_connections: tuple[str, ...] | None,
        *,
        active_connections: tuple[str, ...] | None = None,
    ) -> RoutingRevision:
        saved = self.repository.initialize_history()
        if saved is None or saved.id != expected_revision_id:
            raise RouteReviewStaleError()
        active = active_connections
        if active is None:
            settings = load_settings(self.repository.path)
            active = self.active_connections(settings.clients)
        if acknowledged_connections is not None and tuple(sorted(active)) != tuple(sorted(acknowledged_connections)):
            raise RouteReviewStaleError()
        return saved

    def history_page(self, *, limit: int = 20, offset: int = 0) -> dict[str, object]:
        self.repository.initialize_history()
        items, total = self.history.list(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def revision_diff(self, revision_id: str) -> dict[str, object]:
        current = self.repository.initialize_history()
        selected = self.history.get(revision_id)
        if current is None:
            raise TunnelBoardError("routing history is unavailable")
        return {
            "revision": selected.summary(),
            "current_revision_id": current.id,
            "changes": diff_snapshots(current.snapshot, selected.snapshot),
        }

    def restore_preview(self, revision_id: str) -> dict[str, object]:
        current = self.repository.initialize_history()
        selected = self.history.get(revision_id)
        candidate = self._restore_candidate(selected)
        snapshot = canonical_snapshot(candidate)
        historical = {(item["name"], item["index"]) for item in selected.snapshot}
        return {
            "revision": selected.summary(),
            "current_revision_id": current.id if current else None,
            "changes": diff_snapshots(current.snapshot if current else None, snapshot),
            # Connections created after the revision have no entry in it: a restore
            # clears their routes, internal DNS and services (owner decision D4).
            "cleared_connections": sorted(
                client.name
                for client in parse_clients(candidate.get("clients", []))
                if (client.name, client.index) not in historical
            ),
        }

    def restore(self, revision_id: str, expected_current_revision_id: str) -> dict[str, object]:
        with self.repository.locked():
            current = self.repository.initialize_history()
            if current is None or current.id != expected_current_revision_id:
                raise RouteReviewStaleError()
            selected = self.history.get(revision_id)
            candidate = self._restore_candidate(selected)
            self.repository.replace(
                candidate, action="revision_restored", action_reference=selected.id
            )
        return self.review()

    def _restore_candidate(self, selected: RoutingRevision) -> dict[str, object]:
        candidate = json.loads(json.dumps(self.repository.read()))
        clients = candidate.get("clients")
        if not isinstance(clients, list):
            raise TunnelBoardError("clients must be a JSON array")
        current_parsed = parse_clients(clients)
        current_by_identity = {(client.name, client.index): client for client in current_parsed}
        for historical in selected.snapshot:
            identity = (historical["name"], historical["index"])
            if identity not in current_by_identity:
                raise TunnelBoardError(
                    "historical connection identity is no longer available",
                    operator_message=Message("error.route_restore_connection_unavailable", {}),
                )
        historical_by_identity = {
            (item["name"], item["index"]): item for item in selected.snapshot
        }
        current_by_snapshot = {
            (item["name"], item["index"]): item for item in canonical_snapshot(candidate)
        }
        for entry in clients:
            if not isinstance(entry, dict) or entry.get("enabled", True) is not True:
                continue
            identity = (entry.get("name"), entry.get("index"))
            historical = historical_by_identity.get(identity)
            current = current_by_snapshot.get(identity)
            if historical is not None and current is not None and all(
                current[key] == historical[key] for key in ("routes", "internal_dns", "services")
            ):
                # Outside the restored slice: leave the connection byte for byte.
                continue
            entry["routes"] = [] if historical is None else [
                {
                    "type": route["kind"], "value": route["value"],
                    **({"alias": route["alias"]} if route.get("alias") else {}),
                    **({"origin": route["origin"]} if route.get("origin") else {}),
                }
                for route in historical["routes"]
            ]
            # A default value keeps the key the operator's file already had, so a
            # restore does not rewrite `"internal_dns": null` or `"services": []`.
            if historical is None or historical["internal_dns"] is None:
                if entry.get("internal_dns") is not None:
                    entry.pop("internal_dns", None)
            else:
                entry["internal_dns"] = historical["internal_dns"]
            if historical is not None and historical["services"]:
                entry["services"] = historical["services"]
            elif entry.get("services"):
                entry.pop("services", None)
        parse_clients(clients)
        return candidate

    def _interruption(self, name: str, clients: tuple[Client, ...]) -> dict[str, object]:
        client = next(item for item in clients if item.name == name)
        automatic = client.authentication.value == "certificate"
        if client.authentication.value == "password" and client.credential_ref:
            if self.credential_store.readiness() is CredentialStoreReadiness.AVAILABLE:
                try:
                    automatic = self.credential_store.get(client.credential_ref) is not None
                except Exception:
                    automatic = False
        return {
            "connection": name,
            "authentication": client.authentication.value,
            "risk": "automatic" if automatic else "may_need_sign_in",
        }
