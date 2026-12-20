# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Route normalization, conflict detection, and local ownership changes."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable

from .core import (
    Client,
    client_routing_domains,
    domain_patterns_overlap,
    normalized_domain,
    normalized_domain_pattern,
    parse_clients,
    service_route_is_covered,
    validate_route_network,
)
from .errors import RouteConflictError, TunnelBoardError
from .storage import ConfigDocument, ConfigRepository


@dataclass(frozen=True)
class RouteValue:
    kind: str
    value: str
    alias: str | None = None
    # Who manages a saved route: "vpn" or "manual". Set only on saved routes and
    # never part of route identity, so a requested route equals a saved one.
    origin: str | None = field(default=None, compare=False)

    def to_dict(self) -> dict[str, str]:
        result = {"kind": self.kind, "value": self.value}
        if self.alias:
            result["alias"] = self.alias
        if self.origin:
            result["origin"] = self.origin
        return result


@dataclass(frozen=True)
class RoutePreview:
    routes: tuple[RouteValue, ...]
    conflicts: tuple[dict[str, str], ...]


def normalize_routes(
    kind: str,
    value: str,
    end: str | None = None,
    alias: str | None = None,
) -> tuple[RouteValue, ...]:
    if alias is not None and kind != "ip":
        raise TunnelBoardError("route.alias is supported only for IP routes")
    if kind == "domain":
        return (RouteValue("domain", normalized_domain_pattern(value, "route.value")),)
    if kind == "ip":
        try:
            raw_address = value.strip()
            if "/" in raw_address:
                network = ipaddress.ip_network(raw_address, strict=True)
                if network.prefixlen != network.max_prefixlen:
                    raise ValueError("an IP route must identify exactly one address")
                address = network.network_address
            else:
                address = ipaddress.ip_address(raw_address)
        except ValueError as error:
            raise TunnelBoardError(f"route.value is not a valid IP address: {value!r}") from error
        validate_route_network(ipaddress.ip_network(address), raw_address, "route.value")
        normalized_alias = (
            normalized_domain(alias, "route.alias") if alias is not None else None
        )
        return (RouteValue("ip", str(ipaddress.ip_network(address)), normalized_alias),)
    if kind != "network":
        raise TunnelBoardError("route.kind must be domain, ip, or network")
    try:
        if end is not None:
            start_address = ipaddress.ip_address(value.strip())
            end_address = ipaddress.ip_address(end.strip())
            if start_address.version != end_address.version or start_address > end_address:
                raise ValueError("range endpoints must use the same family and be ordered")
            networks = tuple(ipaddress.summarize_address_range(start_address, end_address))
            for network in networks:
                validate_route_network(network, f"{value}-{end}", "route.value")
            return tuple(RouteValue("network", str(network)) for network in networks)
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as error:
        raise TunnelBoardError(f"route range is invalid: {error}") from error
    validate_route_network(network, value.strip(), "route.value")
    return (RouteValue("network", str(network)),)


def client_routes(client: Client) -> tuple[RouteValue, ...]:
    return tuple(
        RouteValue(
            route.type,
            str(ipaddress.ip_network(route.value)) if route.type == "ip" else route.value,
            route.alias,
            route.origin or "manual",
        )
        for route in client.routes
    )


def _conflicts(
    document: ConfigDocument,
    target: str,
    requested: Iterable[RouteValue],
) -> tuple[dict[str, str], ...]:
    clients = parse_clients(document.get("clients", []))
    _validate_target_alias(clients, target, requested)
    found: list[dict[str, str]] = []
    for route in requested:
        for client in clients:
            if client.name == target:
                continue
            routed_names = (
                *client_routing_domains(client),
                *(alias.name for alias in client.aliases),
            )
            if route.kind == "domain":
                for existing in routed_names:
                    if domain_patterns_overlap(route.value, existing):
                        found.append(_conflict(route.value, client.name, existing))
            else:
                for existing in client.subnets:
                    left = ipaddress.ip_network(route.value)
                    if left.version == existing.version and left.overlaps(existing):
                        found.append(_conflict(route.value, client.name, str(existing)))
                if route.alias:
                    for existing in routed_names:
                        if domain_patterns_overlap(route.alias, existing):
                            found.append(_conflict(route.alias, client.name, existing))
    return tuple(found)


def _entry_coverage(entry: dict[str, object]) -> tuple[list[str], list]:
    domains: list[str] = []
    subnets: list = []
    routes = entry.get("routes", [])
    for route in routes if isinstance(routes, list) else ():
        if not isinstance(route, dict) or not isinstance(route.get("value"), str):
            continue
        try:
            if route.get("type") == "domain":
                domains.append(str(route["value"]).lower().rstrip("."))
            elif route.get("type") in {"ip", "network"}:
                subnets.append(ipaddress.ip_network(str(route["value"]).strip()))
        except ValueError:
            continue
    return domains, subnets


def mark_uncovered_services(entry: object) -> list[tuple[dict[str, object], object]]:
    """Flag favorite services a route change left unrouted as routing_pending.

    Removing, editing or transferring the route a service depends on must not
    be refused: the service waits for routing instead, exactly as a service
    added before its route does. Returns each flagged service with its previous
    value, so a later step that covers it again can undo the flag.
    """
    if not isinstance(entry, dict):
        return []
    services = entry.get("services", [])
    if not isinstance(services, list):
        return []
    domains, subnets = _entry_coverage(entry)
    flagged: list[tuple[dict[str, object], object]] = []
    for service in services:
        if not isinstance(service, dict) or service.get("routing_pending") is True:
            continue
        host = service.get("host")
        if not isinstance(host, str) or service_route_is_covered(host, domains, subnets):
            continue
        flagged.append((service, service.get("routing_pending", _ABSENT)))
        service["routing_pending"] = True
    return flagged


_ABSENT = object()


def _unflag_covered(entry: object, flagged: list[tuple[dict[str, object], object]]) -> None:
    if not isinstance(entry, dict):
        return
    domains, subnets = _entry_coverage(entry)
    for service, previous in flagged:
        host = service.get("host")
        if isinstance(host, str) and service_route_is_covered(host, domains, subnets):
            if previous is _ABSENT:
                service.pop("routing_pending", None)
            else:
                service["routing_pending"] = previous


def _conflict(requested: str, owner: str, existing: str) -> dict[str, str]:
    return {
        "code": "route_conflict",
        "requested": requested,
        "owner": owner,
        "existing": existing,
    }


def _validate_target_alias(
    clients: tuple[Client, ...], target: str, requested: Iterable[RouteValue]
) -> None:
    selected = next((client for client in clients if client.name == target), None)
    if selected is None:
        raise TunnelBoardError(f"connection {target} is unknown or disabled")
    for route in requested:
        if not route.alias:
            continue
        address = ipaddress.ip_network(route.value).network_address
        for existing in selected.aliases:
            if existing.name == route.alias and existing.address == address:
                continue
            if existing.address == address:
                raise TunnelBoardError(f"IP address {address} already uses alias {existing.name}")
            if domain_patterns_overlap(route.alias, existing.name):
                raise TunnelBoardError(
                    f"local alias {route.alias} overlaps existing alias {existing.name}"
                )
        for domain in client_routing_domains(selected):
            if domain_patterns_overlap(route.alias, domain):
                raise TunnelBoardError(
                    f"local alias {route.alias} overlaps routed domain {domain}"
                )


def preview_routes(
    document: ConfigDocument,
    target: str,
    kind: str,
    value: str,
    end: str | None = None,
    alias: str | None = None,
) -> RoutePreview:
    clients = parse_clients(document.get("clients", []))
    if target not in {client.name for client in clients}:
        raise TunnelBoardError(f"unknown client: {target}")
    routes = normalize_routes(kind, value, end, alias)
    return RoutePreview(routes, _conflicts(document, target, routes))


class RouteService:
    def __init__(self, repository: ConfigRepository) -> None:
        self.repository = repository

    def preview(
        self,
        target: str,
        kind: str,
        value: str,
        end: str | None = None,
        alias: str | None = None,
    ) -> RoutePreview:
        return preview_routes(self.repository.read(), target, kind, value, end, alias)

    def preview_replace(
        self,
        target: str,
        original_kind: str,
        original_value: str,
        kind: str,
        value: str,
        end: str | None = None,
        alias: str | None = None,
    ) -> RoutePreview:
        document = self.repository.read()
        original = self._single_route(original_kind, original_value, "edit")
        owner = self._owner(document, target)
        self._remove_owned_route(owner, original, target)
        return preview_routes(document, target, kind, value, end, alias)

    def add(
        self,
        target: str,
        kind: str,
        value: str,
        end: str | None = None,
        alias: str | None = None,
        transfer: bool = False,
    ) -> tuple[RouteValue, ...]:
        requested = normalize_routes(kind, value, end, alias)

        def mutation(document: ConfigDocument) -> ConfigDocument:
            preview = preview_routes(document, target, kind, value, end, alias)
            if preview.conflicts and not transfer:
                conflict = preview.conflicts[0]
                raise RouteConflictError(
                    conflict["requested"], conflict["owner"], conflict["existing"]
                )
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise TunnelBoardError("clients must be a JSON array")
            if transfer:
                self._remove_conflicts(clients, target, requested)
            owner = self._owner(document, target)
            self._add_owned_routes(owner, target, kind, requested, alias)
            parse_clients(clients)
            return document

        action = "route_transferred" if transfer else "route_added"
        self.repository.mutate(mutation, action=action)
        return requested

    def replace(
        self,
        target: str,
        original_kind: str,
        original_value: str,
        kind: str,
        value: str,
        end: str | None = None,
        alias: str | None = None,
        transfer: bool = False,
    ) -> tuple[RouteValue, ...]:
        original = self._single_route(original_kind, original_value, "edit")
        requested = normalize_routes(kind, value, end, alias)

        def mutation(document: ConfigDocument) -> ConfigDocument:
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise TunnelBoardError("clients must be a JSON array")
            owner = self._owner(document, target)
            self._remove_owned_route(owner, original, target)
            # The half-edited document must still parse: a service that only the
            # original route covered waits for routing until the new one covers it.
            flagged = mark_uncovered_services(owner)
            conflicts = _conflicts(document, target, requested)
            if conflicts and not transfer:
                conflict = conflicts[0]
                raise RouteConflictError(
                    conflict["requested"], conflict["owner"], conflict["existing"]
                )
            if transfer:
                self._remove_conflicts(clients, target, requested)
            self._add_owned_routes(owner, target, kind, requested, alias)
            _unflag_covered(owner, flagged)
            parse_clients(clients)
            return document

        action = "route_transferred" if transfer else "route_edited"
        self.repository.mutate(mutation, action=action)
        return requested

    def remove(self, target: str, kind: str, value: str) -> RouteValue:
        route = self._single_route(kind, value, "remove")

        def mutation(document: ConfigDocument) -> ConfigDocument:
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise TunnelBoardError("clients must be a JSON array")
            owner = self._owner(document, target)
            self._remove_owned_route(owner, route, target)
            mark_uncovered_services(owner)
            parse_clients(clients)
            return document

        self.repository.mutate(mutation, action="route_removed")
        return route

    @staticmethod
    def _single_route(kind: str, value: str, action: str) -> RouteValue:
        requested = normalize_routes(kind, value)
        if len(requested) != 1:
            raise TunnelBoardError(f"{action} accepts exactly one normalized route")
        return requested[0]

    @staticmethod
    def _owner(document: ConfigDocument, target: str) -> dict[str, object]:
        clients = document.get("clients")
        if not isinstance(clients, list):
            raise TunnelBoardError("clients must be a JSON array")
        owner = next(
            (
                item
                for item in clients
                if isinstance(item, dict) and item.get("name") == target
            ),
            None,
        )
        if owner is None:
            raise TunnelBoardError(f"unknown client: {target}")
        return owner

    @staticmethod
    def _remove_owned_route(
        owner: dict[str, object], route: RouteValue, target: str
    ) -> None:
        values = owner.get("routes", [])
        if not isinstance(values, list):
            raise TunnelBoardError(f"client {target} has invalid route storage")
        found = next(
            (
                entry
                for entry in values
                if isinstance(entry, dict)
                and entry.get("type") == route.kind
                and RouteService._stored_route_value(entry) == route.value
            ),
            None,
        )
        if found is None:
            raise TunnelBoardError(f"route {route.value} is not owned by {target}")
        values.remove(found)

    @staticmethod
    def _add_owned_routes(
        owner: dict[str, object],
        target: str,
        kind: str,
        requested: tuple[RouteValue, ...],
        alias: str | None,
    ) -> None:
        values = owner.setdefault("routes", [])
        if not isinstance(values, list):
            raise TunnelBoardError(f"client {target} has invalid route storage")
        for route in requested:
            entry = {
                "type": route.kind,
                "value": (
                    str(ipaddress.ip_network(route.value).network_address)
                    if route.kind == "ip"
                    else route.value
                ),
            }
            if route.alias:
                entry["alias"] = route.alias
            # An equal stored route counts as present whatever its origin, so an
            # existing route is never duplicated. Adding it explicitly is the
            # operator's own act, so a VPN route equal to it becomes manual and
            # synchronization no longer changes it.
            matching = [
                existing
                for existing in values
                if isinstance(existing, dict)
                and {key: item for key, item in existing.items() if key != "origin"} == entry
            ]
            for existing in matching:
                existing.pop("origin", None)
            if not matching:
                values.append(entry)

    @staticmethod
    def _stored_route_value(entry: dict[str, object]) -> str | None:
        value = entry.get("value")
        if not isinstance(value, str):
            return None
        if entry.get("type") == "ip":
            try:
                return str(ipaddress.ip_network(value))
            except ValueError:
                return None
        return value

    @staticmethod
    def _remove_conflicts(
        clients: list[object], target: str, requested: tuple[RouteValue, ...]
    ) -> None:
        for item in clients:
            if not isinstance(item, dict) or item.get("name") == target:
                continue
            routes = item.get("routes", [])
            if not isinstance(routes, list):
                raise TunnelBoardError(f"client {item.get('name')} has invalid route storage")
            for route in requested:
                requested_domain = route.value if route.kind == "domain" else route.alias
                requested_network = (
                    ipaddress.ip_network(route.value) if route.kind != "domain" else None
                )
                remaining: list[object] = []
                for existing in routes:
                    if not isinstance(existing, dict):
                        remaining.append(existing)
                        continue
                    existing_type = existing.get("type")
                    existing_value = existing.get("value")
                    existing_alias = existing.get("alias")
                    if existing_type == "domain" and isinstance(existing_value, str):
                        if requested_domain and domain_patterns_overlap(
                            requested_domain, existing_value
                        ):
                            continue
                        remaining.append(existing)
                        continue
                    if (
                        requested_domain
                        and isinstance(existing_alias, str)
                        and domain_patterns_overlap(requested_domain, existing_alias)
                    ):
                        existing = dict(existing)
                        existing.pop("alias", None)
                        if requested_network is None:
                            remaining.append(existing)
                            continue
                    if requested_network is None or not isinstance(existing_value, str):
                        remaining.append(existing)
                        continue
                    existing_network = ipaddress.ip_network(existing_value)
                    if (
                        existing_network.version != requested_network.version
                        or not existing_network.overlaps(requested_network)
                    ):
                        remaining.append(existing)
                    elif requested_network.subnet_of(existing_network):
                        # The remaining pieces keep the source route's origin, so a
                        # split never changes ownership semantics of what stays.
                        origin = existing.get("origin")
                        remaining.extend(
                            {
                                "type": "network",
                                "value": str(network),
                                **({"origin": origin} if origin is not None else {}),
                            }
                            for network in existing_network.address_exclude(requested_network)
                        )
                routes[:] = remaining
            mark_uncovered_services(item)
