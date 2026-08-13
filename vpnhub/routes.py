"""Route normalization, conflict detection, and local ownership changes."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable

from .core import Client, normalized_domain, parse_clients
from .errors import RouteConflictError, VpnHubError
from .storage import ConfigDocument, ConfigRepository


@dataclass(frozen=True)
class RouteValue:
    kind: str
    value: str


@dataclass(frozen=True)
class RoutePreview:
    routes: tuple[RouteValue, ...]
    conflicts: tuple[dict[str, str], ...]


def normalize_routes(kind: str, value: str, end: str | None = None) -> tuple[RouteValue, ...]:
    if kind == "domain":
        return (RouteValue("domain", normalized_domain(value, "route.value")),)
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as error:
            raise VpnHubError(f"route.value is not a valid IP address: {value!r}") from error
        return (RouteValue("ip", str(ipaddress.ip_network(address))),)
    if kind != "network":
        raise VpnHubError("route.kind must be domain, ip, or network")
    try:
        if end is not None:
            start_address = ipaddress.ip_address(value.strip())
            end_address = ipaddress.ip_address(end.strip())
            if start_address.version != end_address.version or start_address > end_address:
                raise ValueError("range endpoints must use the same family and be ordered")
            networks = ipaddress.summarize_address_range(start_address, end_address)
            return tuple(RouteValue("network", str(network)) for network in networks)
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as error:
        raise VpnHubError(f"route range is invalid: {error}") from error
    return (RouteValue("network", str(network)),)


def client_routes(client: Client) -> tuple[RouteValue, ...]:
    domains = (RouteValue("domain", value) for value in client.domains)
    networks = (
        RouteValue(
            "ip" if network.prefixlen == network.max_prefixlen else "network",
            str(network),
        )
        for network in client.subnets
    )
    return tuple((*domains, *networks))


def _domain_overlaps(first: str, second: str) -> bool:
    return first == second or first.endswith(f".{second}") or second.endswith(f".{first}")


def _conflicts(
    document: ConfigDocument,
    target: str,
    requested: Iterable[RouteValue],
) -> tuple[dict[str, str], ...]:
    clients = parse_clients(document.get("clients", []))
    found: list[dict[str, str]] = []
    for route in requested:
        for client in clients:
            if client.name == target:
                continue
            for existing in client_routes(client):
                overlap = False
                if route.kind == "domain" and existing.kind == "domain":
                    overlap = _domain_overlaps(route.value, existing.value)
                elif route.kind != "domain" and existing.kind != "domain":
                    left = ipaddress.ip_network(route.value)
                    right = ipaddress.ip_network(existing.value)
                    overlap = left.version == right.version and left.overlaps(right)
                if overlap:
                    found.append(
                        {
                            "code": "route_conflict",
                            "requested": route.value,
                            "owner": client.name,
                            "existing": existing.value,
                        }
                    )
    return tuple(found)


def preview_routes(
    document: ConfigDocument,
    target: str,
    kind: str,
    value: str,
    end: str | None = None,
) -> RoutePreview:
    clients = parse_clients(document.get("clients", []))
    if target not in {client.name for client in clients}:
        raise VpnHubError(f"unknown client: {target}")
    routes = normalize_routes(kind, value, end)
    return RoutePreview(routes, _conflicts(document, target, routes))


class RouteService:
    def __init__(self, repository: ConfigRepository) -> None:
        self.repository = repository

    def preview(
        self, target: str, kind: str, value: str, end: str | None = None
    ) -> RoutePreview:
        return preview_routes(self.repository.read(), target, kind, value, end)

    def add(
        self,
        target: str,
        kind: str,
        value: str,
        end: str | None = None,
        transfer: bool = False,
    ) -> tuple[RouteValue, ...]:
        requested = normalize_routes(kind, value, end)

        def mutation(document: ConfigDocument) -> ConfigDocument:
            preview = preview_routes(document, target, kind, value, end)
            if preview.conflicts and not transfer:
                conflict = preview.conflicts[0]
                raise RouteConflictError(
                    conflict["requested"], conflict["owner"], conflict["existing"]
                )
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise VpnHubError("clients must be a JSON array")
            if transfer:
                self._remove_conflicts(clients, target, requested)
            owner = next(
                (item for item in clients if isinstance(item, dict) and item.get("name") == target),
                None,
            )
            if owner is None:
                raise VpnHubError(f"unknown client: {target}")
            key = "domains" if kind == "domain" else "subnets"
            values = owner.setdefault(key, [])
            if not isinstance(values, list):
                raise VpnHubError(f"client {target} has invalid route storage")
            for route in requested:
                if route.value not in values:
                    values.append(route.value)
            parse_clients(clients)
            return document

        self.repository.mutate(mutation)
        return requested

    def remove(self, target: str, kind: str, value: str) -> RouteValue:
        requested = normalize_routes(kind, value)
        if len(requested) != 1:
            raise VpnHubError("remove accepts exactly one normalized route")
        route = requested[0]

        def mutation(document: ConfigDocument) -> ConfigDocument:
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise VpnHubError("clients must be a JSON array")
            owner = next(
                (
                    item
                    for item in clients
                    if isinstance(item, dict) and item.get("name") == target
                ),
                None,
            )
            if owner is None:
                raise VpnHubError(f"unknown client: {target}")
            key = "domains" if route.kind == "domain" else "subnets"
            values = owner.get(key, [])
            if not isinstance(values, list) or route.value not in values:
                raise VpnHubError(f"route {route.value} is not owned by {target}")
            values.remove(route.value)
            parse_clients(clients)
            return document

        self.repository.mutate(mutation)
        return route

    @staticmethod
    def _remove_conflicts(
        clients: list[object], target: str, requested: tuple[RouteValue, ...]
    ) -> None:
        for item in clients:
            if not isinstance(item, dict) or item.get("name") == target:
                continue
            domains = item.get("domains", [])
            subnets = item.get("subnets", [])
            for route in requested:
                if route.kind == "domain" and isinstance(domains, list):
                    domains[:] = [
                        existing
                        for existing in domains
                        if not isinstance(existing, str)
                        or not _domain_overlaps(route.value, existing)
                    ]
                elif route.kind != "domain" and isinstance(subnets, list):
                    requested_network = ipaddress.ip_network(route.value)
                    remaining: list[str] = []
                    for existing in subnets:
                        existing_network = ipaddress.ip_network(existing)
                        if (
                            existing_network.version != requested_network.version
                            or not existing_network.overlaps(requested_network)
                        ):
                            remaining.append(str(existing_network))
                        elif requested_network.subnet_of(existing_network):
                            remaining.extend(
                                str(network)
                                for network in existing_network.address_exclude(
                                    requested_network
                                )
                            )
                    subnets[:] = remaining
