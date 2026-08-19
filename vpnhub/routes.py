"""Route normalization, conflict detection, and local ownership changes."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable

from .core import (
    Client,
    client_routing_domains,
    domain_patterns_overlap,
    normalized_domain,
    normalized_domain_pattern,
    parse_clients,
)
from .errors import RouteConflictError, VpnHubError
from .storage import ConfigDocument, ConfigRepository


@dataclass(frozen=True)
class RouteValue:
    kind: str
    value: str
    alias: str | None = None

    def to_dict(self) -> dict[str, str]:
        result = {"kind": self.kind, "value": self.value}
        if self.alias:
            result["alias"] = self.alias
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
        raise VpnHubError("route.alias is supported only for IP routes")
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
            raise VpnHubError(f"route.value is not a valid IP address: {value!r}") from error
        normalized_alias = (
            normalized_domain(alias, "route.alias") if alias is not None else None
        )
        return (RouteValue("ip", str(ipaddress.ip_network(address)), normalized_alias),)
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
    return tuple(
        RouteValue(
            route.type,
            str(ipaddress.ip_network(route.value)) if route.type == "ip" else route.value,
            route.alias,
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
            if route.kind == "domain":
                for existing in (*client.domains, *(alias.name for alias in client.aliases)):
                    if domain_patterns_overlap(route.value, existing):
                        found.append(_conflict(route.value, client.name, existing))
            else:
                for existing in client.subnets:
                    left = ipaddress.ip_network(route.value)
                    if left.version == existing.version and left.overlaps(existing):
                        found.append(_conflict(route.value, client.name, str(existing)))
                if route.alias:
                    for existing in (
                        *client.domains,
                        *(alias.name for alias in client.aliases),
                    ):
                        if domain_patterns_overlap(route.alias, existing):
                            found.append(_conflict(route.alias, client.name, existing))
    return tuple(found)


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
    selected = next(client for client in clients if client.name == target)
    for route in requested:
        if not route.alias:
            continue
        address = ipaddress.ip_network(route.value).network_address
        for existing in selected.aliases:
            if existing.name == route.alias and existing.address == address:
                continue
            if existing.address == address:
                raise VpnHubError(f"IP address {address} already uses alias {existing.name}")
            if domain_patterns_overlap(route.alias, existing.name):
                raise VpnHubError(
                    f"local alias {route.alias} overlaps existing alias {existing.name}"
                )
        for domain in client_routing_domains(selected):
            if domain_patterns_overlap(route.alias, domain):
                raise VpnHubError(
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
        raise VpnHubError(f"unknown client: {target}")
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
        self._migrate_routes(document)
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
                raise VpnHubError("clients must be a JSON array")
            self._migrate_routes(document)
            if transfer:
                self._remove_conflicts(clients, target, requested)
            owner = self._owner(document, target)
            self._add_owned_routes(owner, target, kind, requested, alias)
            parse_clients(clients)
            return document

        self.repository.mutate(mutation)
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
                raise VpnHubError("clients must be a JSON array")
            self._migrate_routes(document)
            owner = self._owner(document, target)
            self._remove_owned_route(owner, original, target)
            conflicts = _conflicts(document, target, requested)
            if conflicts and not transfer:
                conflict = conflicts[0]
                raise RouteConflictError(
                    conflict["requested"], conflict["owner"], conflict["existing"]
                )
            if transfer:
                self._remove_conflicts(clients, target, requested)
            self._add_owned_routes(owner, target, kind, requested, alias)
            parse_clients(clients)
            return document

        self.repository.mutate(mutation)
        return requested

    def remove(self, target: str, kind: str, value: str) -> RouteValue:
        route = self._single_route(kind, value, "remove")

        def mutation(document: ConfigDocument) -> ConfigDocument:
            clients = document.get("clients")
            if not isinstance(clients, list):
                raise VpnHubError("clients must be a JSON array")
            self._migrate_routes(document)
            owner = self._owner(document, target)
            self._remove_owned_route(owner, route, target)
            parse_clients(clients)
            return document

        self.repository.mutate(mutation)
        return route

    @staticmethod
    def _single_route(kind: str, value: str, action: str) -> RouteValue:
        requested = normalize_routes(kind, value)
        if len(requested) != 1:
            raise VpnHubError(f"{action} accepts exactly one normalized route")
        return requested[0]

    @staticmethod
    def _owner(document: ConfigDocument, target: str) -> dict[str, object]:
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
        return owner

    @staticmethod
    def _migrate_routes(document: ConfigDocument) -> None:
        """Move legacy route arrays to the explicit, ordered route model on write."""
        clients = document.get("clients")
        if not isinstance(clients, list):
            raise VpnHubError("clients must be a JSON array")
        parsed = {client.name: client for client in parse_clients(clients)}
        for item in clients:
            if not isinstance(item, dict) or "routes" in item:
                continue
            client = parsed.get(item.get("name"))
            if client is None:
                continue
            item["routes"] = [
                {
                    "type": route.type,
                    "value": route.value,
                    **({"alias": route.alias} if route.alias else {}),
                }
                for route in client.routes
            ]
            item.pop("domains", None)
            item.pop("subnets", None)
            item.pop("aliases", None)

    @staticmethod
    def _remove_owned_route(
        owner: dict[str, object], route: RouteValue, target: str
    ) -> None:
        values = owner.get("routes", [])
        if not isinstance(values, list):
            raise VpnHubError(f"client {target} has invalid route storage")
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
            raise VpnHubError(f"route {route.value} is not owned by {target}")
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
            raise VpnHubError(f"client {target} has invalid route storage")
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
            if entry not in values:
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
                raise VpnHubError(f"client {item.get('name')} has invalid route storage")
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
                        remaining.extend(
                            {"type": "network", "value": str(network)}
                            for network in existing_network.address_exclude(requested_network)
                        )
                routes[:] = remaining
