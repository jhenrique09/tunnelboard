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
    domains = (RouteValue("domain", value) for value in client.domains)
    aliases = {str(alias.address): alias.name for alias in client.aliases}
    networks = (
        RouteValue(
            "ip" if network.prefixlen == network.max_prefixlen else "network",
            str(network),
            aliases.get(str(network.network_address))
            if network.prefixlen == network.max_prefixlen
            else None,
        )
        for network in client.subnets
    )
    return tuple((*domains, *networks))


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
    def _remove_owned_route(
        owner: dict[str, object], route: RouteValue, target: str
    ) -> None:
        key = "domains" if route.kind == "domain" else "subnets"
        values = owner.get(key, [])
        if not isinstance(values, list) or route.value not in values:
            raise VpnHubError(f"route {route.value} is not owned by {target}")
        values.remove(route.value)
        if route.kind == "ip":
            aliases = owner.get("aliases", [])
            if isinstance(aliases, list):
                removed_address = str(ipaddress.ip_network(route.value).network_address)
                aliases[:] = [
                    alias_entry
                    for alias_entry in aliases
                    if not isinstance(alias_entry, dict)
                    or alias_entry.get("address") != removed_address
                ]

    @staticmethod
    def _add_owned_routes(
        owner: dict[str, object],
        target: str,
        kind: str,
        requested: tuple[RouteValue, ...],
        alias: str | None,
    ) -> None:
        key = "domains" if kind == "domain" else "subnets"
        values = owner.setdefault(key, [])
        if not isinstance(values, list):
            raise VpnHubError(f"client {target} has invalid route storage")
        for route in requested:
            if route.value not in values:
                values.append(route.value)
        if alias is None:
            return
        aliases = owner.setdefault("aliases", [])
        if not isinstance(aliases, list):
            raise VpnHubError(f"client {target} has invalid alias storage")
        alias_entry = {
            "name": requested[0].alias,
            "address": str(ipaddress.ip_network(requested[0].value).network_address),
        }
        if alias_entry not in aliases:
            aliases.append(alias_entry)

    @staticmethod
    def _remove_conflicts(
        clients: list[object], target: str, requested: tuple[RouteValue, ...]
    ) -> None:
        for item in clients:
            if not isinstance(item, dict) or item.get("name") == target:
                continue
            domains = item.get("domains", [])
            subnets = item.get("subnets", [])
            aliases = item.get("aliases", [])
            for route in requested:
                requested_domain = route.value if route.kind == "domain" else route.alias
                if requested_domain and isinstance(domains, list):
                    domains[:] = [
                        existing
                        for existing in domains
                        if not isinstance(existing, str)
                        or not domain_patterns_overlap(requested_domain, existing)
                    ]
                if isinstance(aliases, list):
                    requested_network = (
                        ipaddress.ip_network(route.value) if route.kind != "domain" else None
                    )
                    aliases[:] = [
                        existing
                        for existing in aliases
                        if not isinstance(existing, dict)
                        or (
                            not (
                                requested_domain
                                and isinstance(existing.get("name"), str)
                                and domain_patterns_overlap(
                                    requested_domain, existing["name"]
                                )
                            )
                            and not (
                                requested_network is not None
                                and isinstance(existing.get("address"), str)
                                and ipaddress.ip_address(existing["address"])
                                in requested_network
                            )
                        )
                    ]
                if route.kind != "domain" and isinstance(subnets, list):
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
