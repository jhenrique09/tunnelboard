# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Validated favorite-service configuration and legacy-check conversion."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass
from typing import Any, Mapping, Sequence
from urllib.parse import quote, urlunsplit

from .core import (
    Client,
    FavoriteService,
    new_service_id,
    parse_clients,
    parse_favorite_service,
    service_route_is_covered,
)
from .errors import TunnelBoardError
from .storage import ConfigDocument, ConfigRepository


@dataclass(frozen=True)
class ServicePreview:
    service: FavoriteService
    routing_complete: bool

    def to_dict(self) -> dict[str, object]:
        return service_to_dict(self.service, routing_complete=self.routing_complete)


def service_to_dict(
    service: FavoriteService,
    *,
    routing_complete: bool,
    probe: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        **asdict(service),
        "address": service.address,
        "routing_complete": routing_complete,
        "url": service_url(service) if service.protocol in {"http", "https"} else None,
        "probe": dict(probe) if probe is not None else None,
    }


def service_url(service: FavoriteService) -> str:
    if service.protocol not in {"http", "https"}:
        raise TunnelBoardError("only an HTTP or HTTPS service has a URL")
    host = f"[{service.host}]" if ":" in service.host else service.host
    default_port = 80 if service.protocol == "http" else 443
    authority = host if service.port == default_port else f"{host}:{service.port}"
    path = quote(service.path or "/", safe="/%:@-._~!$&'()*+,;=")
    return urlunsplit((service.protocol, authority, path, "", ""))


def service_copy_value(service: FavoriteService) -> str:
    if service.protocol in {"http", "https"}:
        return service_url(service)
    return service.address


def _entry(document: ConfigDocument, client: str) -> dict[str, Any]:
    clients = document.get("clients")
    if not isinstance(clients, list):
        raise TunnelBoardError("clients must be a JSON array")
    selected = next(
        (item for item in clients if isinstance(item, dict) and item.get("name") == client),
        None,
    )
    if selected is None:
        raise TunnelBoardError(f"unknown client: {client}")
    return selected


def _client(document: ConfigDocument, client: str) -> Client:
    selected = next(
        (item for item in parse_clients(document.get("clients", [])) if item.name == client),
        None,
    )
    if selected is not None:
        return selected
    raise TunnelBoardError(f"unknown client: {client}")


def _candidate(value: Mapping[str, object], identifier: str) -> dict[str, object]:
    return {
        "id": identifier,
        "name": value.get("name"),
        "protocol": value.get("protocol"),
        "host": value.get("host"),
        "port": value.get("port"),
        "path": value.get("path"),
        "action": value.get("action"),
        "probe_interval_seconds": value.get("probe_interval_seconds"),
        "routing_pending": value.get("routing_pending", False),
    }


class FavoriteServiceService:
    def __init__(self, repository: ConfigRepository) -> None:
        self.repository = repository

    def preview(
        self,
        client: str,
        value: Mapping[str, object],
        *,
        identifier: str | None = None,
    ) -> ServicePreview:
        document = self.repository.read()
        owner = _client(document, client)
        service = parse_favorite_service(
            _candidate(value, identifier or new_service_id()), "service"
        )
        complete = service_route_is_covered(service.host, owner.domains, owner.subnets)
        return ServicePreview(service, complete)

    def add(self, client: str, value: Mapping[str, object]) -> FavoriteService:
        identifier = new_service_id()

        def mutation(document: ConfigDocument) -> ConfigDocument:
            self.add_to_document(
                document, client, value, identifier=identifier
            )
            return document

        updated = self.repository.mutate(
            mutation, action="service_added", action_reference=client
        )
        return self.get(updated, client, identifier)

    @staticmethod
    def add_to_document(
        document: ConfigDocument,
        client: str,
        value: Mapping[str, object],
        *,
        identifier: str | None = None,
    ) -> FavoriteService:
        """Add a service inside a caller-owned atomic configuration mutation."""

        service_id = identifier or new_service_id()
        owner = _entry(document, client)
        services = owner.setdefault("services", [])
        if not isinstance(services, list):
            raise TunnelBoardError("services must be a JSON array")
        services.append(_candidate(value, service_id))
        parsed = parse_clients(document.get("clients", []))
        parsed_owner = next(item for item in parsed if item.name == client)
        return next(item for item in parsed_owner.services if item.id == service_id)

    def edit(
        self, client: str, identifier: str, value: Mapping[str, object]
    ) -> FavoriteService:
        def mutation(document: ConfigDocument) -> ConfigDocument:
            owner = _entry(document, client)
            services = owner.get("services", [])
            if not isinstance(services, list):
                raise TunnelBoardError("services must be a JSON array")
            offset = next(
                (
                    index
                    for index, item in enumerate(services)
                    if isinstance(item, dict) and item.get("id") == identifier
                ),
                None,
            )
            if offset is None:
                raise TunnelBoardError(f"unknown service: {identifier}")
            services[offset] = _candidate(value, identifier)
            parse_clients(document.get("clients", []))
            return document

        updated = self.repository.mutate(
            mutation, action="service_updated", action_reference=client
        )
        return self.get(updated, client, identifier)

    def reorder(self, client: str, identifiers: Sequence[str]) -> tuple[FavoriteService, ...]:
        def mutation(document: ConfigDocument) -> ConfigDocument:
            owner = _entry(document, client)
            services = owner.get("services", [])
            if not isinstance(services, list):
                raise TunnelBoardError("services must be a JSON array")
            by_id = {
                item.get("id"): item
                for item in services
                if isinstance(item, dict) and isinstance(item.get("id"), str)
            }
            if (
                len(identifiers) != len(services)
                or len(set(identifiers)) != len(identifiers)
                or set(identifiers) != set(by_id)
            ):
                raise TunnelBoardError("service order must contain every service exactly once")
            owner["services"] = [by_id[identifier] for identifier in identifiers]
            parse_clients(document.get("clients", []))
            return document

        updated = self.repository.mutate(
            mutation, action="services_reordered", action_reference=client
        )
        return _client(updated, client).services

    def remove(self, client: str, identifier: str) -> FavoriteService:
        removed: FavoriteService | None = None

        def mutation(document: ConfigDocument) -> ConfigDocument:
            nonlocal removed
            owner = _entry(document, client)
            services = owner.get("services", [])
            if not isinstance(services, list):
                raise TunnelBoardError("services must be a JSON array")
            offset = next(
                (
                    index
                    for index, item in enumerate(services)
                    if isinstance(item, dict) and item.get("id") == identifier
                ),
                None,
            )
            if offset is None:
                raise TunnelBoardError(f"unknown service: {identifier}")
            removed = parse_favorite_service(services.pop(offset), "service")
            parse_clients(document.get("clients", []))
            return document

        self.repository.mutate(
            mutation, action="service_removed", action_reference=client
        )
        assert removed is not None
        return removed

    def legacy_conversion_preview(self, client: str) -> dict[str, object]:
        document = self.repository.read()
        owner = _client(document, client)
        existing_names = {item.name.casefold() for item in owner.services}
        services = []
        collisions = []
        database_hosts = {database.host for database in owner.databases}
        for database in owner.databases:
            name = database.name.replace("-", " ").strip().title() or database.name
            if name.casefold() in existing_names:
                collisions.append(name)
            complete = service_route_is_covered(database.host, owner.domains, owner.subnets)
            services.append(
                {
                    "name": name,
                    "protocol": "tcp",
                    "host": database.host,
                    "port": database.port,
                    "path": None,
                    "action": "copy",
                    "probe_interval_seconds": None,
                    "routing_pending": not complete,
                    "routing_complete": complete,
                }
            )
        remaining = [host for host in owner.test_hosts if host not in database_hosts]
        return {
            "services": services,
            "legacy_dns_checks": remaining,
            "name_collisions": collisions,
            "routing_changes": any(not item["routing_complete"] for item in services),
        }

    def convert_legacy(self, client: str) -> tuple[FavoriteService, ...]:
        preview = self.legacy_conversion_preview(client)
        if preview["name_collisions"]:
            raise TunnelBoardError("legacy service names conflict with existing services")
        created_ids: list[str] = []

        def mutation(document: ConfigDocument) -> ConfigDocument:
            owner = _entry(document, client)
            services = owner.setdefault("services", [])
            if not isinstance(services, list):
                raise TunnelBoardError("services must be a JSON array")
            for value in preview["services"]:
                identifier = new_service_id()
                created_ids.append(identifier)
                services.append(_candidate(value, identifier))
            owner["databases"] = []
            owner["test_hosts"] = list(preview["legacy_dns_checks"])
            parse_clients(document.get("clients", []))
            return document

        updated = self.repository.mutate(
            mutation, action="legacy_services_converted", action_reference=client
        )
        owner = _client(updated, client)
        created = set(created_ids)
        return tuple(service for service in owner.services if service.id in created)

    @staticmethod
    def get(document: ConfigDocument, client: str, identifier: str) -> FavoriteService:
        owner = _client(document, client)
        selected = next((item for item in owner.services if item.id == identifier), None)
        if selected is None:
            raise TunnelBoardError(f"unknown service: {identifier}")
        return selected


def regenerate_imported_service_ids(
    configuration: Mapping[str, Any], existing_clients: Sequence[Client]
) -> dict[str, Any]:
    """Copy an archive configuration and replace IDs already used locally."""
    candidate = json.loads(json.dumps(dict(configuration)))
    used = {service.id for client in existing_clients for service in client.services}
    imported: set[str] = set()
    services = candidate.get("services", [])
    if not isinstance(services, list):
        return candidate
    for raw in services:
        if not isinstance(raw, dict):
            continue
        identifier = raw.get("id")
        if not isinstance(identifier, str) or identifier in used or identifier in imported:
            identifier = new_service_id()
            while identifier in used or identifier in imported:
                identifier = new_service_id()
            raw["id"] = identifier
        imported.add(identifier)
    return candidate
