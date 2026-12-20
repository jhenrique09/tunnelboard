# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Atomic, routing-independent connection organization metadata."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .core import normalize_group_name, parse_clients
from .errors import OrganizationConflictError, TunnelBoardError
from .storage import ConfigDocument, ConfigRepository


@dataclass(frozen=True)
class ConnectionGroup:
    name: str
    count: int

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "count": self.count}


def organization_revision(document: ConfigDocument) -> str:
    clients = parse_clients(document.get("clients", []))
    payload = [
        {"name": client.name, "favorite": client.favorite, "group": client.group}
        for client in clients
    ]
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:24]


class ConnectionOrganizationService:
    def __init__(self, repository: ConfigRepository) -> None:
        self.repository = repository

    @staticmethod
    def _entry(document: ConfigDocument, connection: str) -> dict[str, object]:
        clients = document.get("clients")
        if not isinstance(clients, list):
            raise TunnelBoardError("clients must be a JSON array")
        entry = next(
            (
                item for item in clients
                if isinstance(item, dict) and item.get("name") == connection
            ),
            None,
        )
        if entry is None:
            raise TunnelBoardError(f"unknown client: {connection}")
        return entry

    @staticmethod
    def _canonical_group(document: ConfigDocument, requested: str) -> str:
        group = normalize_group_name(requested)
        for client in parse_clients(document.get("clients", [])):
            if client.group is not None and client.group.casefold() == group.casefold():
                return client.group
        return group

    @staticmethod
    def _check_revision(document: ConfigDocument, expected_revision: str | None) -> None:
        if expected_revision is not None and organization_revision(document) != expected_revision:
            raise OrganizationConflictError(organization_revision(document))

    @staticmethod
    def _response(document: ConfigDocument, connection: str | None = None) -> dict[str, object]:
        clients = parse_clients(document.get("clients", []))
        groups: dict[str, int] = {}
        for client in clients:
            if client.group is not None:
                groups[client.group] = groups.get(client.group, 0) + 1
        result: dict[str, object] = {
            "revision": organization_revision(document),
            "groups": [
                ConnectionGroup(name, count).to_dict()
                for name, count in sorted(groups.items(), key=lambda item: item[0].casefold())
            ],
        }
        if connection is not None:
            selected = next((client for client in clients if client.name == connection), None)
            if selected is None:
                # The raw entry exists but is disabled, so it was never parsed.
                raise TunnelBoardError(f"connection {connection} is disabled")
            result["connection"] = {
                "name": selected.name,
                "favorite": selected.favorite,
                "group": selected.group,
            }
        return result

    def snapshot(self) -> dict[str, object]:
        return self._response(self.repository.read())

    def set_favorite(
        self, connection: str, favorite: bool, expected_revision: str | None = None
    ) -> dict[str, object]:
        if not isinstance(favorite, bool):
            raise TunnelBoardError("favorite must be true or false")

        def mutate(document: ConfigDocument) -> ConfigDocument:
            self._check_revision(document, expected_revision)
            entry = self._entry(document, connection)
            if favorite:
                entry["favorite"] = True
            else:
                entry.pop("favorite", None)
            parse_clients(document.get("clients", []))
            return document

        return self._response(self.repository.mutate(mutate), connection)

    def assign_group(
        self, connection: str, group: str | None, expected_revision: str | None = None
    ) -> dict[str, object]:
        def mutate(document: ConfigDocument) -> ConfigDocument:
            self._check_revision(document, expected_revision)
            entry = self._entry(document, connection)
            if group is None:
                entry.pop("group", None)
            else:
                entry["group"] = self._canonical_group(document, group)
            parse_clients(document.get("clients", []))
            return document

        return self._response(self.repository.mutate(mutate), connection)

    def rename_group(
        self, current: str, replacement: str, expected_revision: str
    ) -> dict[str, object]:
        current_name = normalize_group_name(current, "current group")
        replacement_name = normalize_group_name(replacement, "replacement group")

        def mutate(document: ConfigDocument) -> ConfigDocument:
            self._check_revision(document, expected_revision)
            clients = parse_clients(document.get("clients", []))
            members = [client for client in clients if client.group and client.group.casefold() == current_name.casefold()]
            if not members:
                raise TunnelBoardError("unknown group")
            for client in clients:
                if (
                    client.group
                    and client.group.casefold() == replacement_name.casefold()
                    and client.group.casefold() != current_name.casefold()
                ):
                    raise TunnelBoardError("a group with that name already exists")
            canonical = replacement_name
            for member in members:
                self._entry(document, member.name)["group"] = canonical
            parse_clients(document.get("clients", []))
            return document

        return self._response(self.repository.mutate(mutate))

    def remove_group(self, group: str, expected_revision: str) -> dict[str, object]:
        selected = normalize_group_name(group)

        def mutate(document: ConfigDocument) -> ConfigDocument:
            self._check_revision(document, expected_revision)
            members = [
                client for client in parse_clients(document.get("clients", []))
                if client.group and client.group.casefold() == selected.casefold()
            ]
            if not members:
                raise TunnelBoardError("unknown group")
            for member in members:
                self._entry(document, member.name).pop("group", None)
            parse_clients(document.get("clients", []))
            return document

        return self._response(self.repository.mutate(mutate))
