# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Transport-neutral input models for TunnelBoard application use cases."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Mapping


Scalar = str | int | float | bool | None
RouteKind = Literal["domain", "ip", "network"]
CredentialUpdate = Literal["keep", "replace", "remove"]


@dataclass(frozen=True, repr=False)
class UploadedFile:
    """One bounded upload whose browser path is deliberately discarded."""

    name: str
    content: bytes


@dataclass(frozen=True, repr=False)
class CreateVpnInput:
    name: str
    username: str = ""
    password: str = ""
    driver: str = "openvpn"
    authentication: str = ""
    driver_config: Mapping[str, Scalar] = field(default_factory=dict)
    profile: UploadedFile | None = None
    support_files: tuple[UploadedFile, ...] = ()


@dataclass(frozen=True, repr=False)
class UpdateVpnInput:
    name: str
    authentication: str
    driver_config: Mapping[str, Scalar]
    credentials: CredentialUpdate = "keep"
    username: str = ""
    password: str = ""
    profile: UploadedFile | None = None
    support_files: tuple[UploadedFile, ...] = ()


@dataclass(frozen=True, repr=False)
class ImportConnectionsInput:
    archive: UploadedFile
    connections: tuple[str, ...]
    secret_key: str = ""
    restore_credentials: bool = True


@dataclass(frozen=True)
class RouteInput:
    kind: RouteKind
    value: str
    end: str | None = None
    alias: str | None = None
    transfer: bool = False


@dataclass(frozen=True)
class RouteEditInput(RouteInput):
    original_kind: RouteKind = "domain"
    original_value: str = ""


@dataclass(frozen=True)
class FavoriteServiceInput:
    name: str
    protocol: str
    host: str
    port: int
    path: str | None
    action: str
    probe_interval_seconds: int | None = None
    routing_pending: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "action": self.action,
            "probe_interval_seconds": self.probe_interval_seconds,
            "routing_pending": self.routing_pending,
        }


@dataclass(frozen=True)
class FirstResourceSetupInput:
    route: RouteInput
    destination: str | None = None
    destination_port: int | None = None
    internal_dns: str | None = None
    service: FavoriteServiceInput | None = None
