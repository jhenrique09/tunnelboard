# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read the public bootstrap endpoints declared by tunnel configurations."""

from __future__ import annotations

import ipaddress
import re
import shlex
import urllib.parse
from pathlib import Path
from typing import Any, Mapping

from .drivers import DriverDescriptor
from .errors import TunnelBoardError


DEFAULT_OPENVPN_PORT = 1194
DEFAULT_FORTINET_PORT = 443
# Azure point-to-site gateways are OpenVPN over TCP 443, from
# `<transportprotocol>` in the client configuration package.
DEFAULT_AZURE_PORT = 443
AZURE_FQDN_RE = re.compile(r"<fqdn>(.*?)</fqdn>", re.S)
AZURE_PROTOCOL_RE = re.compile(r"<transportprotocol>(.*?)</transportprotocol>", re.S)
AZURE_TENANT_RE = re.compile(r"<tenant>(.*?)</tenant>", re.S)


ENDPOINT_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def endpoint_host(value: str, label: str) -> str:
    """A bare host name or IP address: no scheme, port, path or spaces."""
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    host = value.lower().rstrip(".")
    if not ENDPOINT_HOST_RE.fullmatch(host):
        raise TunnelBoardError(
            f"{label} must be a host name or IP address, without a scheme, port or path"
        )
    return host


def endpoint_port(value: Any, default: int, label: str) -> int:
    """A configured port, refused rather than silently replaced when invalid."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise TunnelBoardError(f"{label} must be a port between 1 and 65535")
    return value


def url_host(host: str) -> str:
    """A host as it appears in a URL: an IPv6 literal is bracketed."""
    return f"[{host}]" if ":" in host else host


def configured_endpoint(
    descriptor: DriverDescriptor, options: Mapping[str, Any]
) -> tuple[str, int, str]:
    """Validate a field-configured driver's public bootstrap endpoint."""
    option = descriptor.endpoint_option
    if not option:
        raise TunnelBoardError(f"driver {descriptor.kind} does not declare an endpoint")
    raw = str(options.get(option, "")).strip()
    if not raw:
        raise TunnelBoardError(f"driver {descriptor.kind} requires {option}")

    if descriptor.endpoint_is_url:
        parsed = urllib.parse.urlsplit(raw)
        try:
            port = parsed.port or descriptor.endpoint_default_port
        except ValueError as error:
            raise TunnelBoardError(f"driver {descriptor.kind} has an invalid {option}") from error
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise TunnelBoardError(
                f"driver {descriptor.kind} requires {option} to be an HTTPS URL"
            )
        return parsed.hostname, port, "tcp"

    host = endpoint_host(raw, f"driver_config.{option}")
    port = endpoint_port(
        options.get("port"), descriptor.endpoint_default_port, "driver_config.port"
    )
    return host, port, "tcp"


def _openvpn_port(value: str) -> int | None:
    if not value.isdigit():
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None


def _openvpn_transport(proto: str) -> str:
    return "tcp" if proto.lower().startswith("tcp") else "udp"


def profile_endpoints(profile: Path) -> tuple[tuple[str, int, str], ...]:
    """Read every `remote` from an OpenVPN profile.

    A remote without its own port or protocol takes them from `rport`, `port` and
    `proto`, wherever they appear in the profile; a remote inside a
    `<connection>` block takes the block's own values first, then the global
    ones, as OpenVPN does.
    """
    try:
        text = profile.read_text(encoding="utf-8-sig")
    except FileNotFoundError as error:
        raise TunnelBoardError(f"OpenVPN profile not found: {profile}") from error
    except (OSError, UnicodeDecodeError) as error:
        raise TunnelBoardError(f"OpenVPN profile is unreadable or not UTF-8: {profile}") from error
    global_options: dict[str, str] = {}
    global_remotes: list[list[str]] = []
    blocks: list[tuple[dict[str, str], list[list[str]]]] = []
    current: tuple[dict[str, str], list[list[str]]] | None = None
    inline = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if (
            stripped.startswith("<")
            and not stripped.startswith("</")
            and stripped.endswith(">")
        ):
            if stripped[1:-1].strip().lower() == "connection":
                current = ({}, [])
                blocks.append(current)
            else:
                inline = True
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            if stripped[2:-1].strip().lower() == "connection":
                current = None
            else:
                inline = False
            continue
        if inline or not stripped or stripped.startswith(("#", ";")):
            continue
        try:
            parts = shlex.split(stripped, comments=True, posix=True)
        except ValueError:
            continue
        if not parts:
            continue
        directive = parts[0].lower()
        options, remotes = current if current is not None else (global_options, global_remotes)
        if directive == "remote" and len(parts) >= 2:
            remotes.append(parts)
        elif directive in {"proto", "port", "rport"} and len(parts) >= 2:
            options[directive] = parts[1]

    def endpoint(parts: list[str], options: Mapping[str, str]) -> tuple[str, int, str]:
        default_port = (
            _openvpn_port(options.get("rport", ""))
            or _openvpn_port(options.get("port", ""))
            or DEFAULT_OPENVPN_PORT
        )
        port = (_openvpn_port(parts[2]) if len(parts) >= 3 else None) or default_port
        protocol = parts[3] if len(parts) >= 4 else options.get("proto", "udp")
        return parts[1], port, _openvpn_transport(protocol)

    found = [endpoint(parts, global_options) for parts in global_remotes]
    for options, remotes in blocks:
        merged = {**global_options, **options}
        found.extend(endpoint(parts, merged) for parts in remotes)
    if not found:
        raise TunnelBoardError(f"OpenVPN profile has no remote directive: {profile}")
    return tuple(found)


def azure_endpoints(profile: Path) -> tuple[tuple[str, int, str], ...]:
    """Read the VPN gateway and Entra service from an Azure profile."""
    try:
        raw = profile.read_text(encoding="utf-8-sig")
    except FileNotFoundError as error:
        raise TunnelBoardError(f"Azure profile not found: {profile}") from error
    except (OSError, UnicodeDecodeError) as error:
        raise TunnelBoardError(f"Azure profile is unreadable or not UTF-8: {profile}") from error
    match = AZURE_FQDN_RE.search(raw)
    if not match or not match.group(1).strip():
        raise TunnelBoardError(f"Azure profile has no <fqdn>: {profile}")
    protocol = AZURE_PROTOCOL_RE.search(raw)
    transport = protocol.group(1).strip().lower() if protocol else "tcp"
    tenant = AZURE_TENANT_RE.search(raw)
    if not tenant or not tenant.group(1).strip():
        raise TunnelBoardError(f"Azure profile has no <tenant>: {profile}")
    identity = urllib.parse.urlsplit(tenant.group(1).strip())
    try:
        identity_port = identity.port or 443
    except ValueError as error:
        raise TunnelBoardError(f"Azure profile has an invalid <tenant>: {profile}") from error
    if (
        identity.scheme.lower() != "https"
        or not identity.hostname
        or identity.username is not None
        or identity.password is not None
    ):
        raise TunnelBoardError(f"Azure profile has an invalid <tenant>: {profile}")
    return (
        (
            match.group(1).strip(),
            DEFAULT_AZURE_PORT,
            "tcp" if transport.startswith("tcp") else "udp",
        ),
        (identity.hostname, identity_port, "tcp"),
    )


def azure_endpoint(profile: Path) -> tuple[str, int, str]:
    """Return the Azure VPN gateway for callers needing only that value."""
    return azure_endpoints(profile)[0]


def profile_gateways(
    descriptor: DriverDescriptor, profile: Path
) -> tuple[tuple[str, int, str], ...]:
    """Read endpoints using the profile format declared by the driver."""
    if descriptor.profile_format == "openvpn":
        return profile_endpoints(profile)
    return azure_endpoints(profile)


def profile_transport_endpoints(
    descriptor: DriverDescriptor, profile: Path
) -> tuple[tuple[str, int, str], ...]:
    """Endpoints that carry the tunnel itself, without sign-in services.

    Every OpenVPN `remote` is a transport candidate. An Azure profile also names
    the Entra identity service, which the driver reaches for authentication but
    which never carries the tunnel.
    """
    if descriptor.profile_format == "openvpn":
        return profile_endpoints(profile)
    return azure_endpoints(profile)[:1]
