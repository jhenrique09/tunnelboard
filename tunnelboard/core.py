#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Core domain and CLI operations for the OpenVPN-only TunnelBoard."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from string import Template
from typing import Any, Callable, Iterator, Mapping, Sequence
from urllib.parse import urlparse

from tunnelboard_tunnel_contract import (
    TUNNEL_DNS_ADDRESS,
    TUNNEL_DNS_PORT,
    AuthMethod,
    DriverConfig,
    Endpoint,
)

from .drivers import (
    DEFAULT_DRIVER,
    DIAGNOSTICS_IMAGE,
    SUPPORTED_DRIVERS,
    DriverDescriptor,
    build_base_image,
    build_local_image,
    catalogue,
    driver_for,
    local_image_reference,
    parse_authentication,
    resolve_driver_kind,
)
from .errors import TunnelBoardError
from .hashing import file_sha256
from .credentials import REFERENCE_RE
from .endpoints import configured_endpoint, profile_gateways
from .host_tun import host_tun_provider
from .localization import Message, localize_text, system_locale
from .network_probes import (
    decode_dns_name,
    dns_query_via_socks_endpoint,
    encode_dns_query,
    parse_dns_response,
    recv_exact,
    socks5_connect,
    socks5_reachable,
)
from .runtime import (
    RuntimeAdapter,
    default_runner,
    resolve_runtime,
    runtime_command_timeout,
)
from .services import native_service_manager, uninstall_native_service
from .singbox import PINNED_SING_BOX_VERSION
from .app_paths import DEFAULT_PATHS
from .process import hidden_window_options
from .routing_service import verify_resources

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "clients.json"
DEFAULT_CONFIG_TEMPLATE = ROOT / "clients.example.json"
TEMPLATES_DIR = ROOT / "templates"
SUPPORTED_SING_BOX_VERSION = PINNED_SING_BOX_VERSION
DEFAULT_FORTINET_SAML_PORT = 8020
DEFAULT_FORTINET_RECONNECT_INTERVAL = 5
MAX_FORTINET_RECONNECT_INTERVAL = 60
DRIVER_CONFIG_NAME = "driver.json"
CONTAINER_RESOLV_CONF_NAME = "resolv.conf"
CONTAINER_DIRECTORY_MODE = 0o755
CONTAINER_FILE_MODE = 0o644
SELINUX_TUNNEL_CONTAINER_TYPE = "container_engine_t"
DEFAULT_CONTAINER_RESOLV_CONF = (
    "# Managed by TunnelBoard for this driver container.\n"
    "nameserver 127.0.0.11\n"
    "options ndots:0\n"
)
# Every driver image mounts the client bundle read-only here, so a profile that
# references a certificate by relative name is rewritten to this prefix.
DRIVER_MOUNT_PREFIX = "/tunnelboard/config"
CLIENT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
CERTIFICATE_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SERVICE_ID_RE = re.compile(r"^svc_[A-Za-z0-9_-]{16,64}$")
SERVICE_PROTOCOLS = frozenset({"http", "https", "ssh", "tcp"})
SERVICE_ACTIONS = frozenset({"open", "copy"})
SERVICE_PROBE_INTERVALS = frozenset({60, 300, 900, 1800})
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9][A-Za-z0-9_.-]*$")
TIMEZONE_NAME_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+-]*(?:/[A-Za-z0-9][A-Za-z0-9._+-]*)*$"
)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$"
)
OPENVPN_PATH_DIRECTIVES = {
    "auth-user-pass",
    "ca",
    "cert",
    "crl-verify",
    "dh",
    "key",
    "pkcs12",
    "secret",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
}


@dataclass(frozen=True)
class DatabaseTarget:
    name: str
    kind: str
    host: str
    port: int


@dataclass(frozen=True)
class FavoriteService:
    id: str
    name: str
    protocol: str
    host: str
    port: int
    path: str | None
    action: str
    probe_interval_seconds: int | None
    routing_pending: bool = False

    @property
    def address(self) -> str:
        rendered_host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{rendered_host}:{self.port}"


@dataclass(frozen=True)
class LocalAlias:
    name: str
    address: ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class ConfiguredRoute:
    """One persisted route, including the operator-selected semantic type."""

    type: str
    value: str
    alias: str | None = None
    origin: str | None = None


ROUTE_ORIGIN_VPN = "vpn"
"""The only accepted ``origin``: a route managed by the connection's VPN offer.

A VPN offers networks and DNS suffixes, so only network routes and wildcard domain
routes may carry it.
"""


@dataclass(frozen=True)
class Client:
    name: str
    index: int
    driver: str
    config: str | None
    domains: tuple[str, ...]
    internal_dns: str | None
    subnets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    aliases: tuple[LocalAlias, ...]
    routes: tuple[ConfiguredRoute, ...]
    test_hosts: tuple[str, ...]
    databases: tuple[DatabaseTarget, ...]
    services: tuple[FavoriteService, ...] = ()
    credential_ref: str | None = None
    authentication: AuthMethod = AuthMethod.PASSWORD
    driver_options: Mapping[str, Any] = field(default_factory=dict)
    favorite: bool = False
    group: str | None = None

    @property
    def socks_port(self) -> int:
        return 1080 + self.index

    @property
    def tag(self) -> str:
        """The selector every rule routes through: the VPN, or the unavailable page."""
        return f"vpn-{self.name}"

    @property
    def socks_tag(self) -> str:
        """The loopback SOCKS5 outbound of the connection's own container."""
        return f"socks-{self.name}"

    @property
    def descriptor(self) -> DriverDescriptor:
        return driver_for(self.driver)


@dataclass(frozen=True)
class Settings:
    source: Path
    sing_box_version: str
    tun_address: ipaddress.IPv4Interface | ipaddress.IPv6Interface
    tun_mtu: int
    public_dns: str
    clash_api: str
    block_quic: bool
    container_runtime: str
    install_path: Path
    clients: tuple[Client, ...]
    # Experimental: None follows the per-platform default in transport_exclusion.
    transport_endpoint_exclusion: bool | None = None
    # Ask the connected VPNs for names public DNS does not know.
    vpn_name_lookup: bool = True
    # Loopback address of the routing service's unavailable-destination page.
    unavailable_page: str = "127.0.0.1:9091"
    # SHA-256 of the exact bytes these settings were parsed from.
    source_sha256: str | None = None


def require_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TunnelBoardError(f"{label} must be a JSON object")
    return value


def require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise TunnelBoardError(f"{label} must be a JSON array")
    return value


def require_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TunnelBoardError(f"{label} must be a non-empty string")
    return value.strip()


def default_install_path(project_root: Path = ROOT) -> Path:
    """Keep the managed configuration alongside the pinned local runtime."""
    return project_root.resolve() / "data/runtime/sing-box/config.json"


# The routing service issues its trust probe certificate for a name under this
# domain; a route there could let the page answer for the probe.
RESERVED_PROBE_DOMAIN = "tunnelboard.invalid"


def _ascii_domain(value: str) -> str:
    """Encode an internationalized name the way DNS carries it (IDNA)."""
    if value.isascii():
        return value
    try:
        return ".".join(
            label.encode("idna").decode("ascii") if label and not label.isascii() else label
            for label in value.split(".")
        )
    except UnicodeError:
        return value


def normalized_domain(value: Any, label: str) -> str:
    domain = _ascii_domain(require_string(value, label).strip().lower()).rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        raise TunnelBoardError(f"{label} is not a valid domain: {value!r}")
    if domain == RESERVED_PROBE_DOMAIN or domain.endswith("." + RESERVED_PROBE_DOMAIN):
        raise TunnelBoardError(f"{label} uses a domain reserved by TunnelBoard: {value!r}")
    return domain


def normalized_service_host(value: Any, label: str) -> str:
    raw = require_string(value, label)
    if any(ord(character) < 32 or ord(character) == 127 for character in raw):
        raise TunnelBoardError(f"{label} contains control characters")
    if any(character in raw for character in "@/?#"):
        raise TunnelBoardError(f"{label} must contain only a domain or IP address")
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return normalized_domain(raw, label)


def new_service_id() -> str:
    return f"svc_{secrets.token_urlsafe(18)}"


def parse_favorite_service(value: Any, label: str) -> FavoriteService:
    item = require_object(value, label)
    unsupported = set(item) - {
        "id", "name", "protocol", "host", "port", "path", "action",
        "probe_interval_seconds", "routing_pending",
    }
    if unsupported:
        raise TunnelBoardError(
            f"{label} contains unsupported fields: " + ", ".join(sorted(unsupported))
        )
    identifier = require_string(item.get("id"), f"{label}.id")
    if SERVICE_ID_RE.fullmatch(identifier) is None:
        raise TunnelBoardError(f"{label}.id must be an opaque svc_ identifier")
    name = require_string(item.get("name"), f"{label}.name")
    if len(name) > 80 or any(ord(character) < 32 or ord(character) == 127 for character in name):
        raise TunnelBoardError(f"{label}.name must contain between 1 and 80 safe characters")
    protocol = require_string(item.get("protocol"), f"{label}.protocol").lower()
    if protocol not in SERVICE_PROTOCOLS:
        raise TunnelBoardError(f"{label}.protocol must be http, https, ssh, or tcp")
    host = normalized_service_host(item.get("host"), f"{label}.host")
    port = item.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65_535:
        raise TunnelBoardError(f"{label}.port must be between 1 and 65535")
    path_value = item.get("path")
    path: str | None = None
    if path_value is not None and path_value != "":
        if protocol not in {"http", "https"} or not isinstance(path_value, str):
            raise TunnelBoardError(f"{label}.path is supported only for HTTP services")
        path = path_value.strip()
        if (
            not path.startswith("/")
            or len(path) > 2_048
            or "?" in path
            or "#" in path
            or any(ord(character) < 32 or ord(character) == 127 for character in path)
        ):
            raise TunnelBoardError(
                f"{label}.path must be an absolute path without a query or fragment"
            )
    action = require_string(item.get("action"), f"{label}.action").lower()
    if action not in SERVICE_ACTIONS or (action == "open" and protocol not in {"http", "https"}):
        raise TunnelBoardError(f"{label}.action is invalid for {protocol}")
    interval = item.get("probe_interval_seconds")
    if interval is not None and (
        not isinstance(interval, int)
        or isinstance(interval, bool)
        or interval not in SERVICE_PROBE_INTERVALS
    ):
        raise TunnelBoardError(
            f"{label}.probe_interval_seconds must be null, 60, 300, 900, or 1800"
        )
    routing_pending = item.get("routing_pending", False)
    if not isinstance(routing_pending, bool):
        raise TunnelBoardError(f"{label}.routing_pending must be true or false")
    return FavoriteService(
        identifier, name, protocol, host, port, path, action, interval, routing_pending
    )


def service_route_is_covered(
    host: str,
    domains: Sequence[str],
    subnets: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return any(
            host.endswith(f".{pattern[2:]}")
            if pattern.startswith("*.")
            else host == pattern
            for pattern in domains
        )
    return any(address.version == subnet.version and address in subnet for subnet in subnets)


def validate_route_network(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network, raw: str, label: str
) -> None:
    """Refuse a route that parses but cannot work through a tunnel."""
    if "%" in raw:
        raise TunnelBoardError(f"{label} must not carry an IPv6 zone id: {raw!r}")
    if network.prefixlen == 0:
        raise TunnelBoardError(f"{label} must not route every address: {raw!r}")
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(
        ipaddress.ip_network("::ffff:0:0/96")
    ):
        raise TunnelBoardError(f"{label} is an IPv4-mapped address; use its IPv4 form: {raw!r}")
    for kind in ("loopback", "multicast", "link_local", "unspecified"):
        if getattr(network.network_address, f"is_{kind}") and getattr(
            network.broadcast_address, f"is_{kind}"
        ):
            raise TunnelBoardError(
                f"{label} is a {kind.replace('_', '-')} range that cannot be routed: {raw!r}"
            )
    for reserved in FAKEIP_RANGES:
        if network.version == reserved.version and network.overlaps(reserved):
            raise TunnelBoardError(
                f"{label} overlaps the range sing-box uses for FakeIP ({reserved}): {raw!r}"
            )


def validate_routes_outside_tun(
    clients: Sequence["Client"], tun_address: ipaddress.IPv4Interface
) -> None:
    """A route into the TUN interface's own network would loop back into it."""
    for client in clients:
        for subnet in client.subnets:
            if subnet.version == 4 and subnet.overlaps(tun_address.network):
                raise TunnelBoardError(
                    f"client {client.name} routes {subnet}, which overlaps "
                    f"sing_box.tun_address {tun_address.network}"
                )


def normalized_domain_pattern(value: Any, label: str) -> str:
    pattern = _ascii_domain(require_string(value, label).strip().lower()).rstrip(".")
    wildcard = pattern.startswith("*.")
    domain = normalized_domain(pattern[2:] if wildcard else pattern, label)
    return f"*.{domain}" if wildcard else domain


def domain_patterns_overlap(first: str, second: str) -> bool:
    first_wildcard = first.startswith("*.")
    second_wildcard = second.startswith("*.")
    first_domain = first[2:] if first_wildcard else first
    second_domain = second[2:] if second_wildcard else second
    if not first_wildcard and not second_wildcard:
        return first_domain == second_domain
    if first_wildcard and second_wildcard:
        return (
            first_domain == second_domain
            or first_domain.endswith(f".{second_domain}")
            or second_domain.endswith(f".{first_domain}")
        )
    wildcard_domain = first_domain if first_wildcard else second_domain
    exact_domain = second_domain if first_wildcard else first_domain
    return exact_domain.endswith(f".{wildcard_domain}")


def validate_relative_path(value: Any, label: str) -> str:
    raw = require_string(value, label)
    if "\\" in raw:
        raise TunnelBoardError(f"{label} must use portable forward slashes")
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts or path.name in {"", ".", ".."}:
        raise TunnelBoardError(f"{label} must be a safe path relative to its client directory")
    return path.as_posix()


def parse_public_dns(value: Any) -> str:
    url = require_string(value, "sing_box.public_dns")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise TunnelBoardError("sing_box.public_dns must be an HTTPS URL without credentials")
    if parsed.query or parsed.fragment:
        raise TunnelBoardError("sing_box.public_dns must not contain a query or fragment")
    try:
        parsed.port
    except ValueError as error:
        raise TunnelBoardError("sing_box.public_dns has an invalid port") from error
    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError as error:
        # The public resolver is what resolves names; naming it by hostname would
        # need another resolver just to find it.
        raise TunnelBoardError(
            "sing_box.public_dns must name its server by IP address, for example "
            "https://1.1.1.1/dns-query"
        ) from error
    return url


def parse_host_port(value: Any, label: str) -> str:
    raw = require_string(value, label)
    host, separator, port_text = raw.rpartition(":")
    if not separator or host not in {"127.0.0.1", "localhost"}:
        raise TunnelBoardError(f"{label} must bind to 127.0.0.1 or localhost")
    # int() would also accept " 9090", "+90" and "9_090".
    if not (port_text.isascii() and port_text.isdigit()):
        raise TunnelBoardError(f"{label} has an invalid port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise TunnelBoardError(f"{label} port must be between 1 and 65535")
    return raw


def ensure_local_config(
    config_path: Path,
    template_path: Path | None = None,
) -> bool:
    """Create the default local configuration without replacing existing state."""
    target = config_path.resolve()
    if target.is_file():
        return False
    if template_path is None:
        if target != DEFAULT_CONFIG.resolve():
            return False
        template = DEFAULT_CONFIG_TEMPLATE.resolve()
    else:
        template = template_path.resolve()
    try:
        content = template.read_text(encoding="utf-8")
        document = json.loads(content)
    except FileNotFoundError as error:
        raise TunnelBoardError(f"configuration template not found: {template}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError(
            f"invalid JSON in configuration template {template}: {error}"
        ) from error
    if not isinstance(document, dict):
        raise TunnelBoardError("configuration template must be a JSON object")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            if not content.endswith("\n"):
                stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(target, 0o600)
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return True



# Parsed settings by (resolved path, content digest). Settings are immutable and
# parsing depends only on the file's content, while one status poll used to load
# and fully validate the same unchanged file many times.
_SETTINGS_CACHE: dict[tuple[str, str], Settings] = {}
_SETTINGS_CACHE_LIMIT = 8
_SETTINGS_CACHE_LOCK = threading.Lock()
# Serialises replacing the generated tree with the writers that update one
# client's files inside it, so neither writes into a tree being swapped out.
GENERATED_TREE_LOCK = threading.RLock()


def load_settings(config_path: Path) -> Settings:
    ensure_local_config(config_path)
    source = config_path.resolve()
    try:
        content = source.read_bytes()
    except FileNotFoundError as error:
        raise TunnelBoardError(f"configuration file not found: {source}") from error
    key = (str(source), hashlib.sha256(content).hexdigest())
    with _SETTINGS_CACHE_LOCK:
        cached = _SETTINGS_CACHE.get(key)
    if cached is not None:
        return cached
    settings = _parse_settings(source, content)
    with _SETTINGS_CACHE_LOCK:
        if len(_SETTINGS_CACHE) >= _SETTINGS_CACHE_LIMIT:
            _SETTINGS_CACHE.pop(next(iter(_SETTINGS_CACHE)))
        _SETTINGS_CACHE[key] = settings
    return settings


def _parse_settings(source: Path, content: bytes) -> Settings:
    try:
        data = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError(f"invalid JSON in {source}: {error}") from error

    root = require_object(data, "configuration")
    sing_box = require_object(root.get("sing_box"), "sing_box")
    # The sing-box release is the one pinned by this application, never a setting:
    # a `version` key left by an earlier release is ignored, whatever it names.
    try:
        tun_address = ipaddress.ip_interface(
            require_string(sing_box.get("tun_address"), "sing_box.tun_address")
        )
    except ValueError as error:
        raise TunnelBoardError(f"invalid sing_box.tun_address: {error}") from error
    try:
        tun_dns_address = ipaddress.ip_address(int(tun_address.ip) + 1)
    except ValueError as error:
        raise TunnelBoardError(
            "sing_box.tun_address must leave one address for the TUN DNS endpoint"
        ) from error
    if tun_dns_address not in tun_address.network:
        raise TunnelBoardError(
            "sing_box.tun_address must leave one address for the TUN DNS endpoint"
        )
    tun_mtu = sing_box.get("tun_mtu", 1500)
    if not isinstance(tun_mtu, int) or not 576 <= tun_mtu <= 9000:
        raise TunnelBoardError("sing_box.tun_mtu must be an integer between 576 and 9000")
    public_dns = parse_public_dns(sing_box.get("public_dns"))
    clash_api = parse_host_port(sing_box.get("clash_api"), "sing_box.clash_api")
    block_quic = sing_box.get("block_quic", True)
    if not isinstance(block_quic, bool):
        raise TunnelBoardError("sing_box.block_quic must be true or false")
    vpn_name_lookup = sing_box.get("vpn_name_lookup", True)
    if not isinstance(vpn_name_lookup, bool):
        raise TunnelBoardError("sing_box.vpn_name_lookup must be true or false")
    transport_endpoint_exclusion = sing_box.get("transport_endpoint_exclusion")
    if transport_endpoint_exclusion is not None and not isinstance(
        transport_endpoint_exclusion, bool
    ):
        raise TunnelBoardError(
            "sing_box.transport_endpoint_exclusion must be true, false, or omitted"
        )

    container_runtime = root.get("container_runtime", "auto")
    if container_runtime not in {"auto", "docker", "podman"}:
        raise TunnelBoardError("container_runtime must be auto, docker, or podman")

    install_value = sing_box.get("install_path")
    install_path = (
        Path(require_string(install_value, "sing_box.install_path")).expanduser()
        if install_value is not None
        else default_install_path(source.parent)
    )
    if not install_path.is_absolute():
        raise TunnelBoardError("sing_box.install_path must be absolute when provided")

    clients = parse_clients(require_list(root.get("clients"), "clients"))
    validate_reserved_ports(clients, clash_api)
    validate_routes_outside_tun(clients, tun_address)
    unavailable_page = (
        parse_unavailable_page(sing_box["unavailable_page"], clash_api, clients)
        if "unavailable_page" in sing_box
        else default_unavailable_page(clash_api, clients)
    )
    return Settings(
        source=source,
        sing_box_version=SUPPORTED_SING_BOX_VERSION,
        tun_address=tun_address,
        tun_mtu=tun_mtu,
        public_dns=public_dns,
        clash_api=clash_api,
        block_quic=block_quic,
        container_runtime=container_runtime,
        install_path=install_path,
        clients=clients,
        transport_endpoint_exclusion=transport_endpoint_exclusion,
        vpn_name_lookup=vpn_name_lookup,
        unavailable_page=unavailable_page,
        source_sha256=hashlib.sha256(content).hexdigest(),
    )


DEFAULT_UNAVAILABLE_PAGE = "127.0.0.1:9091"
UNAVAILABLE_PAGE_OUTBOUND = "tunnelboard-unavailable"


def default_unavailable_page(clash_api: str, clients: Sequence["Client"]) -> str:
    """The page address used when the operator did not choose one.

    The default port is 9091; a configuration that never named the page must keep
    loading when that port is already its clash_api, a SOCKS5 port or a sign-in
    callback port, so the next free port is used instead (owner decision D5).
    """
    taken = {int(clash_api.rsplit(":", 1)[1])}
    for client in clients:
        taken.add(client.socks_port)
        taken.update(driver_callback_ports(client))
    host, port_text = DEFAULT_UNAVAILABLE_PAGE.rsplit(":", 1)
    port = int(port_text)
    while port in taken:
        port += 1
    return f"{host}:{port}"


def reserved_host_ports(clients: Sequence["Client"], clash_api: str | None = None) -> set[int]:
    """Loopback ports a connection's SOCKS5 endpoint must never take."""
    reserved = {ENTRA_REDIRECT_PORT, DEFAULT_FORTINET_SAML_PORT}
    for client in clients:
        reserved.update(driver_callback_ports(client))
    if clash_api is not None:
        reserved.add(int(clash_api.rsplit(":", 1)[1]))
    return reserved


def validate_reserved_ports(clients: Sequence["Client"], clash_api: str) -> None:
    """Refuse a SOCKS5 port that another listener needs on the same loopback.

    A connection's SOCKS5 port is 1080 plus its index, so index 943 lands on the
    Entra redirect port and index 6940 on Fortinet's default SAML port; the
    second container to publish the port would fail at start with a runtime
    error that names neither connection.
    """
    clash_port = int(clash_api.rsplit(":", 1)[1])
    owners: dict[int, str] = {}
    for client in clients:
        for port in driver_callback_ports(client):
            owners.setdefault(port, client.name)
            if port == clash_port:
                raise TunnelBoardError(
                    f"sign-in callback port {port} of client {client.name} is the clash_api port"
                )
    for client in clients:
        if client.socks_port == clash_port:
            raise TunnelBoardError(
                f"SOCKS5 port {client.socks_port} of client {client.name} is the "
                "clash_api port; choose another index"
            )
        if client.socks_port in owners:
            raise TunnelBoardError(
                f"SOCKS5 port {client.socks_port} of client {client.name} is the sign-in "
                f"callback port of client {owners[client.socks_port]}; choose another index"
            )


def parse_unavailable_page(
    value: Any, clash_api: str, clients: Sequence["Client"]
) -> str:
    """The page listener must be a literal loopback address on a port of its own."""
    raw = parse_host_port(value, "sing_box.unavailable_page")
    host, port_text = raw.rsplit(":", 1)
    if host != "127.0.0.1":
        raise TunnelBoardError("sing_box.unavailable_page must bind to 127.0.0.1")
    port = int(port_text)
    if port == int(clash_api.rsplit(":", 1)[1]):
        raise TunnelBoardError("sing_box.unavailable_page must not use the clash_api port")
    if any(client.socks_port == port for client in clients):
        raise TunnelBoardError("sing_box.unavailable_page must not use a connection SOCKS5 port")
    if any(port in driver_callback_ports(client) for client in clients):
        raise TunnelBoardError(
            "sing_box.unavailable_page must not use a sign-in callback port"
        )
    return raw


def parse_clients(items: list[Any]) -> tuple[Client, ...]:
    clients: list[Client] = []
    names: set[str] = set()
    indices: set[int] = set()
    ports: set[int] = set()
    service_ids: set[str] = set()
    credential_references: set[str] = set()
    group_names: dict[str, str] = {}

    for position, raw_item in enumerate(items):
        label = f"clients[{position}]"
        item = require_object(raw_item, label)
        credential_ref = item.get("credential_ref")
        if credential_ref is not None:
            if not isinstance(credential_ref, str) or REFERENCE_RE.fullmatch(credential_ref) is None:
                raise TunnelBoardError(f"{label}.credential_ref is not a valid opaque reference")
            if credential_ref in credential_references:
                raise TunnelBoardError(f"duplicate credential_ref in {label}")
            credential_references.add(credential_ref)
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise TunnelBoardError(f"{label}.enabled must be true or false")
        if not enabled:
            continue
        name = require_string(item.get("name"), f"{label}.name")
        if not CLIENT_NAME_RE.fullmatch(name):
            raise TunnelBoardError(
                f"{label}.name must start with a lowercase letter and contain only "
                "lowercase letters, digits, and hyphens"
            )
        if name in names:
            raise TunnelBoardError(f"duplicate client name: {name}")
        names.add(name)

        favorite = item.get("favorite", False)
        if not isinstance(favorite, bool):
            raise TunnelBoardError(f"{label}.favorite must be true or false")
        raw_group = item.get("group")
        group = normalize_group_name(raw_group, f"{label}.group") if raw_group is not None else None
        if group is not None:
            folded_group = group.casefold()
            existing_group = group_names.get(folded_group)
            if existing_group is not None and existing_group != group:
                raise TunnelBoardError(
                    f"group names differ only by case: {existing_group!r} and {group!r}"
                )
            group_names[folded_group] = group

        validate_resource_setup(item.get("resource_setup"), label)

        index = item.get("index")
        if not isinstance(index, int) or isinstance(index, bool) or not 1 <= index <= 64000:
            raise TunnelBoardError(f"{label}.index must be an integer between 1 and 64000")
        if index in indices:
            raise TunnelBoardError(f"duplicate client index: {index}")
        indices.add(index)
        socks_port = 1080 + index
        if socks_port > 65535 or socks_port in ports:
            raise TunnelBoardError(f"invalid or duplicate SOCKS port derived for client {name}")
        ports.add(socks_port)

        if "type" in item:
            # Refused rather than mapped. Silently reading it would resolve an old
            # value to whatever this build's default happens to be, which is right
            # by accident at best.
            raise TunnelBoardError(
                f"{label}.type is no longer supported; use driver, one of: "
                + ", ".join(sorted(SUPPORTED_DRIVERS))
            )
        driver_kind = resolve_driver_kind(
            require_string(item.get("driver", DEFAULT_DRIVER), f"{label}.driver")
        )
        descriptor = driver_for(driver_kind)
        authentication = parse_authentication(
            item.get("authentication"), driver_kind, f"{label}.authentication"
        )

        config_value = item.get("config")
        config: str | None = None
        if descriptor.needs_profile:
            config = validate_relative_path(config_value, f"{label}.config")
            if "/" in config:
                # The driver opens the profile by its plain name in the mounted
                # bundle; a nested profile would be copied but never found.
                raise TunnelBoardError(
                    f"{label}.config must be a file directly in the client directory"
                )
            expected_suffix = descriptor.profile_suffix
            if PurePosixPath(config).suffix.lower() != expected_suffix:
                raise TunnelBoardError(
                    f"{label}.config must point to a {expected_suffix} file for "
                    f"{driver_kind}"
                )
        elif config_value is not None:
            raise TunnelBoardError(
                f"{label}.config is set, but {driver_kind} is configured by fields "
                "rather than an imported profile"
            )

        driver_options = require_object(
            item.get("driver_config", {}), f"{label}.driver_config"
        )
        for required in descriptor.required_options:
            if not str(driver_options.get(required, "")).strip():
                raise TunnelBoardError(
                    f"{label}.driver_config.{required} is required by {driver_kind}"
                )
        gateway_host: str | None = None
        if descriptor.endpoint_option:
            gateway_host = configured_endpoint(descriptor, driver_options)[0]
        if driver_kind == "fortinet":
            trusted_certificate = driver_options.get("trusted_cert")
            if trusted_certificate is not None and (
                not isinstance(trusted_certificate, str)
                or CERTIFICATE_SHA256_RE.fullmatch(trusted_certificate) is None
            ):
                raise TunnelBoardError(
                    f"{label}.driver_config.trusted_cert must be a lowercase "
                    "SHA-256 digest with exactly 64 hexadecimal characters"
                )
            reconnect_interval = driver_options.get(
                "persistent_interval", DEFAULT_FORTINET_RECONNECT_INTERVAL
            )
            if (
                not isinstance(reconnect_interval, int)
                or isinstance(reconnect_interval, bool)
                or reconnect_interval < 0
                or reconnect_interval > MAX_FORTINET_RECONNECT_INTERVAL
            ):
                raise TunnelBoardError(
                    f"{label}.driver_config.persistent_interval must be a whole "
                    f"number between 0 and {MAX_FORTINET_RECONNECT_INTERVAL}"
                )
            if authentication is AuthMethod.SAML:
                sso_port = driver_options.get(
                    "sso_port", DEFAULT_FORTINET_SAML_PORT
                )
                if (
                    not isinstance(sso_port, int)
                    or isinstance(sso_port, bool)
                    or not 1 <= sso_port <= 65535
                ):
                    raise TunnelBoardError(
                        f"{label}.driver_config.sso_port must be a port between 1 and "
                        "65535 for Fortinet SAML"
                    )
                driver_options = dict(driver_options)
                driver_options.setdefault("sso_port", DEFAULT_FORTINET_SAML_PORT)

        for legacy_key in ("domains", "subnets", "aliases"):
            if legacy_key in item:
                raise TunnelBoardError(
                    f"{label}.{legacy_key} is no longer supported; use {label}.routes"
                )
        route_items = require_list(item.get("routes", []), f"{label}.routes")
        configured_routes: list[ConfiguredRoute] = []
        parsed_domains: list[str] = []
        subnets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        aliases: list[LocalAlias] = []
        alias_names: set[str] = set()
        alias_addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
        for offset, raw_route in enumerate(route_items):
            route_label = f"{label}.routes[{offset}]"
            route = require_object(raw_route, route_label)
            unsupported = set(route) - {"type", "value", "alias", "origin"}
            if unsupported:
                raise TunnelBoardError(
                    f"{route_label} contains unsupported fields: "
                    + ", ".join(sorted(unsupported))
                )
            route_type = require_string(route.get("type"), f"{route_label}.type")
            route_value = require_string(route.get("value"), f"{route_label}.value")
            alias_value = route.get("alias")
            origin_value = route.get("origin")
            if "origin" in route and not (
                route_type == "network"
                or (route_type == "domain" and route_value.startswith("*."))
            ):
                raise TunnelBoardError(
                    f"{route_label}.origin is supported only for network routes and "
                    "wildcard domain routes"
                )
            if "origin" in route and origin_value != ROUTE_ORIGIN_VPN:
                raise TunnelBoardError(f"{route_label}.origin must be {ROUTE_ORIGIN_VPN}")
            if route_type == "domain":
                if alias_value is not None:
                    raise TunnelBoardError(f"{route_label}.alias is supported only for IP routes")
                value = normalized_domain_pattern(route_value, f"{route_label}.value")
                parsed_domains.append(value)
                configured_routes.append(
                    ConfiguredRoute("domain", value, None, origin_value)
                )
                continue
            if route_type == "ip":
                try:
                    raw_address = route_value.strip()
                    if "/" in raw_address:
                        network = ipaddress.ip_network(raw_address, strict=True)
                        if network.prefixlen != network.max_prefixlen:
                            raise ValueError("an IP route must identify exactly one address")
                        address = network.network_address
                    else:
                        address = ipaddress.ip_address(raw_address)
                except ValueError as error:
                    raise TunnelBoardError(f"invalid {route_label}.value: {error}") from error
                validate_route_network(
                    ipaddress.ip_network(address), raw_address, f"{route_label}.value"
                )
                alias_name = (
                    normalized_domain(alias_value, f"{route_label}.alias")
                    if alias_value is not None
                    else None
                )
                subnet = ipaddress.ip_network(address)
                if alias_name:
                    if alias_name in alias_names:
                        raise TunnelBoardError(
                            f"{label}.routes contains duplicate alias {alias_name}"
                        )
                    if address in alias_addresses:
                        raise TunnelBoardError(
                            f"{label}.routes contains more than one alias for {address}"
                        )
                    alias_names.add(alias_name)
                    alias_addresses.add(address)
                    aliases.append(LocalAlias(alias_name, address))
                subnets.append(subnet)
                configured_routes.append(ConfiguredRoute("ip", str(address), alias_name))
                continue
            if route_type != "network":
                raise TunnelBoardError(f"{route_label}.type must be domain, ip, or network")
            if alias_value is not None:
                raise TunnelBoardError(f"{route_label}.alias is supported only for IP routes")
            try:
                subnet = ipaddress.ip_network(route_value.strip(), strict=True)
            except ValueError as error:
                raise TunnelBoardError(f"invalid {route_label}.value: {error}") from error
            validate_route_network(subnet, route_value.strip(), f"{route_label}.value")
            subnets.append(subnet)
            configured_routes.append(
                ConfiguredRoute("network", str(subnet), None, origin_value)
            )

        if gateway_host is not None and is_ip_address(gateway_host):
            gateway_address = ipaddress.ip_address(gateway_host)
            if any(gateway_address in subnet for subnet in subnets):
                # The tunnel's own traffic to its gateway would be routed into
                # the tunnel.
                raise TunnelBoardError(
                    f"{label}.routes must not include the connection's own gateway "
                    f"{gateway_host}"
                )
        domains = tuple(parsed_domains)
        if len(domains) != len(set(domains)):
            raise TunnelBoardError(f"{label}.domains contains duplicates")
        # The same domain on two clients is refused by validate_domain_overlap.

        dns_value = item.get("internal_dns")
        internal_dns: str | None = None
        if dns_value is not None:
            try:
                internal_dns = str(ipaddress.ip_address(require_string(dns_value, f"{label}.internal_dns")))
            except ValueError as error:
                raise TunnelBoardError(f"invalid {label}.internal_dns: {error}") from error

        if len(subnets) != len(set(subnets)):
            raise TunnelBoardError(f"{label}.routes contains duplicate IP destinations")
        for alias_entry in aliases:
            if ipaddress.ip_network(alias_entry.address) not in subnets:
                raise TunnelBoardError(
                    f"alias {alias_entry.name} must have an exact IP route in {label}.routes"
                )

        database_items = require_list(item.get("databases", []), f"{label}.databases")
        databases: list[DatabaseTarget] = []
        database_names: set[str] = set()
        for offset, raw_database in enumerate(database_items):
            database_label = f"{label}.databases[{offset}]"
            database = require_object(raw_database, database_label)
            database_name = require_string(database.get("name"), f"{database_label}.name")
            if not CLIENT_NAME_RE.fullmatch(database_name) or database_name in database_names:
                raise TunnelBoardError(f"{database_label}.name is invalid or duplicated")
            database_names.add(database_name)
            kind = require_string(database.get("type"), f"{database_label}.type")
            host = require_string(database.get("host"), f"{database_label}.host")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                normalized_domain(host, f"{database_label}.host")
                host = host.lower().rstrip(".")
            port = database.get("port")
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise TunnelBoardError(f"{database_label}.port must be between 1 and 65535")
            databases.append(DatabaseTarget(database_name, kind, host, port))

        test_hosts = tuple(
            normalized_domain(value, f"{label}.test_hosts[{offset}]")
            for offset, value in enumerate(
                require_list(item.get("test_hosts", []), f"{label}.test_hosts")
            )
        )
        if len(test_hosts) != len(set(test_hosts)):
            raise TunnelBoardError(f"{label}.test_hosts contains duplicates")

        service_items = require_list(item.get("services", []), f"{label}.services")
        services: list[FavoriteService] = []
        service_names: set[str] = set()
        for offset, raw_service in enumerate(service_items):
            service_label = f"{label}.services[{offset}]"
            service = parse_favorite_service(raw_service, service_label)
            folded_name = service.name.casefold()
            if folded_name in service_names:
                raise TunnelBoardError(f"{label}.services contains duplicate service names")
            if service.id in service_ids:
                raise TunnelBoardError(f"service identifier {service.id} is duplicated")
            covered = service_route_is_covered(service.host, domains, subnets)
            if not covered and not service.routing_pending:
                raise TunnelBoardError(
                    f"{service_label}.routing_pending must be true when its host is not routed"
                )
            service_names.add(folded_name)
            service_ids.add(service.id)
            services.append(service)

        for database in databases:
            if not is_ip_address(database.host):
                continue
            address = ipaddress.ip_address(database.host)
            if not any(address in subnet for subnet in subnets if subnet.version == address.version):
                raise TunnelBoardError(
                    f"{label}.databases host {database.host} is not covered by this client's subnets"
                )

        clients.append(
            Client(
                name=name,
                index=index,
                driver=driver_kind,
                config=config,
                authentication=authentication,
                driver_options=driver_options,
                domains=domains,
                internal_dns=internal_dns,
                subnets=tuple(subnets),
                aliases=tuple(aliases),
                routes=tuple(configured_routes),
                test_hosts=test_hosts,
                databases=tuple(databases),
                services=tuple(services),
                credential_ref=credential_ref,
                favorite=favorite,
                group=group,
            )
        )

    validate_domain_overlap(clients)
    validate_alias_overlap(clients)
    validate_cidr_overlap(clients)
    return tuple(sorted(clients, key=lambda client: client.index))


def normalize_group_name(value: object, label: str = "group") -> str:
    if not isinstance(value, str):
        raise TunnelBoardError(f"{label} must be a string")
    normalized = unicodedata.normalize("NFC", value.strip())
    if not normalized:
        raise TunnelBoardError(f"{label} must not be empty")
    if len(normalized) > 64:
        raise TunnelBoardError(f"{label} must contain at most 64 characters")
    if "/" in normalized or "\\" in normalized:
        raise TunnelBoardError(f"{label} must not contain path separators")
    if any(unicodedata.category(character) == "Cc" for character in normalized):
        raise TunnelBoardError(f"{label} must not contain control characters")
    return normalized


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_resource_setup(value: object, label: str) -> None:
    """Validate durable first-resource metadata without treating it as a wizard cursor."""
    if value is None:
        return
    setup = require_object(value, f"{label}.resource_setup")
    if set(setup) != {"destination"}:
        raise TunnelBoardError(f"{label}.resource_setup must contain only destination")
    destination = require_object(
        setup.get("destination"), f"{label}.resource_setup.destination"
    )
    expected = {"input_kind", "host", "port", "scheme", "display_target"}
    if set(destination) != expected:
        raise TunnelBoardError(f"{label}.resource_setup.destination fields are invalid")
    kind = destination.get("input_kind")
    if kind not in {"domain", "ip", "url"}:
        raise TunnelBoardError(f"{label}.resource_setup.destination.input_kind is invalid")
    host = require_string(
        destination.get("host"), f"{label}.resource_setup.destination.host"
    )
    try:
        normalized_host = str(ipaddress.ip_address(host))
    except ValueError:
        normalized_host = normalized_domain(
            host, f"{label}.resource_setup.destination.host"
        )
    if normalized_host != host:
        raise TunnelBoardError(
            f"{label}.resource_setup.destination.host must be normalized"
        )
    if kind == "ip" and not is_ip_address(host):
        raise TunnelBoardError(
            f"{label}.resource_setup.destination.host must be an IP address"
        )
    if kind == "domain" and is_ip_address(host):
        raise TunnelBoardError(
            f"{label}.resource_setup.destination.host must be a domain"
        )
    port = destination.get("port")
    if port is not None and (
        not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65_535
    ):
        raise TunnelBoardError(
            f"{label}.resource_setup.destination.port must be null or between 1 and 65535"
        )
    scheme = destination.get("scheme")
    if (kind == "url" and scheme not in {"http", "https"}) or (
        kind != "url" and scheme is not None
    ):
        raise TunnelBoardError(f"{label}.resource_setup.destination.scheme is invalid")
    display = require_string(
        destination.get("display_target"),
        f"{label}.resource_setup.destination.display_target",
    )
    if len(display.encode("utf-8")) > 2_048 or any(
        ord(character) < 32 or ord(character) == 127 for character in display
    ):
        raise TunnelBoardError(
            f"{label}.resource_setup.destination.display_target is invalid"
        )


def _domain_base(pattern: str) -> str:
    return pattern[2:] if pattern.startswith("*.") else pattern


def _ancestors_or_self(domain: str) -> Iterator[str]:
    """The domain and every parent domain, from longest to shortest."""
    labels = domain.split(".")
    for offset in range(len(labels)):
        yield ".".join(labels[offset:])


def _first_overlap(
    entries: Sequence[tuple[str, str]],
    candidates: Sequence[tuple[str, str]],
    overlaps: Callable[[str, str], bool],
    *,
    same_list: bool,
    distinct_owners: bool = True,
) -> tuple[int, int] | None:
    """The first conflicting pair, in the order a nested loop would find it.

    Two patterns can overlap only when one base domain is the other or a parent
    of it, so each entry is compared only with candidates filed under its own
    base or a parent of it, instead of with every candidate.
    """
    by_base: dict[str, list[int]] = {}
    for index, (_owner, pattern) in enumerate(candidates):
        by_base.setdefault(_domain_base(pattern), []).append(index)
    first: tuple[int, int] | None = None

    def consider(left: int, right: int) -> None:
        nonlocal first
        pair = (min(left, right), max(left, right)) if same_list else (left, right)
        if first is None or pair < first:
            first = pair

    for index, (owner, pattern) in enumerate(entries):
        for base in _ancestors_or_self(_domain_base(pattern)):
            for other in by_base.get(base, ()):
                if same_list and other == index:
                    continue
                other_owner, other_pattern = candidates[other]
                if distinct_owners and other_owner == owner:
                    continue
                if overlaps(pattern, other_pattern):
                    consider(index, other)
    return first


def validate_domain_overlap(clients: Sequence[Client]) -> None:
    entries = [
        (client.name, domain)
        for client in clients
        for domain in client_routing_domains(client)
    ]
    found = _first_overlap(entries, entries, domain_patterns_overlap, same_list=True)
    if found is not None:
        (left_name, left), (right_name, right) = entries[found[0]], entries[found[1]]
        raise TunnelBoardError(
            f"ambiguous domain overlap: {left_name} {left} conflicts with "
            f"{right_name} {right}"
        )


def _aliases_overlap(first: str, second: str) -> bool:
    return first == second or first.endswith(f".{second}") or second.endswith(f".{first}")


def validate_alias_overlap(clients: Sequence[Client]) -> None:
    routed_domains = [
        (client.name, domain)
        for client in clients
        for domain in client_routing_domains(client)
    ]
    aliases = [
        (client.name, alias.name)
        for client in clients
        for alias in client.aliases
    ]
    # An alias conflicts with a routed domain of its parent, and with a routed
    # domain under it; the second is found from the domain's side.
    first: tuple[int, int] | None = None
    forward = _first_overlap(
        aliases,
        routed_domains,
        domain_patterns_overlap,
        same_list=False,
        distinct_owners=False,
    )
    if forward is not None:
        first = forward
    backward = _first_overlap(
        routed_domains,
        aliases,
        lambda domain, alias: domain_patterns_overlap(alias, domain),
        same_list=False,
        distinct_owners=False,
    )
    if backward is not None:
        pair = (backward[1], backward[0])
        if first is None or pair < first:
            first = pair
    if first is not None:
        (alias_owner, alias_name), (domain_owner, domain) = (
            aliases[first[0]],
            routed_domains[first[1]],
        )
        raise TunnelBoardError(
            f"local alias overlap: {alias_owner} {alias_name} conflicts with "
            f"{domain_owner} {domain}"
        )
    found = _first_overlap(
        aliases, aliases, _aliases_overlap, same_list=True, distinct_owners=False
    )
    if found is not None:
        (left_owner, left), (right_owner, right) = aliases[found[0]], aliases[found[1]]
        raise TunnelBoardError(
            f"local alias overlap: {left_owner} {left} conflicts with "
            f"{right_owner} {right}"
        )


def validate_cidr_overlap(clients: Sequence[Client]) -> None:
    """Reject networks of different clients that overlap.

    Two networks overlap only when one contains the other, so after sorting by
    first address (larger networks first) each network is compared only with the
    networks that still contain it, instead of with every other network.
    """
    entries = [
        (client.name, subnet)
        for client in clients
        for subnet in client.subnets
    ]
    order = sorted(
        range(len(entries)),
        key=lambda index: (
            entries[index][1].version,
            int(entries[index][1].network_address),
            entries[index][1].prefixlen,
        ),
    )
    first: tuple[int, int] | None = None
    open_networks: list[int] = []
    for index in order:
        name, network = entries[index]
        while open_networks:
            outer = entries[open_networks[-1]][1]
            if outer.version == network.version and int(network.network_address) <= int(
                outer.broadcast_address
            ):
                break
            open_networks.pop()
        for other in open_networks:
            if entries[other][0] != name:
                pair = (min(index, other), max(index, other))
                if first is None or pair < first:
                    first = pair
        open_networks.append(index)
    if first is not None:
        (left_name, left), (right_name, right) = entries[first[0]], entries[first[1]]
        raise TunnelBoardError(
            f"ambiguous CIDR overlap: {left_name} {left} overlaps "
            f"{right_name} {right}"
        )


def json_fragment(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=False)


def client_routing_domains(client: Client) -> tuple[str, ...]:
    domains = set(client.domains) | set(client.test_hosts)
    for database in client.databases:
        try:
            ipaddress.ip_address(database.host)
        except ValueError:
            domains.add(database.host)
    for service in client.services:
        if is_ip_address(service.host):
            continue
        if service_route_is_covered(service.host, client.domains, client.subnets):
            domains.add(service.host)
    return tuple(sorted(domains))


def routed_domain_patterns(settings: Settings) -> tuple[str, ...]:
    """Every exact or wildcard name routed through some client's VPN."""
    return tuple(
        pattern
        for client in settings.clients
        for pattern in client_routing_domains(client)
    )


def domain_is_routed(domain: str, patterns: Sequence[str]) -> bool:
    """Whether a name falls inside one of the routed domain patterns."""
    return any(
        domain.endswith(f".{pattern[2:]}")
        if pattern.startswith("*.")
        else domain == pattern
        for pattern in patterns
    )


def bootstrap_domains(settings: Settings) -> tuple[str, ...]:
    """Return routed public names that must remain reachable before a tunnel is up.

    A gateway or browser identity endpoint can be covered by one of the operator's
    wildcard routes. Sending that name to the tunnel's own closed SOCKS endpoint
    would make authentication impossible, so captured endpoint names take the
    public DNS and direct route before per-client ownership rules are considered.
    """
    route_patterns = routed_domain_patterns(settings)

    def is_captured(domain: str) -> bool:
        return domain_is_routed(domain, route_patterns)

    found: list[str] = []
    for client in settings.clients:
        descriptor = client.descriptor
        if descriptor.needs_profile and client.config:
            profile = (
                settings.source.parent
                / "clients"
                / client.name
                / client.config
            )
            # A direct unit caller can construct Settings without its local bundle.
            # Full generation validates and copies that bundle separately.
            if not profile.is_file():
                continue
            endpoints = profile_gateways(descriptor, profile)
            hosts = (host for host, _port, _protocol in endpoints)
        else:
            host, _port, _protocol = configured_endpoint(
                descriptor, client.driver_options
            )
            hosts = (host,)
        for host in hosts:
            domain = host.strip().lower().rstrip(".")
            if not domain or not is_captured(domain):
                continue
            try:
                ipaddress.ip_address(domain)
            except ValueError:
                if domain not in found:
                    found.append(domain)
    return tuple(found)


def build_public_dns_server(url: str) -> dict[str, Any]:
    parsed = urlparse(url)
    return {
        "type": "https",
        "tag": "dns-public",
        "server": parsed.hostname,
        "server_port": parsed.port or 443,
        "path": parsed.path or "/dns-query",
    }


FAKEIP_RANGES = (
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("fc00::/18"),
)


# Every DNS server and saved answer of the VPN name lookup carries one of these
# prefixes, which no per-connection tag uses.
VPN_LOOKUP_SERVER_PREFIX = "tunnel-dns-"
VPN_LOOKUP_ANSWER_PREFIX = "vpn-answer-"
PUBLIC_ANSWER_TAG = "public-answer"
# Longer than the agent spends on one exchange, so its verdict always arrives. Only a
# name public DNS does not know waits, and only for a VPN that stopped answering.
VPN_LOOKUP_TIMEOUT = "3s"
VPN_LOOKUP_QUERY_TYPES = ["A", "AAAA", "HTTPS"]
# A route wider than this says nothing about who owns an address inside it.
VPN_LOOKUP_MIN_PREFIX = {4: 8, 6: 16}


def vpn_lookup_networks(client: Client) -> tuple[str, ...]:
    """The networks that prove an address belongs to this connection."""
    return tuple(
        str(subnet)
        for subnet in client.subnets
        if subnet.prefixlen >= VPN_LOOKUP_MIN_PREFIX[subnet.version]
    )


def vpn_name_lookup_dns(
    settings: Settings,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """DNS servers and rules that find which VPN knows a name public DNS does not.

    The names a routed domain already claims never get here. For any other name,
    public DNS is asked first and its answer stands whenever it has one, so no public
    site changes and none waits. Only a missing name is asked of every connection,
    all at once, through the DNS of its own tunnel.

    An answer is used only when it cannot be a coincidence:

    - its address lies inside the networks saved for that same connection, which is
      also what routes the traffic afterwards, whatever the protocol;
    - no other connection answers the same name inside its own networks. Two that do
      leave the name unresolved, because choosing one would be a guess.

    The agent already turned addresses a resolver invents for every name back into
    "no such name". A stopped connection refuses at once and costs nothing.
    """
    owners = [
        (client, networks)
        for client in settings.clients
        if (networks := vpn_lookup_networks(client))
    ]
    if not settings.vpn_name_lookup or not owners:
        return [], []

    def answer(client: Client, **match: Any) -> dict[str, Any]:
        return {"match_response": f"{VPN_LOOKUP_ANSWER_PREFIX}{client.name}", **match}

    def public(**match: Any) -> dict[str, Any]:
        return {"match_response": PUBLIC_ANSWER_TAG, **match}

    def every(*rules: dict[str, Any]) -> dict[str, Any]:
        return {"type": "logical", "mode": "and", "rules": list(rules)}

    def some(*rules: dict[str, Any]) -> dict[str, Any]:
        return {"type": "logical", "mode": "or", "rules": list(rules)}

    servers: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = [
        {
            "query_type": VPN_LOOKUP_QUERY_TYPES,
            "action": "evaluate",
            "server": "dns-public",
            "tag": PUBLIC_ANSWER_TAG,
        }
    ]
    # A zone delegated to internal name servers fails publicly instead of missing,
    # and one that exists publicly only for other records answers without an address.
    missing = some(
        public(response_rcode="NXDOMAIN"),
        public(response_rcode="SERVFAIL"),
        every(
            {"query_type": ["A"], **public(response_rcode="NOERROR")},
            public(ip_accept_any=True, invert=True),
        ),
    )
    for client, _networks in owners:
        server = f"{VPN_LOOKUP_SERVER_PREFIX}{client.name}"
        servers.append(
            {
                "type": "tcp",
                "tag": server,
                "server": client.internal_dns or TUNNEL_DNS_ADDRESS,
                "server_port": TUNNEL_DNS_PORT,
                "detour": client.socks_tag,
            }
        )
        rules.append(
            {
                **every({"query_type": VPN_LOOKUP_QUERY_TYPES}, missing),
                "action": "evaluate",
                "server": server,
                "tag": f"{VPN_LOOKUP_ANSWER_PREFIX}{client.name}",
                "timeout": VPN_LOOKUP_TIMEOUT,
            }
        )
    for client, networks in owners:
        rules.append(
            {
                **every(
                    {"query_type": ["A", "AAAA"], **answer(client, ip_cidr=list(networks))},
                    *(
                        answer(other, ip_cidr=list(claimed), invert=True)
                        for other, claimed in owners
                        if other.name != client.name
                    ),
                ),
                "action": "route",
                "server": f"{VPN_LOOKUP_SERVER_PREFIX}{client.name}",
            }
        )
    # A resolver that is told a name does not exist for one record type may stop
    # asking for the others. Where a VPN knows the name, the types it has no address
    # for are answered as empty rather than with the public "no such name".
    known = [answer(client, response_rcode="NOERROR") for client, _networks in owners]
    rules.append(
        {
            **every({"query_type": ["AAAA", "HTTPS"]}, some(*known)),
            "action": "predefined",
            "rcode": "NOERROR",
        }
    )
    rules.append(
        {
            **every(
                {"query_type": ["A"]},
                some(
                    *(
                        every(rule, answer(client, ip_accept_any=True, invert=True))
                        for rule, (client, _networks) in zip(known, owners, strict=True)
                    )
                ),
            ),
            "action": "predefined",
            "rcode": "NOERROR",
        }
    )
    rules.append(
        {
            "query_type": VPN_LOOKUP_QUERY_TYPES,
            **public(),
            "action": "respond",
        }
    )
    return servers, rules


def early_tcp_route_rules(settings: Settings) -> list[dict[str, Any]]:
    """Route TCP to a client's private networks before sniffing, where no domain competes.

    Sniffing reads the first bytes of a TCP connection, so the TUN stack has to
    complete the handshake before routing. Every routed address then looked open:
    a connection to a stopped VPN was accepted and closed rather than refused.
    sing-box evaluates the rules ahead of the first sniff before the handshake,
    and a SOCKS dial that fails there is answered with a reset, so these rules
    make a refusal from the network, or a stopped VPN, reach the application as one.

    Domains still take precedence over CIDRs wherever a domain can claim the
    address. A FakeIP domain resolves only inside the FakeIP ranges, and a public
    name does not resolve into private space, so the remaining competitor is a
    domain answered by another client's internal DNS: while any client has one, no
    other client gets an early rule. TCP port 53 is sniffed and hijacked first,
    exactly as before, so DNS over TCP keeps its UDP answers. UDP is unchanged.
    """
    internal_dns_domains = {
        client.name
        for client in settings.clients
        if client.internal_dns and client_routing_domains(client)
    }
    early: list[dict[str, Any]] = []
    for client in settings.clients:
        if internal_dns_domains - {client.name}:
            continue
        networks = [
            str(subnet)
            for subnet in client.subnets
            if subnet.is_private
            and not any(
                subnet.version == fakeip.version and subnet.overlaps(fakeip)
                for fakeip in FAKEIP_RANGES
            )
        ]
        if networks:
            early.append(
                {
                    "network": "tcp",
                    "ip_cidr": networks,
                    "action": "route",
                    "outbound": client.tag,
                }
            )
    if not early:
        return []
    return [
        {"network": "tcp", "port": 53, "action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        *early,
    ]


CLASH_API_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
# The generated configuration always carries the Clash API secret. Routing Service
# releases before 22 reject `experimental.clash_api.secret`, but a configuration
# is applied only to a service whose version equals the one this application
# expects (`RoutingServiceClient.available`), so an older service never sees it.


def clash_api_secret_path(settings: Settings) -> Path:
    """Where the generated Clash API secret lives, beside the routing runtime."""
    return settings.source.parent / "data" / "runtime" / "sing-box" / "clash-api-secret"


def _read_clash_api_secret(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return None
    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return None
    return value if CLASH_API_SECRET_RE.fullmatch(value) else None


def clash_api_secret(settings: Settings, *, create: bool = True) -> str | None:
    """The secret every Clash API client must present (owner decision D7).

    Generated once and kept readable only by the operator, so a local process
    cannot move a selector through the controller. Returns None when it does not
    exist yet and ``create`` is false.
    """
    path = clash_api_secret_path(settings)
    existing = _read_clash_api_secret(path)
    if existing is not None or not create:
        return existing
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise TunnelBoardError(f"the Clash API secret path is invalid: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    value = secrets.token_urlsafe(32)
    temporary = path.with_name(f".{path.name}.{os.getpid()}-{secrets.token_hex(4)}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(value + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            os.chmod(temporary, 0o600)
        try:
            # Never replace a secret another process wrote in the meantime.
            os.link(temporary, path)
        except FileExistsError:
            pass
        except OSError:
            if not path.exists():
                os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    stored = _read_clash_api_secret(path)
    if stored is None:
        raise TunnelBoardError(f"the Clash API secret could not be stored: {path}")
    return stored


def clash_api_headers(settings: Settings) -> dict[str, str]:
    """HTTP headers that authenticate a request to the local Clash API."""
    secret = clash_api_secret(settings, create=False)
    return {"Authorization": f"Bearer {secret}"} if secret else {}


def build_sing_box_config(
    settings: Settings,
    *,
    system: str | None = None,
    transport_exclusions: Sequence[str] = (),
) -> dict[str, Any]:
    """Render the sing-box configuration.

    ``transport_exclusions`` are VPN transport endpoint addresses that the TUN must
    not capture. They are validated again here, because this document crosses the
    privilege boundary, and are emitted only when non-empty.
    """
    dns_servers: list[dict[str, Any]] = [build_public_dns_server(settings.public_dns)]
    dns_rules: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = [{"type": "direct", "tag": "direct"}]
    if settings.clients:
        page_host, page_port = settings.unavailable_page.rsplit(":", 1)
        outbounds.append(
            {
                "type": "socks",
                "tag": UNAVAILABLE_PAGE_OUTBOUND,
                "server": page_host,
                "server_port": int(page_port),
                "version": "5",
                "network": "tcp",
            }
        )
    route_rules: list[dict[str, Any]] = early_tcp_route_rules(settings)
    route_rules += [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if settings.block_quic:
        route_rules.append(
            {"network": "udp", "port": 443, "action": "reject", "method": "drop"}
        )

    direct_domains = bootstrap_domains(settings)
    if direct_domains:
        direct_rule = {"domain": list(direct_domains), "action": "route"}
        dns_rules.append({**direct_rule, "server": "dns-public"})
        route_rules.append({**direct_rule, "outbound": "direct"})

    if any(client.aliases for client in settings.clients) or any(
        client_routing_domains(client) and not client.internal_dns
        for client in settings.clients
    ):
        dns_servers.append(
            {
                "type": "fakeip",
                "tag": "dns-vpn-domains",
                "inet4_range": str(FAKEIP_RANGES[0]),
                "inet6_range": str(FAKEIP_RANGES[1]),
            }
        )

    # Domains before CIDRs across every client: a name of one client that resolves
    # into another client's network must still use its own tunnel.
    cidr_rules: list[dict[str, Any]] = []
    for client in settings.clients:
        domains = client_routing_domains(client)
        outbounds.append(
            {
                "type": "socks",
                "tag": client.socks_tag,
                "server": "127.0.0.1",
                "server_port": client.socks_port,
                "version": "5",
                "udp_over_tcp": {"enabled": True, "version": 2},
            }
        )
        # Every rule routes through this selector. The routing service switches it
        # to the unavailable page while the connection is not healthy, live and
        # without a reload, and back to the container the moment it is.
        outbounds.append(
            {
                "type": "selector",
                "tag": client.tag,
                "outbounds": [client.socks_tag, UNAVAILABLE_PAGE_OUTBOUND],
                "default": client.socks_tag,
                "interrupt_exist_connections": True,
            }
        )
        if client.aliases:
            for alias in client.aliases:
                alias_rule = {"domain": [alias.name]}
                dns_rules.append(
                    {**alias_rule, "action": "route", "server": "dns-vpn-domains"}
                )
                route_rules.append(
                    {
                        **alias_rule,
                        "action": "route",
                        "outbound": client.tag,
                        "override_address": str(alias.address),
                    }
                )
        if domains:
            exact_domains = [domain for domain in domains if not domain.startswith("*.")]
            suffix_domains = [f".{domain[2:]}" for domain in domains if domain.startswith("*.")]
            domain_rule: dict[str, Any] = {}
            if exact_domains:
                domain_rule["domain"] = exact_domains
            if suffix_domains:
                domain_rule["domain_suffix"] = suffix_domains
            if client.internal_dns:
                dns_tag = f"dns-{client.name}"
                dns_servers.append(
                    {
                        "type": "tcp",
                        "tag": dns_tag,
                        "server": client.internal_dns,
                        "server_port": 53,
                        "detour": client.socks_tag,
                    }
                )
                dns_rules.append(
                    {**domain_rule, "action": "route", "server": dns_tag}
                )
            else:
                dns_rules.append(
                    {
                        **domain_rule,
                        "action": "route",
                        "server": "dns-vpn-domains",
                    }
                )
            route_rules.append(
                {**domain_rule, "action": "route", "outbound": client.tag}
            )
        if client.subnets:
            cidr_rules.append(
                {
                    "ip_cidr": [str(subnet) for subnet in client.subnets],
                    "action": "route",
                    "outbound": client.tag,
                }
            )
    route_rules.extend(cidr_rules)

    lookup_servers, lookup_rules = vpn_name_lookup_dns(settings)
    dns_servers.extend(lookup_servers)
    dns_rules.extend(lookup_rules)
    dns_rules.append({"action": "route", "server": "dns-public"})
    route_rules.append(
        {"ip_is_private": True, "action": "route", "outbound": "direct"}
    )

    template = Template((TEMPLATES_DIR / "sing-box.json.tmpl").read_text(encoding="utf-8"))
    rendered = template.substitute(
        dns_servers=json_fragment(dns_servers),
        dns_rules=json_fragment(dns_rules),
        tun_address=json.dumps(str(settings.tun_address)),
        tun_mtu=str(settings.tun_mtu),
        outbounds=json_fragment(outbounds),
        route_rules=json_fragment(route_rules),
        clash_api=json.dumps(settings.clash_api),
    )
    try:
        config = json.loads(rendered)
    except json.JSONDecodeError as error:
        raise TunnelBoardError(f"the sing-box template produced invalid JSON: {error}") from error
    config["experimental"]["clash_api"]["secret"] = clash_api_secret(settings)
    if (system or platform.system()) == "Darwin":
        config["inbounds"][0].pop("interface_name", None)
    if transport_exclusions:
        from .transport_exclusion import exclusion_prefixes

        config["inbounds"][0]["route_exclude_address"] = exclusion_prefixes(
            settings, transport_exclusions
        )
    return config


def copy_client_bundle(client: Client, project_root: Path, destination: Path) -> list[str]:
    if not client.descriptor.needs_profile or client.config is None:
        # A gateway-configured driver has no bundle to stage; its whole
        # configuration is the typed driver document written beside it.
        destination.mkdir(parents=True, exist_ok=True)
        return []
    source = project_root / "clients" / client.name
    profile = source / client.config
    if not source.is_dir():
        raise TunnelBoardError(f"client directory not found: {source}")
    if not profile.is_file():
        raise TunnelBoardError(f"imported profile not found: {profile}")

    destination.mkdir(parents=True, exist_ok=True)
    for entry in sorted(source.rglob("*")):
        relative = entry.relative_to(source)
        if entry.is_symlink():
            raise TunnelBoardError(f"symbolic links are not allowed in client bundles: {entry}")
        if entry.is_dir():
            continue
        if entry.name == ".env" or entry.name.startswith(".env."):
            continue
        if any(part.startswith(".") for part in relative.parts):
            continue
        output = destination / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(entry, output)

    if not client.descriptor.normalises_openvpn_profile:
        # A vendor profile was copied verbatim by the loop above, which is all the
        # host does with it: the driver that owns the format converts it inside the
        # container, and rewriting it here would only corrupt it.
        return []
    return normalize_openvpn_profile(profile, destination / client.config, source)


def normalize_openvpn_profile(
    source_profile: Path,
    output_profile: Path,
    source_root: Path,
    *,
    rewrite_paths: bool = True,
    remote_resolver: Callable[[str], Sequence[str]] | None = None,
    mount_prefix: str = DRIVER_MOUNT_PREFIX,
) -> list[str]:
    try:
        original = source_profile.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as error:
        raise TunnelBoardError(f"OpenVPN profile must be UTF-8 text: {source_profile}") from error

    output_lines: list[str] = []
    warnings: list[str] = []
    inline_block: str | None = None
    remote_count = 0
    for line_number, raw_line in enumerate(original.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("<") and not stripped.startswith("</") and stripped.endswith(">"):
            block = stripped[1:-1].strip().lower()
            # A <connection> block holds directives, such as its own remote, that
            # are read like global ones; every other block is inline content.
            inline_block = None if block == "connection" else block
            output_lines.append(raw_line)
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            inline_block = None
            output_lines.append(raw_line)
            continue
        if inline_block or not stripped or stripped.startswith(('#', ';')):
            output_lines.append(raw_line)
            continue
        try:
            parts = shlex.split(raw_line, comments=False, posix=True)
        except ValueError as error:
            raise TunnelBoardError(
                f"cannot parse {source_profile}:{line_number}: {error}"
            ) from error
        if not parts:
            output_lines.append(raw_line)
            continue
        directive = parts[0].lower()
        line_changed = False
        if directive == "remote":
            remote_count += 1
            if len(parts) >= 2:
                try:
                    ipaddress.ip_address(parts[1])
                except ValueError:
                    hostname = parts[1]
                    if remote_count == 1 and remote_resolver is not None:
                        addresses = tuple(remote_resolver(hostname))
                        if not addresses:
                            raise TunnelBoardError(
                                f"could not resolve OpenVPN remote hostname {hostname!r}"
                            )
                        try:
                            ipaddress.ip_address(addresses[0])
                        except ValueError as error:
                            raise TunnelBoardError(
                                f"resolver returned an invalid address for {hostname!r}: "
                                f"{addresses[0]!r}"
                            ) from error
                        parts[1] = addresses[0]
                        line_changed = True
                        warnings.append(
                            f"resolved OpenVPN remote hostname {hostname!r} to "
                            f"{addresses[0]} for this runtime start"
                        )
                    else:
                        warnings.append(
                            f"{source_profile.name}:{line_number} uses remote hostname "
                            f"{hostname!r}; it will be resolved before the container starts"
                        )
        if directive in OPENVPN_PATH_DIRECTIVES and len(parts) >= 2:
            # Profiles are read inside a Linux container: POSIX semantics on every
            # host, and a Windows drive or separator is never portable.
            referenced = PurePosixPath(parts[1])
            if (
                referenced.is_absolute()
                or ".." in referenced.parts
                or "\\" in parts[1]
                or re.match(r"^[A-Za-z]:", parts[1])
            ):
                raise TunnelBoardError(
                    f"{source_profile}:{line_number} references non-portable path {parts[1]!r}; "
                    "place the file under the client directory and use a relative path"
                )
            referenced_source = source_root.joinpath(*referenced.parts)
            if not referenced_source.is_file():
                raise TunnelBoardError(
                    f"{source_profile}:{line_number} references missing file {parts[1]!r}"
                )
            if rewrite_paths:
                parts[1] = f"{mount_prefix}/{referenced.as_posix()}"
                line_changed = True
        if line_changed:
            # Only the argument is replaced: re-quoting the whole line turned a
            # trailing comment such as "# primary" into quoted arguments.
            raw_line = _replace_second_token(raw_line, parts[1])
        output_lines.append(raw_line)

    if remote_count == 0:
        raise TunnelBoardError(f"OpenVPN profile has no remote directive: {source_profile}")
    if remote_count > 1:
        warnings.append(
            f"{source_profile.name} contains {remote_count} remote directives; "
            "the kill switch opens a hole for each one it can resolve"
        )
    output_profile.parent.mkdir(parents=True, exist_ok=True)
    output_profile.write_text("\n".join(output_lines) + "\n", encoding="utf-8", newline="\n")
    return warnings


def _replace_second_token(line: str, value: str) -> str:
    """Replace a directive's first argument in place, keeping the rest verbatim."""
    position = len(line) - len(line.lstrip())
    while position < len(line) and not line[position].isspace():
        position += 1
    while position < len(line) and line[position].isspace():
        position += 1
    start = end = position
    quote = line[start] if start < len(line) and line[start] in "\"'" else None
    if quote is not None:
        end = line.find(quote, start + 1)
        end = len(line) if end < 0 else end + 1
    else:
        while end < len(line) and not line[end].isspace():
            end += 1
    return line[:start] + shlex.quote(value) + line[end:]


def resolve_host(hostname: str) -> tuple[str, ...]:
    """Resolve one endpoint name, preferring broadly supported IPv4 addresses.

    Shared by the kill-switch endpoint resolution and the OpenVPN runtime
    profile, so both see the same addresses in the same order.
    """
    try:
        results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise TunnelBoardError(
            f"could not resolve VPN endpoint {hostname!r}: {error}",
            operator_message=Message("error.endpoint_unresolved", {"host": hostname}),
        ) from error
    addresses: list[str] = []
    for result in results:
        address = result[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise TunnelBoardError(
            f"could not resolve VPN endpoint {hostname!r}",
            operator_message=Message("error.endpoint_unresolved", {"host": hostname}),
        )
    return tuple(
        sorted(addresses, key=lambda address: ipaddress.ip_address(address).version)
    )


resolve_openvpn_remote = resolve_host


def prepare_openvpn_runtime_profile(
    settings: Settings,
    client: Client,
    resolver: Callable[[str], Sequence[str]] = resolve_openvpn_remote,
) -> list[str]:
    """Refresh only the ignored runtime profile immediately before container use."""
    if not client.descriptor.normalises_openvpn_profile or client.config is None:
        return []
    project_root = settings.source.parent
    source_root = project_root / "clients" / client.name
    source_profile = source_root / client.config
    output_profile = (
        project_root / "generated" / "clients" / client.name / "config" / client.config
    )
    if not source_profile.is_file():
        raise TunnelBoardError(f"OpenVPN profile not found: {source_profile}")
    if not output_profile.parent.is_dir():
        raise TunnelBoardError(
            f"generated OpenVPN directory not found: {output_profile.parent}; run gen first"
        )

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output_profile.name}.", suffix=".tmp", dir=output_profile.parent
    )
    os.close(descriptor)
    temporary_profile = Path(temporary_name)
    try:
        warnings = normalize_openvpn_profile(
            source_profile,
            temporary_profile,
            source_root,
            remote_resolver=resolver,
        )
        temporary_profile.chmod(CONTAINER_FILE_MODE)
        os.replace(temporary_profile, output_profile)
        return warnings
    finally:
        temporary_profile.unlink(missing_ok=True)


# Microsoft's registered Azure VPN Client application redirects to
# http://localhost:2023, so this port is fixed rather than chosen.
ENTRA_REDIRECT_PORT = 2023


def driver_callback_ports(client: Client) -> tuple[int, ...]:
    """Loopback ports a driver needs published for an interactive sign-in.

    Fortinet commonly uses 8020, which is the default unless its `/remote/info`
    advertises another port. Entra's port is fixed by the application registration.
    That is why simultaneous interactive sign-ins are serialised rather than given
    separate ports.
    """
    if client.authentication is AuthMethod.OIDC:
        return (ENTRA_REDIRECT_PORT,)
    if client.authentication is not AuthMethod.SAML:
        return ()
    port = client.driver_options.get("sso_port")
    if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
        return (port,)
    return ()


def driver_state_volume_name(client: Client) -> str | None:
    """Return the stable, non-customer identifier for reviewed driver state."""
    if not client.descriptor.persistent_state:
        return None
    return f"tunnelboard-{client.descriptor.kind}-{client.index}-state"


def _timezone_name(value: str | None) -> str | None:
    """Return a safe IANA-style timezone name suitable for Compose."""
    if value is None:
        return None
    candidate = value.strip().removeprefix(":")
    if (
        not candidate
        or len(candidate) > 255
        or not TIMEZONE_NAME_RE.fullmatch(candidate)
    ):
        return None
    if any(part in {".", ".."} for part in candidate.split("/")):
        return None
    return candidate


def _fixed_offset_timezone(current: datetime) -> str:
    """Represent the current host offset as a portable POSIX TZ value."""
    offset = current.utcoffset()
    seconds = int(offset.total_seconds()) if offset is not None else 0
    if seconds == 0:
        return "UTC"

    absolute = abs(seconds)
    hours, remainder = divmod(absolute, 3600)
    minutes, _ = divmod(remainder, 60)
    display_sign = "+" if seconds > 0 else "-"
    display = f"UTC{display_sign}{hours:02d}{minutes:02d}"

    # POSIX TZ offsets express how much must be added to local time to obtain UTC,
    # so their sign is the inverse of datetime's UTC offset.
    posix_seconds = -seconds
    posix_sign = "-" if posix_seconds < 0 else ""
    posix_absolute = abs(posix_seconds)
    posix_hours, remainder = divmod(posix_absolute, 3600)
    posix_minutes, posix_remainder = divmod(remainder, 60)
    posix_offset = f"{posix_sign}{posix_hours}"
    if posix_minutes or posix_remainder:
        posix_offset += f":{posix_minutes:02d}"
    if posix_remainder:
        posix_offset += f":{posix_remainder:02d}"
    return f"<{display}>{posix_offset}"


def host_timezone(
    *,
    environment: Mapping[str, str] | None = None,
    localtime_path: Path = Path("/etc/localtime"),
    timezone_path: Path = Path("/etc/timezone"),
    current: datetime | None = None,
) -> str:
    """Detect the host timezone without adding a non-standard-library dependency."""
    env = os.environ if environment is None else environment
    configured = _timezone_name(env.get("TZ"))
    if configured is not None:
        return configured

    try:
        resolved = localtime_path.resolve(strict=True)
    except OSError:
        resolved = None
    if resolved is not None and "zoneinfo" in resolved.parts:
        zoneinfo_index = len(resolved.parts) - 1 - resolved.parts[::-1].index("zoneinfo")
        configured = _timezone_name("/".join(resolved.parts[zoneinfo_index + 1 :]))
        if configured is not None:
            return configured

    try:
        configured = _timezone_name(timezone_path.read_text(encoding="utf-8"))
    except OSError:
        configured = None
    if configured is not None:
        return configured

    return _fixed_offset_timezone(current or datetime.now().astimezone())


def selinux_enabled(status_path: Path = Path("/sys/fs/selinux/enforce")) -> bool:
    """Whether this host labels files, in enforcing or permissive mode."""
    return status_path.exists()


def render_driver_compose(
    client: Client,
    timezone_name: str | None = None,
    *,
    selinux: bool | None = None,
) -> str:
    descriptor = client.descriptor
    if selinux is None:
        selinux = selinux_enabled()
    # SELinux denies a container every host file that is not labelled for it. The
    # bundle is for this container alone; diagnostics also mount the resolver file.
    private_label, shared_label = (",Z", ",z") if selinux else ("", "")
    # It also denies the default container type the host TUN device. This confined type
    # may use that device and configure the interface; container_device_t may only open
    # it, so OpenVPN fails on the first address, MTU, or route it sets. What else the
    # type allows, such as mounting, needs capabilities the container does not have.
    device_label_block = (
        f"      - label=type:{SELINUX_TUNNEL_CONTAINER_TYPE}"
        if selinux and descriptor.devices
        else ""
    )
    capability_block = "\n".join(
        f"      - {capability}" for capability in descriptor.capabilities_added
    )
    blocks: list[str] = []
    if descriptor.devices:
        blocks.append(
            "    devices:\n"
            + "\n".join(f"      - {device}" for device in descriptor.devices)
        )
    if descriptor.device_cgroup_rules:
        blocks.append(
            "    device_cgroup_rules:\n"
            + "\n".join(f"      - \"{rule}\"" for rule in descriptor.device_cgroup_rules)
        )
    extra_ports = "\n".join(
        f'      - "127.0.0.1:{port}:{port}/tcp"' for port in driver_callback_ports(client)
    )
    state_volume_mount = ""
    state_volume_definition = ""
    volume_name = driver_state_volume_name(client)
    if volume_name is not None:
        state_volume_mount = "      - driver-state:/tunnelboard/state:rw"
        state_volume_definition = (
            "\nvolumes:\n"
            "  driver-state:\n"
            f'    name: "{volume_name}"'
        )
    template = Template((TEMPLATES_DIR / "driver-compose.yaml.tmpl").read_text(encoding="utf-8"))
    return template.substitute(
        client_name=client.name,
        container_hostname=f"tunnelboard-{client.name}",
        driver_image=local_image_reference(descriptor.kind),
        timezone=json.dumps(timezone_name or host_timezone()),
        socks_port=str(client.socks_port),
        capability_block=capability_block,
        device_block="\n".join(blocks),
        extra_port_block=extra_ports,
        private_label=private_label,
        shared_label=shared_label,
        device_label_block=device_label_block,
        state_volume_mount=state_volume_mount,
        state_volume_definition=state_volume_definition,
    ).rstrip() + "\n"


def build_driver_config(client: Client, endpoints: Sequence[Endpoint] = ()) -> DriverConfig:
    """Render the read-only document the driver container mounts.

    Secrets are absent by construction: the dataclass has nowhere to put one. The
    password, the OTP and any session material arrive later, through a challenge.
    """
    options = dict(client.driver_options)
    if client.descriptor.needs_profile and client.config:
        options.setdefault("profile", PurePosixPath(client.config).name)
    probe: tuple[str, int] | None = None
    if client.internal_dns:
        # Reachability through the tunnel is part of health, and the internal DNS
        # server is the one in-tunnel target every routed client already declares.
        probe = (client.internal_dns, 53)
    return DriverConfig(
        kind=client.driver,
        client=client.name,
        authentication=client.authentication,
        endpoints=tuple(endpoints),
        options=options,
        internal_probe=probe,
    )


def write_driver_config(
    destination: Path, client: Client, endpoints: Sequence[Endpoint] = ()
) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / DRIVER_CONFIG_NAME
    target.write_text(
        json.dumps(build_driver_config(client, endpoints).to_dict(), indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    share_with_container(destination)
    return target


def share_with_container(directory: Path) -> None:
    """Let the container read a directory it mounts, whoever owns it on the host.

    Docker runs the container's root as the host's root without DAC_OVERRIDE, which
    a file only its owner may read refuses. As with the resolver file, the broad bits
    are visible only inside the generated tree, which is 0700.
    """
    directory.chmod(CONTAINER_DIRECTORY_MODE)
    for entry in directory.rglob("*"):
        entry.chmod(CONTAINER_DIRECTORY_MODE if entry.is_dir() else CONTAINER_FILE_MODE)


def client_output_directory(settings: Settings, client: Client) -> Path:
    """Where one client's generated, ignored runtime tree lives.

    Created on demand, under a `generated` root that stays private: the tree holds
    the client's own profile, and the mode is the same one the full generator
    produces.
    """
    root = settings.source.parent / "generated"
    root.mkdir(mode=0o700, exist_ok=True)
    # Files the containers mount are readable by anyone who can enter this directory.
    root.chmod(0o700)
    output = root / "clients" / client.name
    output.mkdir(parents=True, exist_ok=True)
    return output


def ensure_container_resolver(destination: Path) -> Path:
    """Create the one writable container file without replacing live DNS state."""
    target = destination / CONTAINER_RESOLV_CONF_NAME
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise TunnelBoardError(f"generated resolver path is not a regular file: {target}")
    if not target.exists():
        target.write_text(
            DEFAULT_CONTAINER_RESOLV_CONF, encoding="utf-8", newline="\n"
        )
    # The container runs without DAC_OVERRIDE and may not share the host user's
    # UID. The enclosing generated tree is 0700; broad file bits are therefore
    # visible only inside that private tree and let the isolated root process write.
    target.chmod(0o666)
    return target


def reset_container_resolver(settings: Settings, client: Client) -> Path:
    """Write the default resolver for a container that is not running.

    The driver points this file at the tunnel's nameservers while it runs. After
    an unclean stop those nameservers are left behind, and a container started on
    them cannot resolve its own gateway. Only called while no container mounts
    the file with live tunnel DNS.
    """
    target = ensure_container_resolver(client_output_directory(settings, client))
    if target.read_text(encoding="utf-8") != DEFAULT_CONTAINER_RESOLV_CONF:
        # In place, so the inode a container would mount stays the same.
        with target.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(DEFAULT_CONTAINER_RESOLV_CONF)
    return target


def write_client_compose(settings: Settings, client: Client) -> Path:
    """Render this client's Compose file, and return where it was written.

    It is rendered before every Compose command rather than trusted from an earlier
    `gen`. The file is a pure function of the client entry, its driver descriptor and
    the template, so rendering it costs nothing and removes two failure modes at
    once: a generated tree that was never created, and one written by an older build
    whose capabilities or published ports no longer match this code.
    """
    with GENERATED_TREE_LOCK:
        output = client_output_directory(settings, client)
        ensure_container_resolver(output)
        compose = output / "compose.yaml"
        compose.write_text(
            render_driver_compose(client), encoding="utf-8", newline="\n"
        )
    return compose


def write_client_runtime(settings: Settings, client: Client) -> Path:
    """Regenerate everything one client's container mounts or is started from.

    The bundle, the driver document and the Compose file are all derived from the
    client entry and the files under `clients/<name>/`, so they are written here from
    current sources instead of being trusted from whenever `gen` last ran.

    Bundle warnings are deliberately dropped: the caller immediately re-normalises
    the profile with a resolver, which reports the same findings with the addresses
    it actually resolved.
    """
    with GENERATED_TREE_LOCK:
        output = client_output_directory(settings, client)
        copy_client_bundle(client, settings.source.parent, output / "config")
        write_driver_config(output / "config", client)
        write_client_compose(settings, client)
    return output


def generation_staging_root(project_root: Path) -> Path:
    """Where a new generated tree is assembled: ignored, beside the bundle staging."""
    root = project_root / "data" / "staging"
    root.mkdir(parents=True, exist_ok=True)
    return root


def generate(
    settings: Settings,
    skip_host_checks: bool = False,
    *,
    transport_exclusions: Sequence[str] | None = None,
    preserve_runtime: Sequence[str] = (),
) -> list[str]:
    """Write every generated artifact.

    ``transport_exclusions`` is the address set a route activation resolved for the
    experimental transport endpoint exclusion. Without it, an enabled exclusion uses
    only endpoints configured as IP literals: generation never resolves names.

    ``preserve_runtime`` names connections that stay up across this generation.
    Their runtime directories, which their containers mount, are moved into the new
    tree unchanged instead of being regenerated underneath them.
    """
    project_root = settings.source.parent
    target = project_root / "generated"
    warnings: list[str] = []
    if transport_exclusions is None:
        from .transport_exclusion import exclusion_enabled, literal_transport_exclusions

        transport_exclusions = (
            literal_transport_exclusions(settings)
            if exclusion_enabled(settings)
            else ()
        )
    # Staged under the ignored data directory: the tree holds copies of customer
    # profiles, and an interrupted run must not leave them in the project root.
    staging = Path(
        tempfile.mkdtemp(
            prefix=".tunnelboard-generated-", dir=generation_staging_root(project_root)
        )
    )
    try:
        sing_box_dir = staging / "sing-box"
        sing_box_dir.mkdir(parents=True)
        sing_box_config = build_sing_box_config(
            settings, transport_exclusions=transport_exclusions
        )
        sing_box_path = sing_box_dir / "config.json"
        sing_box_path.write_text(
            json.dumps(sing_box_config, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )

        for client in settings.clients:
            client_output = staging / "clients" / client.name
            warnings.extend(
                copy_client_bundle(client, project_root, client_output / "config")
            )
            # Endpoints are left empty here and filled in immediately before the
            # container starts: the firewall needs the addresses that are current
            # then, not the ones that were current at generation time.
            write_driver_config(client_output / "config", client)
            ensure_container_resolver(client_output)
            (client_output / "compose.yaml").write_text(
                render_driver_compose(client),
                encoding="utf-8",
                newline="\n",
            )

        if not skip_host_checks:
            validate_host(settings, sing_box_path)
        manifest = {
            "schema_version": 1,
            "source": settings.source.name,
            # The bytes the generated tree was built from: hashing the file now
            # would vouch for an edit saved while generation ran.
            "source_sha256": getattr(settings, "source_sha256", None)
            or sha256_file(settings.source),
            "sing_box_version": settings.sing_box_version,
            "host_checks_passed": not skip_host_checks,
            "clients": [client.name for client in settings.clients],
            "sing_box_config_sha256": sha256_file(sing_box_path),
        }
        (staging / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    moved: list[str] = []
    with GENERATED_TREE_LOCK:
        try:
            carry_runtime_state(settings, target, staging, preserve_runtime, moved=moved)
            replace_generated_directory(staging, target, project_root)
        except BaseException:
            # Includes an interrupted or failed carry: whatever was already moved
            # into the new tree goes back before that tree is discarded.
            restore_runtime_state(target, staging, moved)
            shutil.rmtree(staging, ignore_errors=True)
            raise
    return warnings


def carry_runtime_state(
    settings: Settings,
    target: Path,
    staging: Path,
    preserve: Sequence[str],
    *,
    moved: list[str] | None = None,
) -> tuple[str, ...]:
    """Keep host-side runtime state that describes containers still running.

    Every client's transport record survives regeneration, because it describes
    the container that is running rather than the configuration. A preserved
    client's whole runtime directory is renamed into the new tree, keeping the
    files and inodes its running container mounts.
    """
    from .transport_exclusion import RUNTIME_RECORD_NAME

    # The caller's list is updated as each directory moves, so a failure part
    # way through can still be undone.
    moved = [] if moved is None else moved
    old_clients = target / "clients"
    if target.is_symlink() or not old_clients.is_dir() or old_clients.is_symlink():
        return ()
    for client in settings.clients:
        old = old_clients / client.name
        new = staging / "clients" / client.name
        if old.is_symlink() or not old.is_dir():
            continue
        if client.name in preserve:
            shutil.rmtree(new, ignore_errors=True)
            new.parent.mkdir(parents=True, exist_ok=True)
            os.replace(old, new)
            moved.append(client.name)
            continue
        record = old / RUNTIME_RECORD_NAME
        if record.is_file() and not record.is_symlink():
            new.mkdir(parents=True, exist_ok=True)
            shutil.copy2(record, new / RUNTIME_RECORD_NAME)
    return tuple(moved)


def restore_runtime_state(target: Path, staging: Path, moved: Sequence[str]) -> None:
    """Return preserved runtime directories when the new tree was not installed."""
    for name in moved:
        source = staging / "clients" / name
        destination = target / "clients" / name
        if source.is_dir() and not destination.exists():
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.replace(source, destination)


def replace_generated_directory(staging: Path, target: Path, project_root: Path) -> None:
    expected = (project_root / "generated").resolve()
    if target.resolve() != expected or target.parent.resolve() != project_root.resolve():
        raise TunnelBoardError("refusing to replace an unexpected generated directory")
    if target.exists():
        if target.is_symlink() or not target.is_dir():
            raise TunnelBoardError(f"refusing to replace unsafe generated path: {target}")
    else:
        os.replace(staging, target)
        return
    # Swapped by renames: the old tree stays whole until the new one is in place,
    # so a failure or an interruption never leaves no generated tree at all.
    retired_root = Path(tempfile.mkdtemp(prefix=".tunnelboard-retired-", dir=staging.parent))
    retired = retired_root / "generated"
    try:
        os.replace(target, retired)
        try:
            os.replace(staging, target)
        except BaseException:
            os.replace(retired, target)
            raise
    finally:
        shutil.rmtree(retired_root, ignore_errors=True)


def parse_sing_box_version(output: str) -> str:
    match = re.search(r"\bversion\s+([0-9]+\.[0-9]+\.[0-9]+(?:[-+][^\s]+)?)", output, re.I)
    if not match:
        raise TunnelBoardError("could not parse sing-box version output")
    return match.group(1)


def validate_host(settings: Settings, generated_config: Path) -> None:
    catalogue = verify_resources(DEFAULT_PATHS)
    binary = str(DEFAULT_PATHS.bundled_sing_box)
    bundled_version = catalogue["sing_box"]["version"]
    if bundled_version != settings.sing_box_version:
        raise TunnelBoardError(
            f"bundled sing-box {settings.sing_box_version} is required; found {bundled_version}"
        )
    version_result = run_process(
        [binary, "version"], capture=True, timeout=LOCAL_QUERY_TIMEOUT
    )
    actual = parse_sing_box_version(version_result.stdout)
    if actual != settings.sing_box_version:
        raise TunnelBoardError(
            f"sing-box {settings.sing_box_version} is required; found {actual}"
        )
    clash_host, clash_port_text = settings.clash_api.rsplit(":", 1)
    allow_active_tun = platform.system() == "Darwin" and socket_reachable(
        clash_host, int(clash_port_text), timeout=0.25
    )
    validate_tun_collision(
        settings.tun_address.network,
        allow_active_tun=allow_active_tun,
    )
    run_process(
        [binary, "check", "-c", str(generated_config)],
        capture=True,
        timeout=LOCAL_QUERY_TIMEOUT,
    )


def interface_networks_inspectable() -> bool:
    """Whether `local_interface_networks` can list this host's networks.

    It cannot without `ip` on Linux, `ifconfig` on macOS or `netsh` on Windows; an
    empty answer there means "not inspected", never "no networks".
    """
    system = platform.system()
    if system == "Linux":
        return shutil.which("ip") is not None
    if system == "Darwin":
        return shutil.which("ifconfig") is not None
    if system == "Windows":
        return shutil.which("netsh") is not None
    return False


def windows_interface_networks(output: str) -> tuple[ipaddress.IPv4Network, ...]:
    """The networks in `netsh interface ipv4 show addresses`.

    Its labels follow the Windows language, so only the shape is read: an interface
    name in quotes on an unindented line, then a CIDR value on an indented one.
    """
    networks: list[ipaddress.IPv4Network] = []
    interface = ""
    for line in output.splitlines():
        if line and not line[0].isspace():
            name = re.search(r'"(.*)"', line)
            interface = name.group(1) if name else ""
            continue
        prefix = re.search(r":\s*(\d+(?:\.\d+){3}/\d+)(?:\s|$)", line)
        if prefix and interface != "tunnelboard0":
            networks.append(ipaddress.IPv4Network(prefix.group(1), strict=False))
    return tuple(networks)


def local_interface_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    system = platform.system()
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    if system == "Linux" and shutil.which("ip"):
        result = run_process(
            ["ip", "-j", "address", "show"], capture=True, timeout=LOCAL_QUERY_TIMEOUT
        )
        for interface in json.loads(result.stdout):
            if interface.get("ifname") == "tunnelboard0":
                continue
            for address in interface.get("addr_info", []):
                local = address.get("local")
                prefix = address.get("prefixlen")
                if local is not None and prefix is not None:
                    networks.append(ipaddress.ip_interface(f"{local}/{prefix}").network)
    elif system == "Darwin" and shutil.which("ifconfig"):
        result = run_process(["ifconfig"], capture=True, timeout=LOCAL_QUERY_TIMEOUT)
        interface = ""
        for line in result.stdout.splitlines():
            if line and not line[0].isspace() and ":" in line:
                interface = line.split(":", 1)[0]
            if interface == "tunnelboard0":
                continue
            # A point-to-point interface (utun) prints its peer between the local
            # address and the netmask: "inet 10.8.0.2 --> 10.8.0.1 netmask ...".
            match = re.search(
                r"\binet\s+(\d+(?:\.\d+){3})(?:\s+-->\s+(\d+(?:\.\d+){3}))?"
                r"\s+netmask\s+(0x[0-9a-f]+)",
                line,
                re.I,
            )
            if match:
                prefix = bin(int(match.group(3), 16)).count("1")
                networks.append(ipaddress.ip_interface(f"{match.group(1)}/{prefix}").network)
                if match.group(2) is not None:
                    networks.append(ipaddress.ip_network(f"{match.group(2)}/32"))
            match6 = re.search(r"\binet6\s+([^%\s]+)(?:%\S+)?\s+prefixlen\s+(\d+)", line)
            if match6:
                networks.append(ipaddress.ip_interface(f"{match6.group(1)}/{match6.group(2)}").network)
    elif system == "Windows" and shutil.which("netsh"):
        result = run_process(
            ["netsh", "interface", "ipv4", "show", "addresses"],
            capture=True,
            timeout=LOCAL_QUERY_TIMEOUT,
        )
        networks.extend(windows_interface_networks(result.stdout))
    return tuple(networks)


def validate_tun_collision(
    tun_network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    *,
    allow_active_tun: bool = False,
) -> None:
    for network in local_interface_networks():
        if network.version == tun_network.version and network.overlaps(tun_network):
            if allow_active_tun and network.subnet_of(tun_network):
                continue
            raise TunnelBoardError(
                f"sing_box.tun_address network {tun_network} overlaps local network {network}"
            )


# Bound for a short local query (an interface listing, a version, a check).
LOCAL_QUERY_TIMEOUT = 60.0


def run_process(
    arguments: Sequence[str],
    *,
    capture: bool = False,
    check: bool = True,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command; `timeout` bounds it, None only for interactive or build work."""
    try:
        return subprocess.run(
            list(arguments),
            check=check,
            text=True,
            # Windows tools answer in the console code page, not the one Python assumes.
            errors="replace",
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            timeout=timeout,
            **hidden_window_options(captured=capture),
        )
    except subprocess.TimeoutExpired as error:
        raise TunnelBoardError(
            f"command did not finish within {timeout:g} seconds: {arguments[0]}"
        ) from error
    except FileNotFoundError as error:
        raise TunnelBoardError(f"required command not found: {arguments[0]}") from error
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or "").strip()
        message = f"command failed ({error.returncode}): {' '.join(arguments)}"
        if detail:
            message += f"\n{detail}"
        raise TunnelBoardError(message) from error


def selected_clients(settings: Settings, names: Sequence[str]) -> tuple[Client, ...]:
    if not names:
        return settings.clients
    by_name = {client.name: client for client in settings.clients}
    unknown = sorted(set(names) - by_name.keys())
    if unknown:
        raise TunnelBoardError(f"unknown client(s): {', '.join(unknown)}")
    return tuple(by_name[name] for name in names)


def compose_path(settings: Settings, client: Client) -> Path:
    return settings.source.parent / "generated" / "clients" / client.name / "compose.yaml"


def settings_runtime(settings: Settings) -> RuntimeAdapter:
    return resolve_runtime(settings.container_runtime)


def run_compose(settings: Settings, client: Client, action: str) -> None:
    compose = write_client_compose(settings, client)
    arguments = settings_runtime(settings).compose_command(
        f"tunnelboard-{client.name}", compose
    )
    if action == "down":
        arguments.extend(["down", "--remove-orphans"])
    else:
        raise TunnelBoardError(f"unsupported Compose action: {action}")
    run_process(arguments, timeout=runtime_command_timeout(arguments))


def running_client_names(settings: Settings) -> tuple[str, ...]:
    """Connections whose container is up, so generation leaves their runtime alone.

    A connection whose state cannot be read is treated as running: regenerating
    the files a live container mounts is the harm this prevents. A runtime that is
    not available runs nothing.
    """
    from .containers import ContainerService
    from .runtime import RuntimeUnavailableError

    containers = ContainerService()
    names: list[str] = []
    for client in settings.clients:
        try:
            if containers.is_running(settings, client):
                names.append(client.name)
        except RuntimeUnavailableError:
            return ()
        except (OSError, TunnelBoardError):
            names.append(client.name)
    return tuple(names)


def command_gen(settings: Settings, skip_host_checks: bool) -> None:
    warnings = generate(
        settings,
        skip_host_checks=skip_host_checks,
        preserve_runtime=running_client_names(settings),
    )
    print(_cli_text("cli.generated", path=str(settings.source.parent / "generated")))
    if skip_host_checks:
        print(_cli_text("cli.host_checks_skipped"))
    for warning in warnings:
        print(_cli_warning(warning), file=sys.stderr)


def command_up(settings: Settings, names: Sequence[str]) -> None:
    """Start connections through the same path as the application.

    The image is built or verified first, the runtime configuration (including
    the endpoints the kill switch needs) is prepared, and Compose never pulls.
    Connections already running keep the runtime files their containers mount.
    """
    from .build import ensure_image
    from .containers import ContainerService

    clients = selected_clients(settings, names)
    warnings = generate(
        settings,
        skip_host_checks=False,
        preserve_runtime=running_client_names(settings),
    )
    for warning in warnings:
        print(_cli_warning(warning), file=sys.stderr)
    containers = ContainerService()
    for client in clients:
        print(_cli_text("cli.connection_starting", name=client.name))
        ensure_image(settings, client, paths=DEFAULT_PATHS)
        containers.start(settings, client)
        complete_sign_in(settings, client)


# How long to give a freshly started driver to say whether it wants a credential.
SIGN_IN_GRACE = 20.0
SIGN_IN_POLL_INTERVAL = 1.0


def complete_sign_in(
    settings: Settings,
    client: Client,
    *,
    grace: float = SIGN_IN_GRACE,
    sleep=time.sleep,
    clock=time.monotonic,
) -> None:
    """Answer a pending sign-in from stored credentials, or say how to answer it.

    The API does this through the operations model. The CLI has to do it too, or
    `up` reports a started container that is holding a closed endpoint and waiting
    for a credential nobody is going to deliver — which is exactly what it looks
    like from the outside: a connection that never comes up, with no error.
    """
    from .credentials import CredentialStoreError, create_credential_store
    from tunnelboard_tunnel_contract import AuthMethod, TunnelState

    adapter = _tunnel_adapter()
    deadline = clock() + grace
    while clock() < deadline:
        observation = adapter.status(settings, client).observation
        if observation is None:
            # Not answering yet. A driver that never answers is a readiness problem,
            # not an authentication one, and `status` is where that is diagnosed.
            sleep(SIGN_IN_POLL_INTERVAL)
            continue
        if observation.state is not TunnelState.AUTH_REQUIRED:
            return
        challenge = observation.challenge
        if challenge is None:
            sleep(SIGN_IN_POLL_INTERVAL)
            continue
        stored: dict[str, str] = {}
        if challenge.method is AuthMethod.PASSWORD and client.credential_ref is not None:
            try:
                credential = create_credential_store().get(client.credential_ref)
                if credential is not None:
                    stored = {
                        "username": credential.username,
                        "password": credential.password,
                    }
            except CredentialStoreError as error:
                print(
                    _cli_text(
                        "cli.credentials_unavailable", outcome=error.outcome.value
                    ),
                    file=sys.stderr,
                )
        if stored:
            adapter.submit_auth(settings, client, challenge.id, stored)
            stored.clear()
            print(_cli_text("cli.signed_in_stored", name=client.name))
            return
        # Only the operator can produce this one. Say what it is and how to answer
        # it, rather than leaving a silent container behind.
        print(
            _cli_text(
                "cli.sign_in_waiting",
                name=client.name,
                method=_cli_auth_method(challenge.method.value),
                prompt=_cli_text(challenge.prompt_code),
            )
        )
        print(
            _cli_text(
                "cli.sign_in_answer_command", name=client.name, challenge=challenge.id
            )
        )
        return
    print(_cli_text("cli.sign_in_timeout", name=client.name, seconds=round(grace)))


def command_down(settings: Settings, names: Sequence[str]) -> None:
    for client in selected_clients(settings, names):
        print(_cli_text("cli.connection_stopping", name=client.name))
        run_compose(settings, client, "down")


def sha256_file(path: Path) -> str | None:
    try:
        if not path.is_file():
            return None
        return file_sha256(path)
    except OSError:
        return None


def command_install(settings: Settings) -> None:
    source = settings.source.parent / "generated" / "sing-box" / "config.json"
    manifest_path = settings.source.parent / "generated" / "manifest.json"
    if not source.is_file():
        raise TunnelBoardError(f"generated config not found: {source}; run gen first")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("generated manifest is missing or invalid; run gen again") from error
    if manifest.get("host_checks_passed") is not True:
        raise TunnelBoardError(
            "the generated configuration skipped host checks and cannot be installed; "
            "run gen without --skip-host-checks"
        )
    if manifest.get("sing_box_config_sha256") != sha256_file(source):
        raise TunnelBoardError("generated config does not match its manifest; run gen again")
    if manifest.get("source_sha256") != sha256_file(settings.source):
        raise TunnelBoardError("clients.json changed after generation; run gen again")
    target = settings.install_path
    print(_cli_text("cli.installing_configuration", path=str(target)))
    temporary = target.with_name(f".{target.name}.tunnelboard-{os.getpid()}")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, temporary)
        os.replace(temporary, target)
    except PermissionError as error:
        temporary.unlink(missing_ok=True)
        raise TunnelBoardError(
            f"permission denied while installing {target}; rerun this explicit command "
            "with administrator privileges"
        ) from error
    print(_cli_text("cli.configuration_installed"))


def command_reload(settings: Settings) -> None:
    native_service_manager(settings).restart()


def command_deactivate(settings: Settings) -> None:
    native_service_manager(settings).stop()


def command_install_routing_service(settings: Settings) -> None:
    native_service_manager(settings).install()


def command_uninstall_routing_service(settings: Settings) -> None:
    uninstall_native_service(settings)


def socket_reachable(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def container_state(client: Client, runtime: RuntimeAdapter | None = None) -> str:
    try:
        runtime = runtime or resolve_runtime("auto")
        arguments = runtime.inspect_command(f"tunnelboard-{client.name}")
        result = run_process(
            arguments,
            capture=True,
            check=False,
            timeout=runtime_command_timeout(arguments),
        )
    except TunnelBoardError as error:
        return str(error)
    if result.returncode != 0:
        return "not_created"
    # Imported here: the container service depends on this module.
    from .containers import parse_inspection

    # The composite inspect output nests the runtime state under "state".
    state, _image, _labels = parse_inspection(result.stdout)
    if not isinstance(state, dict) or not state:
        return "unknown"
    status = state.get("Status")
    if not isinstance(status, str) or not status:
        return "unknown"
    health = state.get("Health")
    health = health.get("Status") if isinstance(health, dict) else None
    return f"{status}, health={health}" if health else status


def sing_box_service_state(settings: Settings) -> str:
    try:
        return native_service_manager(settings).inspect().status
    except TunnelBoardError as error:
        return str(error)


def tun_interface_state(*, system: str | None = None) -> str:
    selected_system = system or platform.system()
    if selected_system == "Darwin":
        return "managed by macOS"
    if selected_system == "Linux":
        command = (
            ["ifconfig", "tunnelboard0"]
            if shutil.which("ifconfig")
            else ["ip", "link", "show", "tunnelboard0"]
        )
        try:
            result = run_process(
                command, capture=True, check=False, timeout=LOCAL_QUERY_TIMEOUT
            )
        except TunnelBoardError:
            return "inspection_unavailable"
        return "present" if result.returncode == 0 else "absent"
    return "not_inspected"


def command_status(settings: Settings) -> None:
    generated = settings.source.parent / "generated" / "sing-box" / "config.json"
    generated_hash = sha256_file(generated)
    installed_hash = sha256_file(settings.install_path)
    if not generated_hash:
        config_state = "configuration_generated_missing"
    elif not installed_hash:
        config_state = "configuration_not_installed"
    elif generated_hash == installed_hash:
        config_state = "configuration_matches"
    else:
        config_state = "configuration_differs"
    print(
        _cli_text(
            "cli.status_sing_box",
            state=_cli_value(sing_box_service_state(settings)),
        )
    )
    if platform.system() == "Darwin":
        print(_cli_text("cli.status_tun_macos"))
    else:
        print(_cli_text("cli.status_tun", state=_cli_value(tun_interface_state())))
    print(_cli_text("cli.status_configuration", state=_cli_value(config_state)))
    try:
        runtime = settings_runtime(settings)
    except TunnelBoardError:
        runtime = None
    provider = host_tun_provider(settings).inspect()
    print(
        _cli_text(
            "cli.status_host_tun",
            kind=provider.kind,
            state=_cli_value(provider.state),
        )
    )
    # One adapter and the configured runtime for every connection: a fresh adapter
    # per client resolved the runtime again each time, and a missing runtime fell
    # back to "auto" instead of the configured preference.
    adapter = _tunnel_adapter()
    for client in settings.clients:
        reachable = socks5_reachable("127.0.0.1", client.socks_port)
        print(
            _cli_text(
                "cli.status_connection",
                name=client.name,
                driver=client.driver,
                container=_cli_container_state(
                    container_state(client, runtime) if runtime is not None else "unknown"
                ),
                port=client.socks_port,
                endpoint=_cli_value("reachable" if reachable else "unreachable"),
            )
        )
        status = (
            adapter.status(settings, client, runtime=runtime)
            if runtime is not None
            else adapter.status(settings, client)
        )
        if status.observation is None:
            print(
                _cli_text(
                    "cli.status_driver_unavailable", detail=status.error or "unknown"
                )
            )
            continue
        observation = status.observation
        print(
            _cli_text(
                "cli.status_driver",
                state=_cli_text(observation.message_code),
                killswitch=_cli_value(
                    "active" if observation.killswitch_active else "inactive"
                ),
                endpoint=_cli_value(
                    "open" if observation.proxy_listening else "closed"
                ),
                interface=observation.tunnel_interface or "-",
            )
        )
        if observation.challenge is not None:
            print(
                _cli_text(
                    "cli.status_sign_in",
                    method=_cli_auth_method(observation.challenge.method.value),
                    challenge=observation.challenge.id,
                )
            )


def command_transport_exclusion(settings: Settings, resolve: bool = False) -> None:
    """Report the experimental transport endpoint exclusion without changing state."""
    from .transport_exclusion import (
        active_transport_exclusions,
        bounded_resolver,
        plan_transport_exclusions,
    )

    try:
        runtime = settings_runtime(settings)
    except TunnelBoardError:
        runtime = None
    states = {
        client.name: container_state(client, runtime) if runtime is not None else "unknown"
        for client in settings.clients
    }
    plan = plan_transport_exclusions(
        settings,
        tuple(name for name, state in states.items() if state.startswith("running")),
        resolver=bounded_resolver() if resolve else None,
        active_exclusions=active_transport_exclusions(settings),
    )
    print(
        _cli_text(
            "cli.transport_exclusion_summary",
            state=_cli_text(
                "cli.transport_exclusion.enabled"
                if plan.enabled
                else "cli.transport_exclusion.disabled"
            ),
            platform=plan.platform,
            default=str(plan.platform_default).lower(),
            count=len(plan.addresses),
            limit=plan.limit,
        )
    )
    for item in plan.connections:
        coverage = (
            _cli_text(
                "cli.transport_exclusion.covered",
                addresses=", ".join(item.addresses),
            )
            if item.covered
            else _cli_text(
                "cli.transport_exclusion.not_covered",
                reason=_cli_text(f"cli.transport_exclusion.reason.{item.reason}"),
            )
        )
        print(
            _cli_text(
                "cli.transport_exclusion_connection",
                name=item.name,
                driver=item.driver,
                container=_cli_container_state(states[item.name]),
                coverage=coverage,
            )
        )


def _tunnel_adapter():
    """Build the host adapter lazily.

    `tunnel.py` depends on this module for the domain model, so importing it at
    module level here would close the loop. The CLI is the only caller that needs
    it, and only when a command actually runs.
    """
    from .tunnel import TunnelAdapter

    return TunnelAdapter()


def command_drivers(settings: Settings) -> None:
    """List every registered driver and why it is or is not usable right now."""
    from .drivers import trust as driver_trust
    from .images import record_store

    store = record_store(settings.source.parent)
    try:
        runtime = settings_runtime(settings)
        runner = default_runner
    except TunnelBoardError:
        runtime, runner = None, None
        print(_cli_text("cli.drivers_runtime_unavailable") + "\n")
    for entry in catalogue():
        entry = {**entry, **driver_trust(driver_for(entry["kind"]), store, runtime, runner).to_dict()}
        marks = [
            _cli_text("cli.driver_local_build_only")
            for on in (not entry["publishable"],)
            if on
        ]
        print(f"{entry['kind']}  ({entry['label']})")
        print("  " + _cli_text(str(entry["description_code"])))
        print(
            _cli_text(
                "cli.driver_authentication",
                methods=", ".join(
                    _cli_auth_method(str(method)) for method in entry["auth_methods"]
                ),
                configuration=(
                    str(entry["profile_suffix"])
                    if entry["needs_profile"]
                    else _cli_text("cli.driver_fields")
                ),
            )
        )
        if marks:
            print(_cli_text("cli.driver_notes", notes=", ".join(marks)))
        if entry.get("trusted"):
            print(
                _cli_text(
                    "cli.driver_image_verified", built_at=entry.get("built_at") or "-"
                )
            )
        else:
            reason_code = entry.get("reason_code")
            reason_arguments = entry.get("reason_arguments")
            reason = (
                _cli_text(
                    str(reason_code),
                    **(
                        reason_arguments
                        if isinstance(reason_arguments, dict)
                        else {}
                    ),
                )
                if reason_code
                else _cli_text("error.generic")
            )
            print(_cli_text("cli.driver_image", reason=reason))
            print(_cli_text("cli.driver_image_next_start"))
        print()


def command_driver_build(
    settings: Settings, kind: str, platform_name: str | None
) -> None:
    driver = driver_for(kind)
    if driver.image_path is None:
        raise TunnelBoardError(
            f"{driver.kind} uses a published image; there is nothing to build locally"
        )
    runtime = settings_runtime(settings)
    print(
        _cli_text(
            "cli.driver_building", driver=driver.kind, path=str(driver.image_path)
        )
    )
    from .images import record_store

    def runner(arguments):
        return run_process(arguments, capture=True, check=False)

    store = record_store(settings.source.parent)
    base = build_base_image(runtime, runner, platform=platform_name, store=store)
    digest = build_local_image(
        driver,
        runtime,
        runner,
        platform=platform_name,
        store=store,
        base=base,
    )
    print(_cli_text("cli.driver_build_recorded", digest=digest))
    # The diagnostics image is built together with driver images, on the same base,
    # so the diagnostics dialog never has to build anything on demand.
    diagnostics = build_local_image(
        DIAGNOSTICS_IMAGE,
        runtime,
        runner,
        platform=platform_name,
        store=store,
        base=base,
    )
    print(_cli_text("cli.diagnostics_build_recorded", digest=diagnostics))
    print(_cli_text("cli.driver_build_trust"))


def command_driver_capabilities(kind: str) -> None:
    print(json.dumps(driver_for(kind).to_dict(), indent=2))


def command_host_tun(settings: Settings) -> None:
    info = host_tun_provider(settings).inspect()
    document = info.to_dict()
    print(
        _cli_text(
            "cli.host_tun_provider",
            label=_cli_text(document["label_code"]),
            kind=info.kind,
        )
    )
    print(
        _cli_text(
            "cli.host_tun_state",
            state=info.state,
            detail=_cli_text(document["message_code"]),
        )
    )
    print(
        _cli_text(
            "cli.host_tun_intercepts",
            value=_cli_text("cli.yes")
            if info.intercepts_host_applications
            else _cli_text("cli.no"),
        )
    )
    print(
        _cli_text(
            "cli.host_tun_resolver",
            value=_cli_text("cli.yes")
            if info.capabilities.manages_system_resolver
            else _cli_text("cli.no"),
        )
    )
    print(
        _cli_text(
            "cli.host_tun_approval",
            value=_cli_text("cli.yes")
            if info.capabilities.requires_elevation
            else _cli_text("cli.no"),
        )
    )
    if document["remediation_code"]:
        print(_cli_text("cli.next_step", detail=_cli_text(document["remediation_code"])))
    warning_code = info.details.get("resolver_warning_code")
    if isinstance(warning_code, str):
        print(_cli_text("cli.warning_indented", detail=_cli_text(warning_code)))


def read_auth_response() -> dict[str, str]:
    """Read the operator's answer from stdin, never from an argument.

    An argument list is readable through /proc and lands in every diagnostic that
    records a command line; stdin does neither.
    """
    raw = sys.stdin.read(32 * 1024 + 1)
    if len(raw) > 32 * 1024:
        raise TunnelBoardError("the authentication response is too large")
    if not raw.strip():
        raise TunnelBoardError(
            "no authentication response was provided on stdin; pipe a JSON object "
            'such as {"password": "..."}'
        )
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise TunnelBoardError(f"the authentication response is not valid JSON: {error}") from error
    if not isinstance(document, dict) or not document:
        raise TunnelBoardError("the authentication response must be a non-empty JSON object")
    fields: dict[str, str] = {}
    for name, value in document.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise TunnelBoardError("the authentication response must map strings to strings")
        fields[name] = value
    return fields


def command_auth_submit(settings: Settings, name: str, challenge: str) -> None:
    client = selected_clients(settings, [name])[0]
    fields = read_auth_response()
    _tunnel_adapter().submit_auth(settings, client, challenge, fields)
    fields.clear()
    print(_cli_text("cli.auth_answer_accepted", name=client.name))


def command_auth_cancel(settings: Settings, name: str, challenge: str) -> None:
    client = selected_clients(settings, [name])[0]
    _tunnel_adapter().cancel_auth(settings, client, challenge)
    print(_cli_text("cli.auth_cancelled", name=client.name))


def command_shell(settings: Settings, name: str) -> None:
    """Open a shell in a diagnostics container beside the client's driver.

    The shell shares the driver's network and nothing else, so it reaches what the
    tunnel reaches, through the same kill switch, but never the driver's control
    socket, configuration, credentials or state.
    """
    client = selected_clients(settings, [name])[0]
    # Imported here for the same reason as `_tunnel_adapter`: the container service
    # depends on this module.
    from .containers import ContainerService

    containers = ContainerService()
    arguments, container = containers.diagnostic_command(
        settings,
        client,
        ["/bin/bash", "-l"],
        interactive=sys.stdin.isatty() and sys.stdout.isatty(),
    )
    try:
        # The shell's exit status is the operator's last command, not a
        # TunnelBoard failure.
        run_process(arguments, check=False)
    finally:
        containers.remove_diagnostic_container(settings, container)


def dns_query_via_socks(client: Client, hostname: str, query_type: int) -> tuple[list[str], list[str]]:
    if not client.internal_dns:
        raise TunnelBoardError(f"client {client.name} has no internal DNS server")
    return dns_query_via_socks_endpoint(
        client.socks_port, client.internal_dns, hostname, query_type
    )


def _test_dns(client: Client, target: str, hostname: str, failures: list[str]) -> list[str]:
    """Resolve one name through the client's internal DNS and print the answer."""
    addresses: list[str] = []
    aliases: list[str] = []
    for query_type in (1, 28):
        try:
            found, found_aliases = dns_query_via_socks(client, hostname, query_type)
            addresses.extend(found)
            aliases.extend(found_aliases)
        except (TunnelBoardError, OSError) as error:
            # A socket timeout is a failed check, not the end of the run.
            failures.append(f"{target} DNS: {error}")
    addresses = list(dict.fromkeys(addresses))
    aliases = list(dict.fromkeys(aliases))
    print(
        _cli_text(
            "cli.test_dns",
            target=target,
            addresses=", ".join(addresses) if addresses else _cli_text("cli.no_addresses"),
            aliases=", ".join(aliases) if aliases else "-",
        )
    )
    return addresses


def _test_tcp(client: Client, target: str, host: str, port: int) -> None:
    started = time.monotonic()
    with socks5_connect(client.socks_port, host, port):
        elapsed_ms = (time.monotonic() - started) * 1000
    print(
        _cli_text(
            "cli.test_tcp",
            target=target,
            address=host,
            port=port,
            name=client.name,
            milliseconds=round(elapsed_ms),
        )
    )


def command_test(settings: Settings, name: str) -> None:
    client = selected_clients(settings, [name])[0]
    if not socks5_reachable("127.0.0.1", client.socks_port):
        raise TunnelBoardError(
            f"SOCKS5 proxy for {client.name} is unreachable at 127.0.0.1:{client.socks_port}"
        )
    print(_cli_text("cli.test_proxy_reachable", port=client.socks_port))
    failures: list[str] = []
    database_hosts = {database.host for database in client.databases}
    for hostname in client.test_hosts:
        if hostname in database_hosts:
            continue
        if not client.internal_dns:
            print(_cli_text("cli.test_dns_not_checked", target=hostname))
            continue
        if not _test_dns(client, hostname, hostname, failures):
            failures.append(f"{hostname}: internal DNS returned no A or AAAA address")
    for database in client.databases:
        if is_ip_address(database.host) or not client.internal_dns:
            # Without an internal DNS server the name is handed to the SOCKS5
            # endpoint, which resolves it inside the tunnel.
            if not is_ip_address(database.host):
                print(_cli_text("cli.test_dns_not_checked", target=database.name))
            addresses = [database.host]
        else:
            addresses = _test_dns(client, database.name, database.host, failures)
        connected = False
        for address in addresses:
            try:
                _test_tcp(client, database.name, address, database.port)
                connected = True
                break
            except (OSError, TunnelBoardError) as error:
                failures.append(f"{database.name} TCP {address}:{database.port}: {error}")
        if not connected and not addresses:
            failures.append(f"{database.name}: no address available for TCP test")
    for service in client.services:
        try:
            _test_tcp(client, service.name, service.host, service.port)
        except (OSError, TunnelBoardError):
            failures.append(f"{service.id}: service TCP test failed")
    if failures:
        raise TunnelBoardError("connectivity test failed:\n- " + "\n- ".join(failures))
    print(_cli_text("cli.tests_passed", name=client.name))


def _cli_text(code: str, **arguments: str | int | float | bool | None) -> str:
    return localize_text(code, arguments, system_locale())


_CLI_VALUE_CODES = frozenset(
    {
        "absent",
        "active",
        "closed",
        "configuration_differs",
        "configuration_generated_missing",
        "configuration_matches",
        "configuration_not_installed",
        "created",
        "dead",
        "exited",
        "failed",
        "healthy",
        "inactive",
        "inspection_unavailable",
        "missing",
        "not_created",
        "not_inspected",
        "open",
        "outdated",
        "paused",
        "present",
        "reachable",
        "ready",
        "removing",
        "restarting",
        "running",
        "starting",
        "stopped",
        "unhealthy",
        "unknown",
        "unreachable",
        "unsupported",
    }
)


def _cli_value(value: str) -> str:
    return _cli_text(f"cli.value.{value}") if value in _CLI_VALUE_CODES else value


def _cli_container_state(value: str) -> str:
    state, separator, health = value.partition(", health=")
    if separator:
        return _cli_text(
            "cli.container_health",
            state=_cli_value(state),
            health=_cli_value(health),
        )
    return _cli_value(value)


def _cli_auth_method(value: str) -> str:
    known = {method.value for method in AuthMethod}
    return _cli_text(f"cli.auth_method.{value}") if value in known else value


def _cli_warning(value: str) -> str:
    if "remote hostname" in value:
        detail = _cli_text("cli.warning_remote_hostname")
    elif "remote directives" in value:
        detail = _cli_text("cli.warning_multiple_remotes")
    else:
        detail = _cli_text("cli.warning_configuration")
    return _cli_text("cli.warning", detail=detail)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=_cli_text("cli.description")
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help=_cli_text("cli.config_help", path=str(DEFAULT_CONFIG)),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen_parser = subparsers.add_parser("gen", help=_cli_text("cli.gen_help"))
    gen_parser.add_argument(
        "--skip-host-checks",
        action="store_true",
        help=_cli_text("cli.skip_checks_help"),
    )
    for name, help_text in (("up", _cli_text("cli.up_help")), ("down", _cli_text("cli.down_help"))):
        command_parser = subparsers.add_parser(name, help=help_text)
        command_parser.add_argument("clients", nargs="*", metavar="CLIENT")
    subparsers.add_parser("install", help=_cli_text("cli.install_help"))
    subparsers.add_parser("reload", help=_cli_text("cli.reload_help"))
    subparsers.add_parser("deactivate", help=_cli_text("cli.deactivate_help"))
    subparsers.add_parser(
        "install-routing-service", help=_cli_text("cli.install_routing_service_help")
    )
    subparsers.add_parser(
        "uninstall-routing-service", help=_cli_text("cli.uninstall_routing_service_help")
    )
    subparsers.add_parser("status", help=_cli_text("cli.status_help"))
    subparsers.add_parser(
        "host-tun", help=_cli_text("cli.host_tun_help")
    )
    exclusion_parser = subparsers.add_parser(
        "transport-exclusion", help=_cli_text("cli.transport_exclusion_help")
    )
    exclusion_parser.add_argument(
        "--resolve",
        action="store_true",
        help=_cli_text("cli.transport_exclusion_resolve_help"),
    )

    drivers_parser = subparsers.add_parser("drivers", help=_cli_text("cli.drivers_help"))
    driver_commands = drivers_parser.add_subparsers(dest="driver_command")
    driver_commands.add_parser("list", help=_cli_text("cli.drivers_list_help"))
    capabilities_parser = driver_commands.add_parser(
        "capabilities", help=_cli_text("cli.capabilities_help")
    )
    capabilities_parser.add_argument("kind")
    build_parser_ = driver_commands.add_parser(
        "build", help=_cli_text("cli.driver_build_help")
    )
    build_parser_.add_argument("kind")
    build_parser_.add_argument(
        "--platform", help=_cli_text("cli.platform_help")
    )

    auth_parser = subparsers.add_parser(
        "auth", help=_cli_text("cli.auth_help")
    )
    auth_commands = auth_parser.add_subparsers(dest="auth_command", required=True)
    submit_parser = auth_commands.add_parser(
        "submit", help=_cli_text("cli.auth_submit_help")
    )
    submit_parser.add_argument("client")
    submit_parser.add_argument("challenge")
    cancel_parser = auth_commands.add_parser("cancel", help=_cli_text("cli.auth_cancel_help"))
    cancel_parser.add_argument("client")
    cancel_parser.add_argument("challenge")

    from .route_sync_cli import add_parsers as add_route_parsers

    add_route_parsers(subparsers, _cli_text)

    shell_parser = subparsers.add_parser("shell", help=_cli_text("cli.shell_help"))
    shell_parser.add_argument("client")
    test_parser = subparsers.add_parser("test", help=_cli_text("cli.test_help"))
    test_parser.add_argument("client")
    return parser


def main(arguments: Sequence[str] | None = None) -> int:
    parser = build_parser()
    options = parser.parse_args(arguments)
    try:
        settings = load_settings(options.config)
        if options.command == "gen":
            command_gen(settings, options.skip_host_checks)
        elif options.command == "up":
            command_up(settings, options.clients)
        elif options.command == "down":
            command_down(settings, options.clients)
        elif options.command == "install":
            command_install(settings)
        elif options.command == "reload":
            command_reload(settings)
        elif options.command == "deactivate":
            command_deactivate(settings)
            print(_cli_text("cli.service_stopped"))
        elif options.command == "install-routing-service":
            command_install_routing_service(settings)
            print(_cli_text("cli.service_installed"))
        elif options.command == "uninstall-routing-service":
            command_uninstall_routing_service(settings)
            print(_cli_text("cli.service_removed"))
        elif options.command == "status":
            command_status(settings)
        elif options.command == "host-tun":
            command_host_tun(settings)
        elif options.command == "transport-exclusion":
            command_transport_exclusion(settings, options.resolve)
        elif options.command == "drivers":
            driver_command = getattr(options, "driver_command", None) or "list"
            if driver_command == "list":
                command_drivers(settings)
            elif driver_command == "capabilities":
                command_driver_capabilities(options.kind)
            else:
                command_driver_build(settings, options.kind, options.platform)
        elif options.command == "auth":
            if options.auth_command == "submit":
                command_auth_submit(settings, options.client, options.challenge)
            else:
                command_auth_cancel(settings, options.client, options.challenge)
        elif options.command == "routes":
            from .route_sync_cli import run as run_routes

            run_routes(settings, options)
        elif options.command == "shell":
            command_shell(settings, options.client)
        elif options.command == "test":
            command_test(settings, options.client)
        else:
            parser.error(f"unknown command: {options.command}")
    except TunnelBoardError as error:
        print(_cli_text("cli.error", detail=str(error)), file=sys.stderr)
        return 1
    except OSError as error:
        print(_cli_text("cli.error", detail=str(error)), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(_cli_text("cli.interrupted"), file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
