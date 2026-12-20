# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Experimental: keep VPN transport endpoints outside the host TUN.

On macOS and Windows a driver container's VPN transport leaves the runtime VM
through the host stack and therefore enters the sing-box TUN. Recreating that TUN
during route activation breaks the transport, which is why route activation stops
and restarts every running connection. Listing a gateway's public address in the
TUN inbound's ``route_exclude_address`` makes the operating system route it outside
the TUN, so a connection whose whole transport is excluded can stay up.

The exclusion is a routing bypass, so it is bounded and validated twice: here and,
independently, by TunnelBoard Routing Service before the configuration crosses the
privilege boundary. Only single public unicast hosts that no client routes through
a VPN may be excluded.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import secrets
import socket
import threading
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Collection, Mapping, Sequence

from .core import (
    Client,
    Settings,
    build_driver_config,
    domain_is_routed,
    render_driver_compose,
    routed_domain_patterns,
)
from .endpoints import configured_endpoint, profile_transport_endpoints
from .errors import TunnelBoardError


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Bound on route_exclude_address, mirrored by the Routing Service. On macOS each
# excluded host splits the auto-route ranges into up to 32 IPv4 or 128 IPv6 routes.
TRANSPORT_EXCLUSION_LIMIT = 32

# Per-platform default for an unset `sing_box.transport_endpoint_exclusion`. A
# platform is promoted only after its manual security and continuity gates pass.
PLATFORM_DEFAULTS: Mapping[str, bool] = MappingProxyType(
    {"Darwin": False, "Linux": False, "Windows": False}
)

# The same table as the Routing Service's rejectedExclusionNetworks.
_REJECTED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "fc00::/7",
        "fc00::/18",
        "fe80::/10",
        "ff00::/8",
    )
)
_IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")

# Host-only record, beside (never inside) the directory a driver container mounts,
# of the transport addresses its kill switch was opened for at its last start.
RUNTIME_RECORD_NAME = "transport.json"
# Schema 2 adds the configuration fingerprint. A schema 1 record is unusable, so a
# container started before it is restarted once rather than trusted blindly.
RUNTIME_RECORD_SCHEMA = 2
MAX_RECORD_BYTES = 16 * 1024
# Bounds for fingerprinting a client's input directory. Larger inputs are treated
# as changed, which only costs the restart the connection would get anyway.
MAX_FINGERPRINT_FILES = 256
MAX_FINGERPRINT_BYTES = 16 * 1024 * 1024
MAX_ADDRESSES_PER_HOST = 8
RESOLVE_TIMEOUT = 3.0

# Reasons an address cannot be excluded.
NOT_GLOBAL_UNICAST = "not_global_unicast"
ROUTE_OVERLAP = "route_overlap"
LIMIT_EXCEEDED = "limit_exceeded"
# Reasons a whole connection is not covered.
ROUTED_DOMAIN = "routed_domain"
RUNTIME_ENDPOINT = "runtime_endpoint"
INVALID_ENDPOINT = "invalid_endpoint"
UNRESOLVED = "unresolved"
NO_RUNTIME_RECORD = "no_runtime_record"
NOT_ACTIVE = "not_active"
CONFIGURATION_CHANGED = "configuration_changed"
COVERAGE_REASONS = (
    RUNTIME_ENDPOINT,
    INVALID_ENDPOINT,
    UNRESOLVED,
    NO_RUNTIME_RECORD,
    NOT_GLOBAL_UNICAST,
    ROUTE_OVERLAP,
    ROUTED_DOMAIN,
    LIMIT_EXCEEDED,
    NOT_ACTIVE,
    CONFIGURATION_CHANGED,
)

Resolver = Callable[[str], Sequence[str]]


def default_enabled(system: str | None = None) -> bool:
    return PLATFORM_DEFAULTS.get(system or platform.system(), False)


def exclusion_enabled(settings: Settings, system: str | None = None) -> bool:
    """The configured value, or the platform default when it is unset."""
    configured = getattr(settings, "transport_endpoint_exclusion", None)
    return default_enabled(system) if configured is None else configured is True


def parse_address(value: object) -> IPAddress | None:
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def address_rejection(address: IPAddress) -> str | None:
    """Why one address may not bypass the TUN, or None if it may."""
    if address.version == 6:
        if address.ipv4_mapped is not None or address not in _IPV6_GLOBAL_UNICAST:
            return NOT_GLOBAL_UNICAST
    if (
        address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or any(
            address.version == network.version and address in network
            for network in _REJECTED_NETWORKS
        )
    ):
        return NOT_GLOBAL_UNICAST
    return None


def routed_conflict(address: IPAddress, settings: Settings) -> str | None:
    """Refuse an address that some client routes through its VPN.

    A gateway can share a public address with a destination that is routed through
    a tunnel. Excluding it would send that routed traffic out directly.
    """
    for client in settings.clients:
        for subnet in client.subnets:
            if subnet.version == address.version and address in subnet:
                return ROUTE_OVERLAP
        for alias in client.aliases:
            if alias.address == address:
                return ROUTE_OVERLAP
    tun = settings.tun_address.network
    if tun.version == address.version and address in tun:
        return ROUTE_OVERLAP
    return None


def exclusion_prefixes(settings: Settings, addresses: Sequence[str]) -> list[str]:
    """Validate an exclusion set and render its canonical host prefixes."""
    if len(addresses) > TRANSPORT_EXCLUSION_LIMIT:
        raise TunnelBoardError(
            f"transport endpoint exclusion exceeds {TRANSPORT_EXCLUSION_LIMIT} addresses"
        )
    rendered: list[str] = []
    for value in addresses:
        address = parse_address(value)
        if address is None:
            raise TunnelBoardError("transport endpoint exclusion contains an invalid address")
        if address_rejection(address) is not None:
            raise TunnelBoardError(
                "transport endpoint exclusion accepts only public unicast addresses"
            )
        if routed_conflict(address, settings) is not None:
            raise TunnelBoardError(
                "transport endpoint exclusion overlaps a routed VPN destination"
            )
        prefix = f"{address.compressed}/{address.max_prefixlen}"
        if prefix in rendered:
            raise TunnelBoardError("transport endpoint exclusion contains a duplicate address")
        rendered.append(prefix)
    return rendered


def transport_hosts(settings: Settings, client: Client) -> tuple[str, ...] | None:
    """The configured hosts that carry one client's tunnel.

    None means the transport peer is learned only at runtime. Sign-in services,
    such as an Azure profile's Entra tenant, are not transport hosts.
    """
    descriptor = client.descriptor
    if descriptor.transport_discovered_at_runtime:
        return None
    if descriptor.needs_profile:
        if not client.config:
            return ()
        profile = Path(settings.source).parent / "clients" / client.name / client.config
        endpoints = profile_transport_endpoints(descriptor, profile)
    else:
        endpoints = (configured_endpoint(descriptor, client.driver_options),)
    hosts: list[str] = []
    for host, _port, _protocol in endpoints:
        normalized = host.strip().strip("[]").lower().rstrip(".")
        if normalized and normalized not in hosts:
            hosts.append(normalized)
    return tuple(hosts)


def literal_transport_exclusions(settings: Settings) -> tuple[str, ...]:
    """Excludable endpoints configured as IP literals, for offline generation.

    Generation never resolves names. Endpoints that are not excludable are left on
    the TUN path; a route activation reports them per connection.
    """
    return plan_transport_exclusions(settings, (), resolver=None).addresses


# --------------------------------------------------------------- runtime records


def runtime_record_path(settings: Settings, client: Client) -> Path:
    return (
        Path(settings.source).parent / "generated" / "clients" / client.name / RUNTIME_RECORD_NAME
    )


def resolve_transport_addresses(
    settings: Settings, client: Client, resolver: Resolver
) -> tuple[str, ...] | None:
    """Resolve one client's transport hosts; None when learned only at runtime."""
    hosts = transport_hosts(settings, client)
    if hosts is None:
        return None
    addresses: list[str] = []
    for host in hosts:
        literal = parse_address(host)
        resolved = (
            (literal.compressed,)
            if literal is not None
            else tuple(resolver(host))[:MAX_ADDRESSES_PER_HOST]
        )
        for value in resolved:
            address = parse_address(value)
            if address is not None and address.compressed not in addresses:
                addresses.append(address.compressed)
    return tuple(addresses)


def configuration_fingerprint(settings: Settings, client: Client) -> str | None:
    """Identify everything a driver container is started from, except routes.

    The fingerprint covers the driver document and the Compose file, both pure
    functions of the client entry, and every file under the client's input
    directory. Host-side routing (domains, CIDRs, aliases) is not part of it,
    because route activation changes exactly that without touching the container.
    None means the inputs could not be read, which never matches a record.
    """
    digest = hashlib.sha256()
    try:
        document = build_driver_config(client).to_dict()
        digest.update(json.dumps(document, sort_keys=True).encode("utf-8"))
        digest.update(b"\0compose\0")
        digest.update(render_driver_compose(client).encode("utf-8"))
        source = Path(settings.source).parent / "clients" / client.name
        if source.is_symlink():
            return None
        if source.is_dir():
            files = sorted(path for path in source.rglob("*") if not path.is_dir())
            if len(files) > MAX_FINGERPRINT_FILES:
                return None
            total = 0
            for path in files:
                if path.is_symlink() or not path.is_file():
                    return None
                content = path.read_bytes()
                total += len(content)
                if total > MAX_FINGERPRINT_BYTES:
                    return None
                relative = path.relative_to(source).as_posix()
                digest.update(b"\0file\0" + relative.encode("utf-8") + b"\0")
                digest.update(hashlib.sha256(content).digest())
    except (TunnelBoardError, OSError, ValueError, TypeError):
        return None
    return f"sha256:{digest.hexdigest()}"


def write_runtime_record(
    settings: Settings, client: Client, resolver: Resolver
) -> None:
    """Record the transport addresses a container is about to be started with.

    The resolver must be the one whose answers opened the kill switch, so the
    record describes the addresses this container's transport can actually use.
    A failure removes the record: an unknown transport is never treated as covered.
    """
    target = runtime_record_path(settings, client)
    try:
        addresses = resolve_transport_addresses(settings, client, resolver)
    except (TunnelBoardError, OSError):
        target.unlink(missing_ok=True)
        return
    document = {
        "schema_version": RUNTIME_RECORD_SCHEMA,
        "discovered_at_runtime": addresses is None,
        "addresses": list(addresses or ()),
        "configuration": configuration_fingerprint(settings, client),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.{os.getpid()}-{secrets.token_hex(4)}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2)
            stream.write("\n")
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def _read_record_document(settings: Settings, client: Client) -> dict | None:
    path = runtime_record_path(settings, client)
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_RECORD_BYTES:
            return None
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != RUNTIME_RECORD_SCHEMA
        or document.get("discovered_at_runtime") is not False
        or not isinstance(document.get("addresses"), list)
    ):
        return None
    addresses = document["addresses"]
    if not addresses or not all(isinstance(value, str) for value in addresses):
        return None
    return document


def read_runtime_record(settings: Settings, client: Client) -> tuple[str, ...] | None:
    """The recorded transport addresses, or None when absent or unusable."""
    document = _read_record_document(settings, client)
    return tuple(document["addresses"]) if document is not None else None


def recorded_configuration(settings: Settings, client: Client) -> str | None:
    """The configuration fingerprint the running container was started with."""
    document = _read_record_document(settings, client)
    value = document.get("configuration") if document is not None else None
    return value if isinstance(value, str) else None


def active_transport_exclusions(settings: Settings) -> frozenset[str]:
    """Addresses excluded by the installed configuration the TUN runs now."""
    try:
        document = json.loads(Path(settings.install_path).read_text(encoding="utf-8"))
        inbound = document["inbounds"][0]
        prefixes = inbound.get("route_exclude_address") or []
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError, TypeError, AttributeError):
        return frozenset()
    if not isinstance(prefixes, list):
        return frozenset()
    found: set[str] = set()
    for prefix in prefixes:
        if not isinstance(prefix, str):
            continue
        try:
            network = ipaddress.ip_network(prefix, strict=True)
        except (TypeError, ValueError):
            continue
        if network.prefixlen == network.max_prefixlen:
            found.add(network.network_address.compressed)
    return frozenset(found)


def bounded_resolver(timeout: float = RESOLVE_TIMEOUT) -> Resolver:
    """Resolve A and AAAA records, giving up after ``timeout`` seconds per name."""

    def resolve(hostname: str) -> tuple[str, ...]:
        outcome: dict[str, object] = {}

        def lookup() -> None:
            try:
                outcome["result"] = socket.getaddrinfo(
                    hostname, None, type=socket.SOCK_STREAM
                )
            except OSError as error:
                outcome["error"] = error

        worker = threading.Thread(
            target=lookup, name="tunnelboard-transport-resolve", daemon=True
        )
        worker.start()
        worker.join(timeout)
        results = outcome.get("result")
        if worker.is_alive() or not isinstance(results, list):
            raise TunnelBoardError(f"could not resolve VPN transport endpoint {hostname!r}")
        addresses: list[str] = []
        for result in results:
            address = str(result[4][0])
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise TunnelBoardError(f"could not resolve VPN transport endpoint {hostname!r}")
        return tuple(addresses)

    return resolve


# --------------------------------------------------------------- coverage plan


def _canonical(value: str) -> str:
    address = parse_address(value)
    return address.compressed if address is not None else value


@dataclass(frozen=True)
class ConnectionCoverage:
    """Whether one connection's whole transport stays outside the TUN.

    For a running connection, ``addresses`` are the ones its container was started
    with. For a stopped one, they are what a start would use now.
    """

    name: str
    driver: str
    running: bool
    covered: bool
    reason: str | None
    addresses: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "driver": self.driver,
            "running": self.running,
            "covered": self.covered,
            "reason": self.reason,
            "addresses": list(self.addresses),
        }


@dataclass(frozen=True)
class ExclusionPlan:
    enabled: bool
    configured: bool | None
    platform: str
    platform_default: bool
    addresses: tuple[str, ...]
    connections: tuple[ConnectionCoverage, ...]
    limit: int = TRANSPORT_EXCLUSION_LIMIT

    def keeps(self, name: str) -> bool:
        """Whether route activation may leave this running connection up."""
        return self.enabled and any(
            item.name == name and item.running and item.covered
            for item in self.connections
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "configured": self.configured,
            "platform": self.platform,
            "platform_default": self.platform_default,
            "limit": self.limit,
            "addresses": list(self.addresses),
            "connections": [item.to_dict() for item in self.connections],
        }


def plan_transport_exclusions(
    settings: Settings,
    running: Collection[str],
    *,
    resolver: Resolver | None,
    active_exclusions: Collection[str] = frozenset(),
    system: str | None = None,
) -> ExclusionPlan:
    """Choose the exclusion set for the next activation and report coverage.

    A running connection is covered only when every address its container was
    started with is excludable, fits the limit, and is already excluded by the
    active configuration: its transport must not traverse the TUN being replaced.
    Its recorded addresses take precedence over current DNS answers, so a gateway
    whose name moved since the container started stays reachable until that
    container restarts. Without a resolver, names are reported as unresolved.
    """
    system = system or platform.system()
    patterns = routed_domain_patterns(settings)
    running_names = set(running)
    active = frozenset(active_exclusions)
    connection_reasons: dict[str, str | None] = {}
    connection_addresses: dict[str, tuple[str, ...]] = {}
    ordered: list[str] = []
    later: list[str] = []

    for client in settings.clients:
        is_running = client.name in running_names
        reason: str | None = None
        current: list[str] = []
        try:
            hosts = transport_hosts(settings, client)
        except TunnelBoardError:
            hosts, reason = (), INVALID_ENDPOINT
        if hosts is None:
            reason = RUNTIME_ENDPOINT
            hosts = ()
        for host in hosts:
            literal = parse_address(host)
            if literal is not None:
                current.append(literal.compressed)
                continue
            if domain_is_routed(host, patterns):
                # A gateway inside a routed namespace may share its address with
                # names that the tunnel's own DNS answers. Never bypass the TUN.
                reason = reason or ROUTED_DOMAIN
                continue
            if resolver is None:
                reason = reason or (None if is_running else UNRESOLVED)
                continue
            try:
                resolved = tuple(resolver(host))[:MAX_ADDRESSES_PER_HOST]
            except TunnelBoardError:
                reason = reason or (None if is_running else UNRESOLVED)
                continue
            for value in resolved:
                address = parse_address(value)
                if address is not None:
                    current.append(address.compressed)
        if hosts and not current and reason is None and not is_running:
            reason = INVALID_ENDPOINT
        if is_running and reason not in (RUNTIME_ENDPOINT, INVALID_ENDPOINT, ROUTED_DOMAIN):
            recorded = read_runtime_record(settings, client)
            if recorded is None:
                reason = NO_RUNTIME_RECORD
                connection_addresses[client.name] = ()
            else:
                connection_addresses[client.name] = recorded
                ordered.extend(recorded)
                # A container started from other driver inputs must restart to pick
                # up the current ones; keeping it would silently run stale settings.
                started_from = recorded_configuration(settings, client)
                if started_from is None or started_from != configuration_fingerprint(
                    settings, client
                ):
                    reason = reason or CONFIGURATION_CHANGED
        else:
            connection_addresses[client.name] = tuple(dict.fromkeys(current))
        connection_reasons[client.name] = reason
        if reason not in (RUNTIME_ENDPOINT, ROUTED_DOMAIN):
            later.extend(current)

    status: dict[str, str | None] = {}
    accepted: list[str] = []
    for value in [*ordered, *later]:
        address = parse_address(value)
        key = _canonical(value)
        if key in status:
            continue
        if address is None:
            status[key] = NOT_GLOBAL_UNICAST
            continue
        problem = address_rejection(address) or routed_conflict(address, settings)
        if problem is None and len(accepted) >= TRANSPORT_EXCLUSION_LIMIT:
            problem = LIMIT_EXCEEDED
        status[key] = problem
        if problem is None:
            accepted.append(key)

    coverage: list[ConnectionCoverage] = []
    for client in settings.clients:
        is_running = client.name in running_names
        addresses = tuple(_canonical(value) for value in connection_addresses[client.name])
        reason = connection_reasons[client.name]
        if reason is None and not addresses:
            reason = INVALID_ENDPOINT
        if reason is None:
            reason = next(
                (status[value] for value in addresses if status.get(value) is not None),
                None,
            )
        if reason is None and is_running and any(value not in active for value in addresses):
            reason = NOT_ACTIVE
        coverage.append(
            ConnectionCoverage(
                name=client.name,
                driver=client.driver,
                running=is_running,
                covered=reason is None,
                reason=reason,
                addresses=addresses,
            )
        )
    configured = getattr(settings, "transport_endpoint_exclusion", None)
    return ExclusionPlan(
        enabled=exclusion_enabled(settings, system),
        configured=configured,
        platform=system,
        platform_default=default_enabled(system),
        addresses=tuple(accepted),
        connections=tuple(coverage),
    )
