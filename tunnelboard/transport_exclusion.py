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

import ipaddress
import platform
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, Sequence

from .core import Client, Settings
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

# Reasons an address cannot be excluded.
NOT_GLOBAL_UNICAST = "not_global_unicast"
ROUTE_OVERLAP = "route_overlap"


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
    found: list[str] = []
    for client in settings.clients:
        try:
            hosts = transport_hosts(settings, client)
        except TunnelBoardError:
            continue
        for host in hosts or ():
            address = parse_address(host)
            if (
                address is None
                or address_rejection(address) is not None
                or routed_conflict(address, settings) is not None
            ):
                continue
            if address.compressed not in found:
                found.append(address.compressed)
    return tuple(found[:TRANSPORT_EXCLUSION_LIMIT])
