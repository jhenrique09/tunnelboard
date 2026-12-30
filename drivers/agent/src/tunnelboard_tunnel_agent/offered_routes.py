# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The networks a gateway offers, read from the driver's own routing table.

Every driver already reports its tunnel interface, so this is implemented once, in
the agent. It reads `/proc/net/route` and `/proc/net/ipv6_route` directly, like
`interfaces.py` reads `/sys/class/net`: no subprocess and no human-readable table.

Only routes on the tunnel interface count. Each one is classified as full tunnel,
excluded, the tunnel's own address pool, driver-declared infrastructure, or an
offered network. A plugin may name its infrastructure by exact match; it can never
add, filter, or rewrite the offer itself.

Network values are customer topology. Nothing here logs them; they leave the
container only in the `routes --json` document.
"""

from __future__ import annotations

import bisect
import ipaddress
import socket
import struct
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from tunnelboard_tunnel_contract import (
    MAX_INFRASTRUCTURE_NETWORKS,
    MAX_OFFERED_NETWORKS,
    MAX_POOL_NETWORKS,
    OfferedRoutesDocument,
    OfferedRoutesState,
    OfferedRoutesSummary,
    network_sort_key,
    offered_routes_fingerprint,
)


Network = ipaddress.IPv4Network | ipaddress.IPv6Network

PROC_ROOT = Path("/proc")
# Gateways install routes after the interface comes up, and a reconnect briefly
# empties the table. Two reads this far apart with the same result make an offer
# ready; any change restarts the window.
SETTLING_WINDOW_SECONDS = 10.0
MAX_ROUTE_FILE_BYTES = 8 * 1024 * 1024
MAX_INTERFACE_NAME_LENGTH = 15

# /proc/net/ipv6_route lists every table, including the kernel's own bookkeeping:
# local addresses, subnet-router anycast, and cached clones. Those are not routes a
# gateway offered, so their flags are the one field consulted before discarding.
RTF_LOCAL = 0x80000000
RTF_ANYCAST = 0x00100000
RTF_CACHE = 0x01000000
IPV6_BOOKKEEPING_FLAGS = RTF_LOCAL | RTF_ANYCAST | RTF_CACHE

SIOCGIFADDR = 0x8915
SIOCGIFDSTADDR = 0x8917
SIOCGIFNETMASK = 0x891B
IPV6_SCOPE_GLOBAL = 0x00

FULL_TUNNEL_SINGLE = frozenset(
    {ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")}
)
FULL_TUNNEL_PAIRS = (
    frozenset({ipaddress.ip_network("0.0.0.0/1"), ipaddress.ip_network("128.0.0.0/1")}),
    frozenset({ipaddress.ip_network("::/1"), ipaddress.ip_network("8000::/1")}),
)
# IPv6 global unicast. Tunnel routes that together cover it send every public IPv6
# destination through the tunnel, whatever their exact shape.
IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
# OpenVPN's `redirect-gateway ipv6` does not install the two /1 halves: it installs
# ::/3, 2000::/4, 3000::/4, and fc00::/7. Once the global range is covered, those are
# part of the full tunnel and never offered.
IPV6_REDIRECT_ROUTES = frozenset(
    ipaddress.ip_network(value)
    for value in ("::/3", "2000::/4", "3000::/4", "fc00::/7")
)
# OpenVPN refuses a server pool wider than a /16. On a point-to-point interface the
# pool is a pushed route rather than the connected network, and only a route at
# least this narrow is taken for it, so a wide destination network is never hidden.
MIN_POINT_TO_POINT_POOL_PREFIX = 16


# ---------------------------------------------------------------------- reading


def _valid_interface(interface: str) -> bool:
    return (
        bool(interface)
        and interface.isascii()
        and interface.isprintable()
        and len(interface) <= MAX_INTERFACE_NAME_LENGTH
        and "/" not in interface
        and not any(character.isspace() for character in interface)
    )


def _read_text(path: Path) -> str:
    with path.open("rb") as stream:
        raw = stream.read(MAX_ROUTE_FILE_BYTES + 1)
    if len(raw) > MAX_ROUTE_FILE_BYTES:
        raise OSError(f"{path.name} exceeded its size limit")
    return raw.decode("ascii", errors="replace")


def _ipv4_from_proc_hex(value: str) -> ipaddress.IPv4Address:
    # The kernel prints the big-endian address as a host-order integer, so packing
    # it back in host order recovers the original bytes on any architecture.
    return ipaddress.IPv4Address(struct.pack("=L", int(value, 16)))


def parse_ipv4_routes(text: str, interface: str) -> tuple[ipaddress.IPv4Network, ...]:
    """Networks on `interface` from `/proc/net/route`; malformed lines are skipped."""
    found: list[ipaddress.IPv4Network] = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[0] != interface:
            continue
        try:
            destination = _ipv4_from_proc_hex(fields[1])
            mask = _ipv4_from_proc_hex(fields[7])
            network = ipaddress.IPv4Network(f"{destination}/{mask}", strict=False)
        except (ValueError, struct.error, OverflowError):
            continue
        found.append(network)
    return tuple(found)


def parse_ipv6_routes(text: str, interface: str) -> tuple[ipaddress.IPv6Network, ...]:
    """Networks on `interface` from `/proc/net/ipv6_route`; malformed lines are skipped."""
    found: list[ipaddress.IPv6Network] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 10 or fields[9] != interface:
            continue
        try:
            if len(fields[0]) != 32:
                raise ValueError("destination")
            destination = ipaddress.IPv6Address(bytes.fromhex(fields[0]))
            prefix = int(fields[1], 16)
            flags = int(fields[8], 16)
            if flags & IPV6_BOOKKEEPING_FLAGS:
                continue
            network = ipaddress.IPv6Network(f"{destination}/{prefix}", strict=False)
        except ValueError:
            continue
        found.append(network)
    return tuple(found)


def read_interface_routes(
    interface: str, proc_root: Path = PROC_ROOT
) -> tuple[Network, ...]:
    """Every network routed through `interface` in this network namespace.

    Main-table assumption: `/proc/net/route` lists only the main IPv4 table, while
    `/proc/net/ipv6_route` lists every IPv6 table and has no table column to filter
    on. Every registered client installs its routes in the main table, and the
    agent adds no policy routing, so both files describe the same table in
    practice. A future client that routes through a
    policy table would offer its IPv6 routes but not its IPv4 ones.

    Raises `OSError` when the IPv4 table cannot be read. A missing IPv6 table means
    the kernel has no IPv6, which is an answer rather than a failure.
    """
    if not _valid_interface(interface):
        return ()
    routes: list[Network] = list(
        parse_ipv4_routes(_read_text(proc_root / "net" / "route"), interface)
    )
    try:
        ipv6 = _read_text(proc_root / "net" / "ipv6_route")
    except FileNotFoundError:
        ipv6 = ""
    routes.extend(parse_ipv6_routes(ipv6, interface))
    return tuple(routes)


@dataclass(frozen=True)
class InterfaceAddresses:
    """The tunnel's own addresses: what makes the pool and the peer recognizable."""

    ipv4: ipaddress.IPv4Interface | None = None
    ipv4_peer: ipaddress.IPv4Address | None = None
    ipv6: tuple[ipaddress.IPv6Interface, ...] = ()


def _ioctl_ipv4(interface: str, request: int) -> ipaddress.IPv4Address | None:
    import fcntl  # Linux-only consumer; imported lazily so the module loads anywhere

    request_buffer = struct.pack("256s", interface.encode("ascii", errors="strict"))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            answer = fcntl.ioctl(probe.fileno(), request, request_buffer)
    except OSError:
        return None
    # struct ifreq: a 16-byte name, then a sockaddr_in whose address starts at 4.
    return ipaddress.IPv4Address(answer[20:24])


def parse_if_inet6(text: str, interface: str) -> tuple[ipaddress.IPv6Interface, ...]:
    """Global addresses of `interface` from `/proc/net/if_inet6`."""
    found: list[ipaddress.IPv6Interface] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 6 or fields[5] != interface:
            continue
        try:
            if len(fields[0]) != 32:
                raise ValueError("address")
            address = ipaddress.IPv6Address(bytes.fromhex(fields[0]))
            prefix = int(fields[2], 16)
            scope = int(fields[3], 16)
            if scope != IPV6_SCOPE_GLOBAL:
                continue
            found.append(ipaddress.IPv6Interface(f"{address}/{prefix}"))
        except ValueError:
            continue
    return tuple(sorted(found, key=lambda item: (int(item.ip), item.network.prefixlen)))


def read_interface_addresses(
    interface: str, proc_root: Path = PROC_ROOT
) -> InterfaceAddresses:
    """The primary IPv4 address, netmask, and peer, and the global IPv6 addresses."""
    if not _valid_interface(interface):
        return InterfaceAddresses()
    ipv4: ipaddress.IPv4Interface | None = None
    peer: ipaddress.IPv4Address | None = None
    address = _ioctl_ipv4(interface, SIOCGIFADDR)
    netmask = _ioctl_ipv4(interface, SIOCGIFNETMASK)
    if address is not None and netmask is not None:
        try:
            ipv4 = ipaddress.IPv4Interface(f"{address}/{netmask}")
        except ValueError:
            ipv4 = None
        destination = _ioctl_ipv4(interface, SIOCGIFDSTADDR)
        # Without a peer the kernel answers with the local address itself.
        if destination is not None and destination != address:
            peer = destination
    try:
        ipv6 = parse_if_inet6(_read_text(proc_root / "net" / "if_inet6"), interface)
    except OSError:
        ipv6 = ()
    return InterfaceAddresses(ipv4=ipv4, ipv4_peer=peer, ipv6=ipv6)


# ---------------------------------------------------------------- classification


def _sorted(networks: Iterable[Network]) -> tuple[Network, ...]:
    return tuple(sorted(set(networks), key=network_sort_key))


def collapse(networks: Sequence[Network]) -> tuple[tuple[Network, ...], tuple[Network, ...]]:
    """Split sorted, unique networks into top-level ones and the ones they contain.

    Two networks are either nested or disjoint, and the canonical order puts a
    container before everything inside it, so one pass decides containment.
    """
    top: list[Network] = []
    covered: list[Network] = []
    for network in _sorted(networks):
        current = top[-1] if top else None
        if (
            current is not None
            and current.version == network.version
            and network.subnet_of(current)  # type: ignore[arg-type]
        ):
            covered.append(network)
        else:
            top.append(network)
    return tuple(top), tuple(covered)


@dataclass(frozen=True)
class OfferClassification:
    """One read of the tunnel's routes, classified. Never logged."""

    offered: tuple[Network, ...] = ()
    pool: tuple[Network, ...] = ()
    infrastructure: tuple[Network, ...] = ()
    full_tunnel: bool = False
    domains: tuple[str, ...] = ()
    networks: tuple[Network, ...] = field(init=False)
    covered: tuple[Network, ...] = field(init=False)
    sha256: str = field(init=False)

    def __post_init__(self) -> None:
        networks, covered = collapse(self.offered)
        object.__setattr__(self, "networks", networks)
        object.__setattr__(self, "covered", covered)
        object.__setattr__(
            self,
            "sha256",
            offered_routes_fingerprint(
                self.offered, self.pool, self.full_tunnel, self.domains
            ),
        )

    @property
    def key(self) -> tuple[str, tuple[Network, ...]]:
        """What must stay identical across the settling window."""
        return (self.sha256, self.infrastructure)


def _pool_candidates(
    addresses: InterfaceAddresses, routes: Iterable[Network] = ()
) -> set[Network]:
    """The tunnel's own address pool: its connected network, or the pushed one.

    A point-to-point interface (OpenVPN `net30`, PPP) has a /32 address and a peer,
    so its pool is not a connected network. The gateway pushes it as a route
    instead, for example `10.8.0.0/24` for client-to-client traffic, and the
    narrowest tunnel route containing the tunnel's own address is that pool.
    """
    candidates: set[Network] = set()
    if addresses.ipv4 is not None and addresses.ipv4.network.prefixlen < 32:
        candidates.add(addresses.ipv4.network)
    elif addresses.ipv4 is not None:
        own = addresses.ipv4.ip
        containing = [
            route
            for route in routes
            if route.version == 4
            and MIN_POINT_TO_POINT_POOL_PREFIX <= route.prefixlen < 32
            and own in route
        ]
        if containing:
            candidates.add(max(containing, key=lambda route: route.prefixlen))
    for address in addresses.ipv6:
        if address.network.prefixlen < 128:
            candidates.add(address.network)
            break
    return candidates


def _own_host_routes(addresses: InterfaceAddresses) -> set[Network]:
    hosts: set[Network] = set()
    if addresses.ipv4 is not None:
        hosts.add(ipaddress.IPv4Network(f"{addresses.ipv4.ip}/32"))
    if addresses.ipv4_peer is not None:
        hosts.add(ipaddress.IPv4Network(f"{addresses.ipv4_peer}/32"))
    for address in addresses.ipv6:
        hosts.add(ipaddress.IPv6Network(f"{address.ip}/128"))
    return hosts


def _ipv6_full_tunnel_routes(present: set[Network]) -> set[Network]:
    """The IPv6 routes that make a full tunnel, or nothing when there is none."""
    ipv6 = [network for network in present if network.version == 6]
    relevant = [
        network for network in ipv6 if network.overlaps(IPV6_GLOBAL_UNICAST)  # type: ignore[arg-type]
    ]
    covered = any(
        IPV6_GLOBAL_UNICAST.subnet_of(merged)  # type: ignore[arg-type]
        for merged in ipaddress.collapse_addresses(relevant)  # type: ignore[type-var]
    )
    if not covered:
        return set()
    return {
        network
        for network in ipv6
        if IPV6_GLOBAL_UNICAST.subnet_of(network)  # type: ignore[arg-type]
        or network in IPV6_REDIRECT_ROUTES
        or (
            network.subnet_of(IPV6_GLOBAL_UNICAST)  # type: ignore[arg-type]
            and network.prefixlen <= IPV6_GLOBAL_UNICAST.prefixlen + 1
        )
    }


def _excluded(network: Network) -> bool:
    return (
        network.network_address.is_unspecified
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
    )


def classify_routes(
    routes: Iterable[Network],
    addresses: InterfaceAddresses = InterfaceAddresses(),
    infrastructure: Iterable[Network] = (),
    domains: Iterable[str] = (),
) -> OfferClassification:
    """Classify tunnel routes. Metrics, gateways, and duplicates are already gone."""
    present = set(routes)
    declared = set(infrastructure)
    full_tunnel_routes = present & FULL_TUNNEL_SINGLE
    for pair in FULL_TUNNEL_PAIRS:
        if pair <= present:
            full_tunnel_routes |= pair
    full_tunnel_routes |= _ipv6_full_tunnel_routes(present)
    pool_candidates = _pool_candidates(
        addresses, (network for network in present if network not in full_tunnel_routes)
    )
    host_routes = _own_host_routes(addresses)

    offered: list[Network] = []
    pool: list[Network] = []
    infrastructure_found: list[Network] = []
    for network in present:
        if network in full_tunnel_routes:
            continue
        if _excluded(network) or network in host_routes:
            continue
        if network.prefixlen == network.max_prefixlen and any(
            network.subnet_of(pool_network)  # type: ignore[arg-type]
            for pool_network in pool_candidates
            if pool_network.version == network.version
        ):
            # A host inside the tunnel's own pool, like OpenVPN's server tunnel
            # address in `net30`, is the gateway's own end, as the peer is.
            continue
        if network in pool_candidates:
            pool.append(network)
        elif network in declared:
            infrastructure_found.append(network)
        else:
            offered.append(network)
    return OfferClassification(
        offered=_sorted(offered),
        pool=_sorted(pool)[:MAX_POOL_NETWORKS],
        infrastructure=_sorted(infrastructure_found)[:MAX_INFRASTRUCTURE_NETWORKS],
        full_tunnel=bool(full_tunnel_routes),
        domains=tuple(sorted(set(domains))),
    )


def build_document(
    state: OfferedRoutesState, classification: OfferClassification | None = None
) -> OfferedRoutesDocument:
    """The bounded `routes-1.json` document. Only a ready offer carries values."""
    if state is not OfferedRoutesState.READY:
        return OfferedRoutesDocument(state)
    if classification is None:
        raise ValueError("a ready offer needs a classification")
    networks = classification.networks
    covered = classification.covered
    retained = networks[:MAX_OFFERED_NETWORKS]
    if len(networks) > MAX_OFFERED_NETWORKS:
        # A covered network is listed only with the network that contains it, so the
        # document stays checkable for containment after the cut. Both lists are in
        # canonical order, so those are a prefix of the covered list.
        starts = [network_sort_key(network) for network in retained]
        kept: list[Network] = []
        for network in covered:
            index = bisect.bisect_right(
                starts, (network.version, int(network.network_address), 129)
            ) - 1
            if index < 0 or not (
                retained[index].version == network.version
                and network.subnet_of(retained[index])  # type: ignore[arg-type]
            ):
                break
            kept.append(network)
        covered_listed = tuple(kept)
    else:
        covered_listed = covered
    return OfferedRoutesDocument(
        state=OfferedRoutesState.READY,
        sha256=classification.sha256,
        full_tunnel=classification.full_tunnel,
        truncated=(
            len(networks) > MAX_OFFERED_NETWORKS or len(covered) > MAX_OFFERED_NETWORKS
        ),
        count=len(networks),
        networks=retained,
        covered=covered_listed[:MAX_OFFERED_NETWORKS],
        pool=classification.pool,
        infrastructure=classification.infrastructure,
        domains=classification.domains,
    )


# --------------------------------------------------------------------- settling


RouteReader = Callable[[str], Sequence[Network]]
AddressReader = Callable[[str], InterfaceAddresses]


class OfferedRouteMonitor:
    """Turns successive reads into `settling`, `ready`, or `unavailable`.

    The agent calls `update` once per supervision cycle. Reads are cheap; the
    document is rebuilt only when the reported state or the offer changes.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        proc_root: Path = PROC_ROOT,
        read_routes: RouteReader | None = None,
        read_addresses: AddressReader | None = None,
        window: float = SETTLING_WINDOW_SECONDS,
    ) -> None:
        self._clock = clock
        self._read_routes = read_routes or (
            lambda interface: read_interface_routes(interface, proc_root)
        )
        self._read_addresses = read_addresses or (
            lambda interface: read_interface_addresses(interface, proc_root)
        )
        self._window = window
        self._candidate: OfferClassification | None = None
        self._candidate_since = 0.0
        self._document = OfferedRoutesDocument(OfferedRoutesState.UNAVAILABLE)

    @property
    def document(self) -> OfferedRoutesDocument:
        return self._document

    def summary(self) -> OfferedRoutesSummary:
        return self._document.summary()

    def mark_unavailable(self) -> OfferedRoutesDocument:
        self._candidate = None
        if self._document.state is not OfferedRoutesState.UNAVAILABLE:
            self._document = OfferedRoutesDocument(OfferedRoutesState.UNAVAILABLE)
        return self._document

    def _mark_settling(self) -> OfferedRoutesDocument:
        if self._document.state is not OfferedRoutesState.SETTLING:
            self._document = OfferedRoutesDocument(OfferedRoutesState.SETTLING)
        return self._document

    def update(
        self,
        *,
        interface: str | None,
        healthy: bool,
        running: bool = True,
        infrastructure: Iterable[Network] = (),
        domains: Iterable[str] = (),
    ) -> OfferedRoutesDocument:
        """Record one read and return the document the agent now serves.

        `running` is false once the driver is stopped or failed. While the tunnel is
        starting or reconnecting it is running but not healthy: the offer is
        `settling` and the window restarts, so a reconnect gap never becomes a ready
        offer of its own.
        """
        if not running:
            return self.mark_unavailable()
        if not healthy or not interface:
            self._candidate = None
            return self._mark_settling()
        now = self._clock()
        try:
            routes = self._read_routes(interface)
            addresses = self._read_addresses(interface)
        except OSError:
            return self.mark_unavailable()
        classification = classify_routes(routes, addresses, infrastructure, domains)
        if self._candidate is None or self._candidate.key != classification.key:
            self._candidate = classification
            self._candidate_since = now
            return self._mark_settling()
        if now - self._candidate_since < self._window:
            return self._mark_settling()
        if (
            self._document.state is not OfferedRoutesState.READY
            or self._document.sha256 != classification.sha256
            or self._document.infrastructure != classification.infrastructure
        ):
            self._document = build_document(OfferedRoutesState.READY, self._candidate)
        return self._document
