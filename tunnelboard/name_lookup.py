# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Find which connected VPN knows an address, for an operator who does not.

The evidence is DNS alone. A name need not answer HTTP, or anything else, to exist,
and a port that happens to be closed says nothing about who owns the name.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace

from tunnelboard_tunnel_contract import TUNNEL_DNS_ADDRESS, is_registry_suffix

from .core import Client, Settings, vpn_lookup_networks
from .destination_diagnostics import (
    DefaultHostProbe,
    DefaultRouteIntentInspector,
    HostDnsResult,
    HostProbe,
    parse_destination,
)
from .errors import TunnelBoardError
from .localization import Message
from .network_probes import dns_query_via_socks_endpoint


LOOKUP_TIMEOUT = 4.0
MAX_PARALLEL_LOOKUPS = 8

STATE_FOUND = "found"
STATE_UNKNOWN = "unknown"
STATE_UNAVAILABLE = "unavailable"

Query = Callable[[Client, str], tuple[str, ...]]


@dataclass(frozen=True)
class LookupResult:
    connection: str
    state: str
    # Automatic lookup already uses this answer: it needs no further route once
    # routes are applied.
    routed: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def query_tunnel_dns(client: Client, hostname: str) -> tuple[str, ...]:
    """The addresses this connection's own DNS has for a name; empty when none.

    Raises when the connection did not answer, which is not the same as "no".
    """
    found: list[str] = []
    failure: Exception | None = None
    answered = False
    for query_type in (1, 28):
        try:
            addresses, _aliases = dns_query_via_socks_endpoint(
                client.socks_port,
                client.internal_dns or TUNNEL_DNS_ADDRESS,
                hostname,
                query_type,
                timeout=LOOKUP_TIMEOUT,
            )
        except (OSError, TunnelBoardError) as error:
            failure = error
            if isinstance(error, ConnectionRefusedError):
                break
            continue
        answered = True
        found.extend(addresses)
    if not answered:
        raise TunnelBoardError("the connection did not answer") from failure
    return tuple(dict.fromkeys(found))


def inside_networks(client: Client, addresses: Sequence[str]) -> bool:
    networks = [ipaddress.ip_network(item) for item in vpn_lookup_networks(client)]
    return any(
        address.version == network.version and address in network
        for address in map(ipaddress.ip_address, addresses)
        for network in networks
    )


def suggested_suffix(hostname: str) -> str | None:
    """The wildcard that covers this name and its siblings, unless it is too broad."""
    parent = hostname.partition(".")[2]
    if not parent or is_registry_suffix(parent):
        return None
    return f"*.{parent}"


class NameLookupService:
    def __init__(
        self,
        *,
        query: Query = query_tunnel_dns,
        host: HostProbe | None = None,
    ) -> None:
        self.query = query
        self.host = host or DefaultHostProbe()

    def lookup(self, settings: Settings, value: str) -> dict[str, object]:
        destination = parse_destination(value)
        if destination.host_is_address:
            raise TunnelBoardError(
                "an IP address has no name to look up",
                operator_message=Message("error.name_lookup_address", {}),
            )
        hostname = destination.host
        owner = DefaultRouteIntentInspector().inspect(settings, destination).client
        clients = settings.clients
        with ThreadPoolExecutor(
            max_workers=max(1, min(MAX_PARALLEL_LOOKUPS, len(clients) + 1)),
            thread_name_prefix="name-lookup",
        ) as pool:
            reachable = pool.submit(self._resolves_here, hostname)
            results = list(
                pool.map(lambda client: self._ask(client, hostname), clients)
            )
            here = reachable.result()
        # Automatic lookup keeps a public answer and refuses to choose between
        # connections that both prove the name. Then only a route settles it.
        proven = sum(item.routed for item in results)
        results = [
            replace(
                item,
                routed=item.routed
                and settings.vpn_name_lookup
                and proven == 1
                and (not here.address_count or inside_networks(client, here.addresses)),
            )
            for client, item in zip(clients, results, strict=True)
        ]
        return {
            "host": hostname,
            "owner": owner.name if owner else None,
            "resolves_here": here.address_count > 0,
            "suffix": suggested_suffix(hostname),
            "results": [result.to_dict() for result in results],
        }

    def _resolves_here(self, hostname: str) -> HostDnsResult:
        try:
            return self.host.dns(hostname, LOOKUP_TIMEOUT)
        except (OSError, TunnelBoardError):
            return HostDnsResult(0)

    def _ask(self, client: Client, hostname: str) -> LookupResult:
        try:
            addresses = self.query(client, hostname)
        except (OSError, TunnelBoardError):
            return LookupResult(client.name, STATE_UNAVAILABLE)
        if not addresses:
            return LookupResult(client.name, STATE_UNKNOWN)
        return LookupResult(
            client.name, STATE_FOUND, routed=inside_networks(client, addresses)
        )
