# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reviewed synchronization of the networks a connection's VPN offers.

The driver reports the networks its gateway installed on the tunnel interface. The
host never trusts that list: it validates the document, re-normalizes every value,
and filters default, loopback, link-local, multicast, and unspecified networks
again. Classification is a pure function; the manual-route invariant is enforced by
the save path under the configuration lock, never only by the interface.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .core import ROUTE_ORIGIN_VPN, Client
from .errors import RouteSyncRejectedError, RouteSyncStaleError, TunnelBoardError


Network = ipaddress.IPv4Network | ipaddress.IPv6Network
# What an offer can become a route for: a network, or the names under a DNS suffix,
# written as the wildcard domain route it is saved as ("*.corp.example.com").
Target = Network | str

# Shared with the driver contract; repeated here so the host never depends on a
# driver package being importable to bound what it accepts.
MAX_OFFERED_NETWORKS = 512
MAX_POOL_NETWORKS = 2
MAX_INFRASTRUCTURE_NETWORKS = 64
MAX_CIDR_LENGTH = 43
MAX_OFFERED_DOMAINS = 64
MAX_TARGET_LENGTH = 255

OFFER_STATES = frozenset({"settling", "ready", "unavailable"})
SYNC_MODES = ("off", "notify", "sync_automatically")
DEFAULT_SYNC_MODE = "notify"

ROW_NEW = "new"
ROW_NEW_CONFLICT = "new_conflict"
ROW_VPN_CURRENT = "vpn_current"
ROW_WITHDRAWN = "withdrawn"
ROW_COVERED_BY_MANUAL = "covered_by_manual"
ROW_MANUAL_UNOFFERED = "manual_unoffered"
ROW_IGNORED = "ignored"
ROW_TYPES = (
    ROW_WITHDRAWN,
    ROW_NEW,
    ROW_NEW_CONFLICT,
    ROW_VPN_CURRENT,
    ROW_COVERED_BY_MANUAL,
    ROW_MANUAL_UNOFFERED,
    ROW_IGNORED,
)

STATUS_UNAVAILABLE = "unavailable"
STATUS_SETTLING = "settling"
STATUS_FIRST_SYNC = "first_sync"
STATUS_CHANGES = "changes_available"
STATUS_IN_SYNC = "in_sync"
STATUS_FULL_TUNNEL = "full_tunnel"

ACTION_SYNCHRONIZED = "routes_synchronized_from_vpn"
ACTION_SYNCHRONIZED_AUTOMATICALLY = "routes_synchronized_from_vpn_automatically"
ACTION_ORIGINS_CLEARED = "route_origins_cleared"
ACTION_ORIGIN_KEPT = "route_origin_kept"
ACTION_ORIGIN_MANAGED = "route_origin_managed"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def network_sort_key(network: Network) -> tuple[int, int, int]:
    return (network.version, int(network.network_address), network.prefixlen)


def sorted_networks(networks: Iterable[Network]) -> tuple[Network, ...]:
    return tuple(sorted(set(networks), key=network_sort_key))


def parse_target(value: str) -> Target:
    """One saved or requested target; raises ValueError when it is neither kind."""
    text = value.strip()
    if not text.startswith("*."):
        return ipaddress.ip_network(text, strict=True)
    from tunnelboard_tunnel_contract import normalize_offered_domain

    domain = normalize_offered_domain(text)
    if domain is None:
        raise ValueError("the wildcard domain is not valid")
    return f"*.{domain}"


def target_sort_key(target: Target) -> tuple[int, str, tuple[int, int, int]]:
    """Domains first, by name, then networks in their canonical order."""
    if isinstance(target, str):
        return (0, target, (0, 0, 0))
    return (1, "", network_sort_key(target))


def _suffix_contains(outer: str, inner: str) -> bool:
    """Whether every name `inner` matches is also matched by the wildcard `outer`."""
    return inner == outer or inner.removeprefix("*").endswith(outer.removeprefix("*"))


def offer_fingerprint(
    offered: Iterable[Network],
    pool: Iterable[Network],
    full_tunnel: bool,
    domains: Iterable[str] = (),
) -> str:
    """The canonical fingerprint shared with the driver agent."""
    document: dict[str, object] = {
        "full_tunnel": bool(full_tunnel),
        "offered": [str(item) for item in sorted_networks(offered)],
        "pool": [str(item) for item in sorted_networks(pool)],
    }
    if names := sorted(set(domains)):
        document["domains"] = names
    encoded = json.dumps(document, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


# Ranges the host never routes from an offer. A network overlapping any of them,
# not only one starting inside it, is refused: 96.0.0.0/3 holds loopback, and
# 192.0.0.0/2 holds multicast.
_NEVER_ROUTED = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def _is_routable(network: Network) -> bool:
    """Reject what the host must never route from an offer, whatever the agent said."""
    if network.prefixlen == 0:
        return False
    return not any(
        reserved.version == network.version and reserved.overlaps(network)  # type: ignore[arg-type]
        for reserved in _NEVER_ROUTED
    )


def _is_half_default(network: Network) -> bool:
    return network.prefixlen == 1


def collapse_contained(networks: Iterable[Network]) -> tuple[tuple[Network, ...], tuple[Network, ...]]:
    """Split networks into top-level networks and those contained in another one."""
    ordered = sorted_networks(networks)
    top: list[Network] = []
    covered: list[Network] = []
    for candidate in ordered:
        if any(
            other != candidate
            and other.version == candidate.version
            and candidate.subnet_of(other)
            for other in ordered
        ):
            covered.append(candidate)
        else:
            top.append(candidate)
    return tuple(top), tuple(covered)


@dataclass(frozen=True)
class OfferSnapshot:
    """A validated, host-normalized offer."""

    state: str
    sha256: str | None
    full_tunnel: bool
    truncated: bool
    networks: tuple[Network, ...]
    covered: tuple[Network, ...] = ()
    pool: tuple[Network, ...] = ()
    infrastructure: tuple[Network, ...] = ()
    domains: tuple[str, ...] = ()

    @property
    def offered(self) -> tuple[Network, ...]:
        return sorted_networks((*self.networks, *self.covered))

    @property
    def count(self) -> int:
        return len(self.networks)

    def to_storage(self) -> dict[str, object]:
        return {
            "state": self.state,
            "sha256": self.sha256,
            "full_tunnel": self.full_tunnel,
            "truncated": self.truncated,
            "networks": [str(item) for item in self.networks],
            "covered": [str(item) for item in self.covered],
            "pool": [str(item) for item in self.pool],
            "infrastructure": [str(item) for item in self.infrastructure],
            "domains": list(self.domains),
        }

    @property
    def targets(self) -> tuple[Target, ...]:
        """Everything the operator reviews: suffixes as routes, then networks."""
        return (*(f"*.{domain}" for domain in self.domains), *self.offered)

    @classmethod
    def from_storage(cls, document: Mapping[str, Any]) -> "OfferSnapshot":
        return validate_routes_document(
            {
                "contract_version": "1",
                "state": document.get("state", "ready"),
                "sha256": document.get("sha256"),
                "full_tunnel": document.get("full_tunnel", False),
                "truncated": document.get("truncated", False),
                "count": len(document.get("networks", [])),
                "networks": document.get("networks", []),
                "covered": document.get("covered", []),
                "pool": document.get("pool", []),
                "infrastructure": document.get("infrastructure", []),
                "domains": document.get("domains", []),
            },
            verify_fingerprint=False,
        )


def _network_list(value: object, label: str, limit: int) -> list[Network]:
    if not isinstance(value, list) or len(value) > limit:
        raise TunnelBoardError(f"the offered routes {label} list is invalid")
    result: list[Network] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > MAX_CIDR_LENGTH:
            raise TunnelBoardError(f"the offered routes {label} list is invalid")
        try:
            result.append(ipaddress.ip_network(item.strip(), strict=True))
        except ValueError as error:
            raise TunnelBoardError(f"the offered routes {label} list is invalid") from error
    return result


def _domain_list(value: object) -> tuple[str, ...]:
    from tunnelboard_tunnel_contract import normalize_offered_domain

    if not isinstance(value, list) or len(value) > MAX_OFFERED_DOMAINS:
        raise TunnelBoardError("the offered routes domain list is invalid")
    for item in value:
        if not isinstance(item, str) or normalize_offered_domain(item) != item:
            raise TunnelBoardError("the offered routes domain list is invalid")
    return tuple(sorted(set(value)))


def validate_routes_document(
    document: object, *, verify_fingerprint: bool = True
) -> OfferSnapshot:
    """Validate a `routes --json` document and re-normalize every value.

    The returned snapshot never contains a default, half-default, loopback,
    link-local, multicast, or unspecified network, whatever the agent sent, and
    the containment collapse is recomputed here.
    """
    if not isinstance(document, dict):
        raise TunnelBoardError("the offered routes document must be an object")
    if verify_fingerprint:
        # The contract model checks the routes-1 schema rules first; the host then
        # re-normalizes and re-filters every value below without relying on it.
        from tunnelboard_tunnel_contract import ContractError, OfferedRoutesDocument

        try:
            OfferedRoutesDocument.from_dict(document)
        except (ContractError, TypeError, ValueError) as error:
            raise TunnelBoardError("the offered routes document is invalid") from error
    expected = {
        "contract_version", "state", "sha256", "full_tunnel", "truncated", "count",
        "networks", "covered", "pool", "infrastructure",
    }
    if set(document) - {"domains"} != expected:
        raise TunnelBoardError("the offered routes document has unexpected fields")
    if document.get("contract_version") != "1":
        raise TunnelBoardError("the offered routes document version is unsupported")
    state = document.get("state")
    if state not in OFFER_STATES:
        raise TunnelBoardError("the offered routes state is invalid")
    sha = document.get("sha256")
    if sha is not None and (not isinstance(sha, str) or not _HEX64.fullmatch(sha)):
        raise TunnelBoardError("the offered routes fingerprint is invalid")
    full_tunnel = document.get("full_tunnel")
    truncated = document.get("truncated")
    count = document.get("count")
    if not isinstance(full_tunnel, bool) or not isinstance(truncated, bool):
        raise TunnelBoardError("the offered routes flags are invalid")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise TunnelBoardError("the offered routes count is invalid")
    networks = _network_list(document.get("networks"), "network", MAX_OFFERED_NETWORKS)
    covered = _network_list(document.get("covered"), "covered", MAX_OFFERED_NETWORKS)
    pool = _network_list(document.get("pool"), "pool", MAX_POOL_NETWORKS)
    infrastructure = _network_list(
        document.get("infrastructure"), "infrastructure", MAX_INFRASTRUCTURE_NETWORKS
    )
    domains = _domain_list(document.get("domains", []))
    filtered = [
        network
        for network in (*networks, *covered)
        if _is_routable(network) and not _is_half_default(network)
    ]
    if any(_is_half_default(item) or item.prefixlen == 0 for item in (*networks, *covered)):
        full_tunnel = True
    if verify_fingerprint and sha is not None and not truncated:
        computed = offer_fingerprint(
            (*networks, *covered), pool, document["full_tunnel"], domains
        )
        if computed != sha:
            raise TunnelBoardError("the offered routes fingerprint does not match its list")
    top, contained = collapse_contained(filtered)
    return OfferSnapshot(
        state=state,
        sha256=sha,
        full_tunnel=full_tunnel,
        truncated=truncated or count > MAX_OFFERED_NETWORKS,
        networks=top,
        covered=contained,
        pool=sorted_networks(pool),
        infrastructure=sorted_networks(infrastructure),
        domains=domains,
    )


def validate_observation_summary(value: object) -> dict[str, object] | None:
    """Validate the `offered_routes` observation summary; None when unusable."""
    if not isinstance(value, Mapping):
        return None
    if set(value) != {"state", "count", "full_tunnel", "truncated", "sha256"}:
        return None
    state = value.get("state")
    count = value.get("count")
    sha = value.get("sha256")
    if state not in OFFER_STATES:
        return None
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return None
    if not isinstance(value.get("full_tunnel"), bool) or not isinstance(value.get("truncated"), bool):
        return None
    if sha is not None and (not isinstance(sha, str) or not _HEX64.fullmatch(sha)):
        return None
    return {
        "state": state,
        "count": count,
        "full_tunnel": value["full_tunnel"],
        "truncated": value["truncated"],
        "sha256": sha,
    }


# ------------------------------------------------------------------ classification


@dataclass(frozen=True)
class SyncRow:
    network: str
    type: str
    selected: bool
    conflict_owner: str | None = None
    conflict_existing: str | None = None
    host_overlap: str | None = None
    declined: bool = False
    manageable: bool = False
    covered_by: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "network": self.network,
            "kind": "domain" if self.network.startswith("*.") else "network",
            "type": self.type,
            "selected": self.selected,
            "conflict": (
                {"owner": self.conflict_owner, "existing": self.conflict_existing}
                if self.conflict_owner
                else None
            ),
            "host_overlap": self.host_overlap,
            "declined": self.declined,
            "manageable": self.manageable,
            "covered_by": self.covered_by,
        }


@dataclass(frozen=True)
class Classification:
    rows: tuple[SyncRow, ...]
    full_tunnel: bool
    empty_offer: bool
    manual_count: int
    vpn_count: int

    def of(self, kind: str) -> tuple[SyncRow, ...]:
        return tuple(row for row in self.rows if row.type == kind)

    def counts(self) -> dict[str, int]:
        result = {kind: 0 for kind in ROW_TYPES}
        for row in self.rows:
            result[row.type] += 1
        result["declined"] = sum(row.declined for row in self.rows)
        return result

    @property
    def actionable_new(self) -> tuple[SyncRow, ...]:
        return tuple(
            row
            for row in self.rows
            if row.type in {ROW_NEW, ROW_NEW_CONFLICT} and not row.declined
        )

    @property
    def severity(self) -> str:
        return "warning" if self.of(ROW_WITHDRAWN) else "info"


def _route_network(route) -> Network | None:
    if route.type not in {"network", "ip"}:
        return None
    return ipaddress.ip_network(route.value)


def _classify_domains(
    offer: OfferSnapshot,
    client: Client,
    others: Sequence[Client],
    ignored: set[Target],
    declined: set[Target],
) -> list[SyncRow]:
    """Classify the DNS suffixes of an offer, by the same rules as its networks."""
    from .core import client_routing_domains, domain_patterns_overlap

    offered = [f"*.{domain}" for domain in offer.domains]
    top = [
        item
        for item in offered
        if not any(other != item and _suffix_contains(other, item) for other in offered)
    ]
    saved = [route for route in client.routes if route.type == "domain"]
    vpn = [route.value for route in saved if route.origin == ROUTE_ORIGIN_VPN]
    manual = [
        route.value
        for route in saved
        if route.origin != ROUTE_ORIGIN_VPN and route.value.startswith("*.")
    ]

    def conflict(item: str) -> tuple[str, str] | None:
        for other in others:
            names = [alias.name for alias in other.aliases]
            if other.name != client.name:
                names += client_routing_domains(other)
            # A local alias of this same connection also claims its name.
            for existing in names:
                if domain_patterns_overlap(item, existing):
                    return other.name, existing
        return None

    rows: list[SyncRow] = []
    for item in top:
        if item in ignored:
            rows.append(SyncRow(item, ROW_IGNORED, False))
            continue
        cover = next((existing for existing in vpn if _suffix_contains(existing, item)), None)
        if cover is not None:
            rows.append(
                SyncRow(
                    item, ROW_VPN_CURRENT, False, covered_by=None if cover == item else cover
                )
            )
            continue
        cover = next(
            (existing for existing in manual if _suffix_contains(existing, item)), None
        )
        if cover is not None:
            rows.append(
                SyncRow(
                    item,
                    ROW_COVERED_BY_MANUAL,
                    False,
                    manageable=cover == item,
                    covered_by=cover,
                )
            )
            continue
        found = conflict(item)
        is_declined = item in declined
        rows.append(
            SyncRow(
                item,
                ROW_NEW_CONFLICT if found else ROW_NEW,
                not found and not is_declined,
                conflict_owner=found[0] if found else None,
                conflict_existing=found[1] if found else None,
                declined=is_declined,
            )
        )
    # As with networks, an offer that is empty altogether proves no withdrawal.
    vanished = not offer.full_tunnel and not offer.networks and not offered
    for existing in vpn:
        if existing in top:
            continue
        if vanished or any(_suffix_contains(item, existing) for item in top):
            rows.append(SyncRow(existing, ROW_VPN_CURRENT, False))
        else:
            rows.append(SyncRow(existing, ROW_WITHDRAWN, True))
    return rows


def classify(
    offer: OfferSnapshot,
    client: Client,
    others: Sequence[Client],
    *,
    ignored: Iterable[Target] = (),
    declined: Iterable[Target] = (),
    host_networks: Iterable[Network] = (),
) -> Classification:
    """Classify one connection's offer against its saved routes.

    Manual routes are only an input to coverage: no row proposes changing one.
    """
    ignored_set = set(ignored)
    declined_set = set(declined)
    host = tuple(host_networks)
    vpn_routes = [
        ipaddress.ip_network(route.value)
        for route in client.routes
        if route.type == "network" and route.origin == ROUTE_ORIGIN_VPN
    ]
    manual_routes = [
        (route, network)
        for route in client.routes
        if route.origin != ROUTE_ORIGIN_VPN and (network := _route_network(route)) is not None
    ]
    manual_count = sum(route.origin != ROUTE_ORIGIN_VPN for route in client.routes)
    rows: list[SyncRow] = []
    top, _covered = collapse_contained(offer.offered)
    full_tunnel = offer.full_tunnel
    empty_offer = not full_tunnel and not top and not offer.domains

    def conflict(network: Network) -> tuple[str, str] | None:
        for other in others:
            if other.name == client.name:
                continue
            for existing in other.subnets:
                if existing.version == network.version and existing.overlaps(network):
                    return other.name, str(existing)
        return None

    def host_overlap(network: Network) -> str | None:
        for existing in host:
            if existing.version == network.version and existing.overlaps(network):
                return str(existing)
        return None

    if not full_tunnel:
        for network in top:
            text = str(network)
            if network in ignored_set:
                rows.append(SyncRow(text, ROW_IGNORED, False))
                continue
            if network in vpn_routes:
                rows.append(SyncRow(text, ROW_VPN_CURRENT, False))
                continue
            covering = next(
                (
                    (route, existing)
                    for route, existing in manual_routes
                    if existing.version == network.version and network.subnet_of(existing)
                ),
                None,
            )
            if covering is not None:
                route, existing = covering
                rows.append(
                    SyncRow(
                        text,
                        ROW_COVERED_BY_MANUAL,
                        False,
                        manageable=existing == network and route.type == "network",
                        covered_by=str(existing),
                    )
                )
                continue
            vpn_cover = next(
                (
                    existing
                    for existing in vpn_routes
                    if existing.version == network.version and network.subnet_of(existing)
                ),
                None,
            )
            if vpn_cover is not None:
                rows.append(SyncRow(text, ROW_VPN_CURRENT, False, covered_by=str(vpn_cover)))
                continue
            found = conflict(network)
            overlap = host_overlap(network)
            is_declined = network in declined_set
            rows.append(
                SyncRow(
                    text,
                    ROW_NEW_CONFLICT if found else ROW_NEW,
                    not found and overlap is None and not is_declined,
                    conflict_owner=found[0] if found else None,
                    conflict_existing=found[1] if found else None,
                    host_overlap=overlap,
                    declined=is_declined,
                )
            )
    offered_set = set(top)
    for network in vpn_routes:
        if network in offered_set:
            continue
        inside = any(
            other.version == network.version and network.subnet_of(other) for other in top
        )
        if inside or full_tunnel or not top or offer.truncated:
            # A full tunnel still reaches every network, and an offer that empties at
            # once is far more likely a suspended client than a withdrawal. A
            # truncated offer is incomplete, so absence from it proves nothing.
            rows.append(SyncRow(str(network), ROW_VPN_CURRENT, False))
            continue
        rows.append(SyncRow(str(network), ROW_WITHDRAWN, True))
    for route, network in manual_routes:
        if route.alias:
            continue
        if any(
            other.version == network.version and other.overlaps(network) for other in top
        ):
            continue
        rows.append(SyncRow(str(network), ROW_MANUAL_UNOFFERED, False))
    domain_rows = _classify_domains(offer, client, others, ignored_set, declined_set)
    rows.extend(domain_rows)
    order = {kind: offset for offset, kind in enumerate(ROW_TYPES)}
    rows.sort(key=lambda row: (order[row.type], target_sort_key(parse_target(row.network))))
    return Classification(
        rows=tuple(rows),
        full_tunnel=full_tunnel,
        empty_offer=empty_offer,
        manual_count=manual_count,
        vpn_count=sum(route.origin == ROUTE_ORIGIN_VPN for route in client.routes),
    )


def aggregate_status(
    offer: OfferSnapshot | None,
    classification: Classification | None,
    *,
    has_baseline: bool,
    has_network_routes: bool,
    current_state: str | None,
) -> str:
    if offer is None or classification is None:
        return STATUS_SETTLING if current_state == "settling" else STATUS_UNAVAILABLE
    if current_state == "settling":
        return STATUS_SETTLING
    if offer.full_tunnel and not (
        classification.of(ROW_WITHDRAWN) or classification.actionable_new
    ):
        # A full tunnel names no networks, but it may still name DNS suffixes.
        return STATUS_FULL_TUNNEL
    if not has_baseline and not has_network_routes and classification.actionable_new:
        return STATUS_FIRST_SYNC
    if classification.of(ROW_WITHDRAWN) or classification.actionable_new:
        return STATUS_CHANGES
    return STATUS_IN_SYNC


# ------------------------------------------------------------------ route mutations


def _routes_of(document: dict[str, object], target: str) -> list[object]:
    clients = document.get("clients")
    if not isinstance(clients, list):
        raise TunnelBoardError("clients must be a JSON array")
    owner = next(
        (item for item in clients if isinstance(item, dict) and item.get("name") == target),
        None,
    )
    if owner is None:
        raise TunnelBoardError(f"unknown client: {target}")
    routes = owner.setdefault("routes", [])
    if not isinstance(routes, list):
        raise TunnelBoardError(f"client {target} has invalid route storage")
    return routes


def is_vpn_entry(entry: object) -> bool:
    return isinstance(entry, dict) and entry.get("origin") == ROUTE_ORIGIN_VPN


def manual_subsequence(routes: Sequence[object]) -> list[str]:
    """The manual routes of one connection, serialized byte for byte, in order."""
    return [
        json.dumps(entry, sort_keys=False, ensure_ascii=False, separators=(",", ":"))
        for entry in routes
        if not is_vpn_entry(entry)
    ]


def assert_manual_unchanged(before: Sequence[object], after: Sequence[object]) -> None:
    if manual_subsequence(before) != manual_subsequence(after):
        raise RouteSyncRejectedError(
            "route synchronization must not add, edit, remove, or reorder a manual route"
        )


def _entry_target(entry: object) -> Target | None:
    """The normalized target of a stored route, whatever its spelling."""
    if not isinstance(entry, dict) or entry.get("type") not in {"network", "ip", "domain"}:
        return None
    value = entry.get("value")
    if not isinstance(value, str):
        return None
    if entry["type"] == "domain":
        return value.strip().lower().rstrip(".")
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def apply_sync_to_routes(
    routes: list[object],
    *,
    add: Sequence[Target],
    remove: Sequence[Target],
) -> list[object]:
    """VPN routes after = before + add − remove; manual routes unchanged, in order."""
    remove_set = set(remove)
    result: list[object] = []
    removed = 0
    for entry in routes:
        network = _entry_target(entry)
        if network is not None and network in remove_set and is_vpn_entry(entry):
            removed += 1
            continue
        result.append(entry)
    remaining = {
        network
        for entry in result
        if is_vpn_entry(entry) and (network := _entry_target(entry)) is not None
    }
    if removed < len(remove_set) or remaining & remove_set:
        raise RouteSyncRejectedError(
            "only routes from the VPN can be removed by synchronization"
        )
    present = {
        str(network) for entry in result if (network := _entry_target(entry)) is not None
    }
    for network in add:
        text = str(network)
        if text in present:
            raise RouteSyncRejectedError("synchronization cannot add a route that already exists")
        kind = "domain" if isinstance(network, str) else "network"
        result.append({"type": kind, "value": text, "origin": ROUTE_ORIGIN_VPN})
        present.add(text)
    assert_manual_unchanged(routes, result)
    return result


def set_route_origin(routes: list[object], network: Target, origin: str | None) -> list[object]:
    """Change only the origin of one exact route; nothing else moves."""
    kind = "domain" if isinstance(network, str) else "network"
    result: list[object] = []
    found = False
    for entry in routes:
        if (
            isinstance(entry, dict)
            and entry.get("type") == kind
            and _entry_target(entry) == network
        ):
            found = True
            updated = dict(entry)
            if origin is None:
                if updated.get("origin") != ROUTE_ORIGIN_VPN:
                    raise RouteSyncRejectedError("this route is already a route added by you")
                updated.pop("origin", None)
            else:
                if updated.get("origin") == ROUTE_ORIGIN_VPN:
                    raise RouteSyncRejectedError("this route is already managed by the VPN")
                updated["origin"] = ROUTE_ORIGIN_VPN
            result.append(updated)
            continue
        result.append(entry)
    if not found:
        # No network value: this message can reach the desktop log.
        raise RouteSyncRejectedError("the route is not a route of this connection")
    return result


def clear_origins(document: dict[str, object]) -> int:
    clients = document.get("clients")
    if not isinstance(clients, list):
        raise TunnelBoardError("clients must be a JSON array")
    changed = 0
    for item in clients:
        if not isinstance(item, dict) or not isinstance(item.get("routes"), list):
            continue
        for entry in item["routes"]:
            if isinstance(entry, dict) and "origin" in entry:
                entry.pop("origin")
                changed += 1
    return changed


MAX_NOTIFIED_FINGERPRINTS = 32


@dataclass
class SyncRecord:
    """The AppData state of one connection's route synchronization."""

    client: str
    mode: str = DEFAULT_SYNC_MODE
    baseline_sha256: str | None = None
    baseline_networks: list[str] = field(default_factory=list)
    reviewed_at: str | None = None
    offer: dict[str, object] | None = None
    offer_observed_at: str | None = None
    offer_ready_since: float | None = None
    declined_sha256: str | None = None
    declined: list[str] = field(default_factory=list)
    ignored: list[str] = field(default_factory=list)
    notified_sha256: str | None = None
    notified_at: float | None = None
    last_notification_at: float | None = None
    changing: bool = False
    unavailable_image: bool = False
    auto_synchronized_sha256: str | None = None
    connected_to_ready_seconds: float | None = None
    largest_offer: int = 0
    connected_at: float | None = None
    ready_measured: bool = False
    recent_fingerprints: list[list[object]] = field(default_factory=list)
    # Every fingerprint already notified, most recent last, so an offer that comes
    # back to one (B, C, B) is not notified for it twice.
    notified_fingerprints: list[str] = field(default_factory=list)

    def remember_notified(self, sha256: str | None) -> None:
        if sha256 is None:
            return
        self.notified_sha256 = sha256
        kept = [item for item in self.notified_fingerprints if item != sha256]
        self.notified_fingerprints = [*kept, sha256][-MAX_NOTIFIED_FINGERPRINTS:]

    def was_notified(self, sha256: str | None) -> bool:
        return sha256 is not None and (
            sha256 == self.notified_sha256 or sha256 in self.notified_fingerprints
        )

    def offer_snapshot(self) -> OfferSnapshot | None:
        if not self.offer:
            return None
        try:
            return OfferSnapshot.from_storage(self.offer)
        except TunnelBoardError:
            return None

    def declined_networks(self, sha256: str | None) -> tuple[Target, ...]:
        if sha256 is None or sha256 != self.declined_sha256:
            return ()
        return tuple(parse_target(item) for item in self.declined)

    def declined_networks_text(self, sha256: str | None) -> list[str]:
        return list(self.declined) if sha256 is not None and sha256 == self.declined_sha256 else []

    def ignored_networks(self) -> tuple[Target, ...]:
        return tuple(parse_target(item) for item in self.ignored)


# ------------------------------------------------------------------ persistence

MAX_ROUTE_SYNC_EVENTS = 200
EVENT_CHANGES_DETECTED = "route_sync.changes_detected"
EVENT_REVIEWED = "route_sync.reviewed"
EVENT_AUTO_SYNCHRONIZED = "route_sync.auto_synchronized"
EVENT_ORIGIN_CHANGED = "route_sync.origin_changed"
EVENT_UNAVAILABLE_IMAGE = "route_sync.unavailable_image"


class RouteSyncStore:
    """Per-connection observation and review state in the AppData database.

    Route origins live in `clients.json`; this store only remembers what was
    observed and reviewed. Events carry counts only, never network values.
    """

    def __init__(self, path) -> None:
        import sqlite3
        import threading

        self._sqlite3 = sqlite3
        self.path = path
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = self._sqlite3.connect(self.path, timeout=10)
        connection.row_factory = self._sqlite3.Row
        return connection

    def _initialize(self) -> None:
        from contextlib import closing

        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS route_sync (
                    client TEXT PRIMARY KEY,
                    record_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS route_sync_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    counts_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def get(self, client: str) -> SyncRecord:
        from contextlib import closing

        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT record_json FROM route_sync WHERE client = ?", (client,)
            ).fetchone()
        return self._decode(client, row)

    @staticmethod
    def _decode(client: str, row) -> SyncRecord:
        if row is None:
            return SyncRecord(client)
        try:
            document = json.loads(row["record_json"])
        except (TypeError, json.JSONDecodeError):
            return SyncRecord(client)
        known = set(SyncRecord.__dataclass_fields__)
        values = {key: value for key, value in document.items() if key in known}
        values["client"] = client
        record = SyncRecord(**values)
        if record.mode not in SYNC_MODES:
            record.mode = DEFAULT_SYNC_MODE
        return record

    @staticmethod
    def _write(connection, record: SyncRecord) -> None:
        from dataclasses import asdict

        from .routing_history import utc_now

        encoded = json.dumps(asdict(record), separators=(",", ":"), sort_keys=True)
        connection.execute(
            """INSERT INTO route_sync (client, record_json, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(client) DO UPDATE SET record_json = excluded.record_json,
            updated_at = excluded.updated_at""",
            (record.client, encoded, utc_now()),
        )

    def put(self, record: SyncRecord) -> SyncRecord:
        from contextlib import closing

        with self._lock, closing(self._connect()) as connection, connection:
            self._write(connection, record)
        return record

    def update(self, client: str, change) -> SyncRecord:
        """Read, change, and write one record in a single write transaction.

        `BEGIN IMMEDIATE` takes the database write lock before the read, so another
        process (the CLI beside the application) cannot interleave its own update
        and lose this one, or have this one lose its.
        """
        from contextlib import closing

        with self._lock, closing(self._connect()) as connection:
            connection.isolation_level = None
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT record_json FROM route_sync WHERE client = ?", (client,)
                ).fetchone()
                record = self._decode(client, row)
                change(record)
                self._write(connection, record)
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise
        return record

    def delete(self, client: str) -> None:
        from contextlib import closing

        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute("DELETE FROM route_sync WHERE client = ?", (client,))
            connection.execute("DELETE FROM route_sync_events WHERE client = ?", (client,))

    def clients(self) -> tuple[str, ...]:
        from contextlib import closing

        with self._lock, closing(self._connect()) as connection:
            return tuple(row[0] for row in connection.execute("SELECT client FROM route_sync"))

    def record_event(
        self, client: str, kind: str, severity: str, counts: Mapping[str, int]
    ) -> None:
        """Record an incident event; only integer counts are accepted."""
        from contextlib import closing

        from .routing_history import utc_now

        safe = {
            str(key): int(value)
            for key, value in counts.items()
            if isinstance(value, int) and not isinstance(value, bool)
        }
        with self._lock, closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO route_sync_events (client, kind, severity, counts_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (client, kind, severity, json.dumps(safe, sort_keys=True), utc_now()),
            )
            connection.execute(
                "DELETE FROM route_sync_events WHERE id NOT IN (SELECT id FROM route_sync_events "
                "ORDER BY id DESC LIMIT ?)",
                (MAX_ROUTE_SYNC_EVENTS,),
            )

    def events(self, client: str | None = None, *, limit: int = 20) -> list[dict[str, object]]:
        from contextlib import closing

        query = "SELECT client, kind, severity, counts_json, created_at FROM route_sync_events"
        parameters: tuple[object, ...] = ()
        if client is not None:
            query += " WHERE client = ?"
            parameters = (client,)
        query += " ORDER BY id DESC LIMIT ?"
        with self._lock, closing(self._connect()) as connection:
            rows = connection.execute(query, (*parameters, max(1, min(limit, 100)))).fetchall()
        return [
            {
                "connection": row["client"],
                "kind": row["kind"],
                "severity": row["severity"],
                "counts": json.loads(row["counts_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
