# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Typed wire models shared by the host adapter and every driver agent.

This module is the only code both sides import, so it stays free of I/O, of
third-party dependencies, and of vendor knowledge. Everything here is part of the
versioned wire format: changing a field is a contract change for every image.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import json
import math
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Mapping, Sequence


CONTRACT_VERSION = "1"

# The container side of the seam. Every driver publishes here and the host maps it
# to the per-client loopback port; neither side may pick a different number.
CONTAINER_SOCKS_PORT = 1080
CONFIG_MOUNT = "/tunnelboard/config"
RUNTIME_DIRECTORY = "/run/tunnelboard"
CONTROL_SOCKET = f"{RUNTIME_DIRECTORY}/control.sock"

CLIENT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
DRIVER_KIND_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
CHALLENGE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
SHA256_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
MESSAGE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
SAFE_MESSAGE_ARGUMENT_NAMES = frozenset(
    {"count", "driver", "duration", "exit_code", "port", "state", "version"}
)
MAX_MESSAGE_CODE_LENGTH = 96
MAX_MESSAGE_ARGUMENTS = 8
MAX_MESSAGE_ARGUMENT_STRING_LENGTH = 80
MAX_MESSAGE_PAYLOAD_BYTES = 1024
# What an approved endpoint is for. Every endpoint is a kill-switch hole either way;
# the role only tells the driver which holes reach which service. `gateway` carries
# the tunnel. `identity` is a sign-in service the driver itself must call before or
# beside the tunnel, such as a token endpoint: the host resolved its name, so the
# driver connects to exactly these addresses and keeps the real name for TLS.
ENDPOINT_ROLE_GATEWAY = "gateway"
ENDPOINT_ROLE_IDENTITY = "identity"
ENDPOINT_ROLES = frozenset({ENDPOINT_ROLE_GATEWAY, ENDPOINT_ROLE_IDENTITY})

# Bounds of the `routes --json` document (`routes-1.json`). The fingerprint always
# covers the complete offer, so a truncated list still changes when the offer does.
MAX_OFFERED_NETWORKS = 512
MAX_POOL_NETWORKS = 2
MAX_INFRASTRUCTURE_NETWORKS = 64
MAX_CIDR_LENGTH = 43
MAX_OFFERED_DOMAINS = 64
MAX_DOMAIN_LENGTH = 253

# The address, inside every driver container, at which the agent answers DNS with
# the resolvers the tunnel itself supplied. It is a documentation address (RFC 5737),
# so it is never a destination a VPN routes, and it is reachable only through the
# driver's own SOCKS5 endpoint, on TCP port 53.
TUNNEL_DNS_ADDRESS = "192.0.2.53"
TUNNEL_DNS_PORT = 53


class ContractError(ValueError):
    """A payload did not satisfy the versioned wire format."""


class TunnelState(str, Enum):
    """The common observation model every driver maps its vendor state onto."""

    STOPPED = "stopped"
    STARTING = "starting"
    AUTH_REQUIRED = "auth_required"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    FAILED = "failed"
    STOPPING = "stopping"
    UNKNOWN = "unknown"


class AuthMethod(str, Enum):
    """The closed set of authentication methods a driver may declare."""

    PASSWORD = "password"
    CERTIFICATE = "certificate"
    OTP = "otp"
    SAML = "saml"
    # OAuth 2.0 authorization code with PKCE, which is what Microsoft Entra ID
    # actually speaks. It is kept distinct from `saml` rather than folded into it
    # because the value is written into clients.json and published by the API:
    # calling an OAuth flow "saml" would be a durable factual error in the
    # operator's own configuration, for no gain.
    OIDC = "oidc"
    # OAuth 2.0 device authorization. The browser receives a short-lived public
    # user code while the client polls the authorization server inside its own
    # container; no callback listener or submitted secret crosses the boundary.
    DEVICE = "device"

    @property
    def interactive(self) -> bool:
        """Whether using this method can pause an operation for the operator.

        Derived rather than declared: `interactive_auth` was removed from the
        capability declaration precisely because it is a property of the method.
        """
        return self in {
            AuthMethod.OTP,
            AuthMethod.SAML,
            AuthMethod.OIDC,
            AuthMethod.DEVICE,
        }


class ErrorCode(str, Enum):
    """Stable codes the driver boundary emits instead of raw vendor errors.

    Raw D-Bus, openfortivpn, pppd, nftables, and proxy failures are sanitized into
    one of these before they can reach the API or the UI.
    """

    NONE = "none"
    CONFIG_INVALID = "config_invalid"
    ENDPOINT_UNREACHABLE = "endpoint_unreachable"
    CERTIFICATE_REJECTED = "certificate_rejected"
    CREDENTIALS_REJECTED = "credentials_rejected"
    AUTH_TIMEOUT = "auth_timeout"
    AUTH_CANCELLED = "auth_cancelled"
    TUNNEL_SETUP_FAILED = "tunnel_setup_failed"
    TUNNEL_LOST = "tunnel_lost"
    KILLSWITCH_FAILED = "killswitch_failed"
    PROXY_FAILED = "proxy_failed"
    VENDOR_PROCESS_FAILED = "vendor_process_failed"
    UNSUPPORTED_PROFILE = "unsupported_profile"
    INTERNAL = "internal"


class OfferedRoutesState(str, Enum):
    """Whether the networks offered through the tunnel can be compared yet.

    Only a `ready` offer carries a fingerprint. `settling` covers the window in
    which a gateway is still installing routes, or a reconnect has briefly emptied
    them; `unavailable` means the driver is not running a tunnel or cannot read its
    own routing table.
    """

    SETTLING = "settling"
    READY = "ready"
    UNAVAILABLE = "unavailable"


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def network_sort_key(network: Network) -> tuple[int, int, int]:
    """The one canonical order of networks: version, address, prefix length."""
    return (network.version, int(network.network_address), network.prefixlen)


_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Second-level labels registries sell names under, as in `com.br` or `co.uk`. A
# gateway that names one of them would claim every site registered below it.
_REGISTRY_LABELS = frozenset(
    {"ac", "co", "com", "edu", "gob", "gov", "gouv", "mil", "net", "ne", "nom", "or", "org"}
)
_UNUSABLE_TOP_LEVELS = frozenset({"arpa", "invalid", "localhost", "onion"})


def is_registry_suffix(domain: str) -> bool:
    """Whether names are registered directly under `domain`, so it names no owner."""
    labels = domain.split(".")
    return len(labels) < 2 or (
        len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _REGISTRY_LABELS
    )


def normalize_offered_domain(value: Any) -> str | None:
    """One DNS suffix a gateway announced, canonical, or None when it is unusable.

    Gateways spell a suffix as `corp.example.com`, `.corp.example.com`,
    `*.corp.example.com`, or `~corp.example.com`; all of them mean the same names.
    A suffix too broad to belong to one organization is refused.
    """
    if not isinstance(value, str):
        return None
    text = value.strip().removeprefix("~").removeprefix("*").strip(".").lower()
    if not text:
        return None
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    labels = text.split(".")
    if (
        len(text) > MAX_DOMAIN_LENGTH
        or not all(_DOMAIN_LABEL_RE.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
        or labels[-1] in _UNUSABLE_TOP_LEVELS
        or is_registry_suffix(text)
    ):
        return None
    return text


def offered_routes_fingerprint(
    offered: Sequence[Network],
    pool: Sequence[Network],
    full_tunnel: bool,
    domains: Sequence[str] = (),
) -> str:
    """SHA-256 of the canonical offer, computed before collapse and truncation.

    The agent and the host compute it identically, so a document whose lists are
    complete can be checked against the fingerprint it claims. Domains enter it only
    when there are any, so an offer without them keeps the fingerprint it had before
    drivers reported them.
    """
    document: dict[str, Any] = {
        "full_tunnel": bool(full_tunnel),
        "offered": [str(item) for item in sorted(set(offered), key=network_sort_key)],
        "pool": [str(item) for item in sorted(set(pool), key=network_sort_key)],
    }
    if domains:
        document["domains"] = sorted(set(domains))
    canonical = json.dumps(document, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise ContractError(f"{label} must be a boolean")
    return value


def _require_count(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ContractError(f"{label} must be a non-negative integer")
    return value


def _require_offered_state(value: Any, label: str) -> OfferedRoutesState:
    try:
        return OfferedRoutesState(value)
    except ValueError as error:
        raise ContractError(f"{label} is not a known state: {value!r}") from error


def _require_digest(value: Any, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not SHA256_DIGEST_RE.fullmatch(value):
        raise ContractError(f"{label} must be a lowercase SHA-256 hex digest")
    return value


def _require_network(value: Any, label: str) -> Network:
    """Parse one canonical CIDR string; host bits and loose spellings are refused."""
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return value
    if not isinstance(value, str) or not value or len(value) > MAX_CIDR_LENGTH:
        raise ContractError(f"{label} must be a CIDR string")
    if "/" not in value:
        raise ContractError(f"{label} must carry a prefix length")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise ContractError(f"{label} is not a valid network") from error
    if str(network) != value:
        raise ContractError(f"{label} is not in canonical form")
    return network


def _require_network_list(
    value: Any, label: str, limit: int, *, routable: bool = False
) -> tuple[Network, ...]:
    if isinstance(value, tuple):
        value = list(value)
    if not isinstance(value, list):
        raise ContractError(f"{label} must be an array")
    if len(value) > limit:
        raise ContractError(f"{label} has more than {limit} entries")
    networks = tuple(
        _require_network(item, f"{label}[{offset}]") for offset, item in enumerate(value)
    )
    keys = [network_sort_key(network) for network in networks]
    if keys != sorted(set(keys)):
        raise ContractError(f"{label} must be sorted and free of duplicates")
    for offset, network in enumerate(networks):
        if network.prefixlen == 0:
            raise ContractError(f"{label}[{offset}] is a default route")
        if routable and (
            network.network_address.is_unspecified
            or network.is_loopback
            or network.is_link_local
            or network.is_multicast
        ):
            raise ContractError(f"{label}[{offset}] is not a routable network")
    return networks


def _require_domain_list(value: Any, label: str) -> tuple[str, ...]:
    if isinstance(value, tuple):
        value = list(value)
    if not isinstance(value, list):
        raise ContractError(f"{label} must be an array")
    if len(value) > MAX_OFFERED_DOMAINS:
        raise ContractError(f"{label} has more than {MAX_OFFERED_DOMAINS} entries")
    for offset, item in enumerate(value):
        if not isinstance(item, str) or normalize_offered_domain(item) != item:
            raise ContractError(f"{label}[{offset}] is not a canonical DNS suffix")
    if value != sorted(set(value)):
        raise ContractError(f"{label} must be sorted and free of duplicates")
    return tuple(value)


@dataclass(frozen=True)
class OfferedRoutesSummary:
    """The observation's view of the offer: a fingerprint, never a network value.

    The observation reaches operation records and the UI status stream, so it
    carries counts and a hash only. The networks themselves travel exclusively in
    the `routes --json` document, fetched when the fingerprint is new.
    """

    state: OfferedRoutesState
    count: int = 0
    full_tunnel: bool = False
    truncated: bool = False
    sha256: str | None = None

    def __post_init__(self) -> None:
        label = "offered_routes"
        object.__setattr__(
            self, "state", _require_offered_state(self.state, f"{label}.state")
        )
        _require_count(self.count, f"{label}.count")
        _require_bool(self.full_tunnel, f"{label}.full_tunnel")
        _require_bool(self.truncated, f"{label}.truncated")
        _require_digest(self.sha256, f"{label}.sha256")
        _require_state_consistency(
            label,
            self.state,
            self.sha256,
            count=self.count,
            full_tunnel=self.full_tunnel,
            truncated=self.truncated,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "count": self.count,
            "full_tunnel": self.full_tunnel,
            "truncated": self.truncated,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(
        cls, payload: Any, label: str = "offered_routes"
    ) -> "OfferedRoutesSummary":
        data = _require_mapping(payload, label)
        expected = {"state", "count", "full_tunnel", "truncated", "sha256"}
        if set(data) != expected:
            raise ContractError(f"{label} must contain exactly {sorted(expected)}")
        return cls(
            state=_require_offered_state(data["state"], f"{label}.state"),
            count=_require_count(data["count"], f"{label}.count"),
            full_tunnel=_require_bool(data["full_tunnel"], f"{label}.full_tunnel"),
            truncated=_require_bool(data["truncated"], f"{label}.truncated"),
            sha256=_require_digest(data["sha256"], f"{label}.sha256"),
        )


def _require_state_consistency(
    label: str,
    state: OfferedRoutesState,
    sha256: str | None,
    *,
    count: int,
    full_tunnel: bool,
    truncated: bool,
    lists_empty: bool = True,
) -> None:
    """Only a ready offer has values; anything else is an explicit absence."""
    if state is OfferedRoutesState.READY:
        if sha256 is None:
            raise ContractError(f"{label}.sha256 is required when the offer is ready")
        return
    if sha256 is not None:
        raise ContractError(f"{label}.sha256 must be null unless the offer is ready")
    if count or full_tunnel or truncated or not lists_empty:
        raise ContractError(f"{label} carries values only when the offer is ready")


@dataclass(frozen=True)
class OfferedRoutesDocument:
    """The bounded `routes --json` document, validated as `routes-1.json`.

    `networks` holds the top-level offered networks after containment collapse,
    `covered` the offered networks contained in one of them, `pool` the tunnel's
    own address pool, and `infrastructure` the routes the driver declared as its
    own control plane. `domains` holds the DNS suffixes the gateway announced and is
    absent from the document when it announced none. `count` is the number of top-level networks before
    truncation, and the fingerprint covers the complete offer.
    """

    state: OfferedRoutesState
    sha256: str | None = None
    full_tunnel: bool = False
    truncated: bool = False
    count: int = 0
    networks: tuple[Network, ...] = ()
    covered: tuple[Network, ...] = ()
    pool: tuple[Network, ...] = ()
    infrastructure: tuple[Network, ...] = ()
    domains: tuple[str, ...] = ()
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        label = "routes"
        _require_version(self.contract_version, f"{label}.contract_version")
        object.__setattr__(
            self, "state", _require_offered_state(self.state, f"{label}.state")
        )
        _require_digest(self.sha256, f"{label}.sha256")
        _require_bool(self.full_tunnel, f"{label}.full_tunnel")
        _require_bool(self.truncated, f"{label}.truncated")
        _require_count(self.count, f"{label}.count")
        for name, limit, routable in (
            ("networks", MAX_OFFERED_NETWORKS, True),
            ("covered", MAX_OFFERED_NETWORKS, True),
            ("pool", MAX_POOL_NETWORKS, False),
            ("infrastructure", MAX_INFRASTRUCTURE_NETWORKS, False),
        ):
            object.__setattr__(
                self,
                name,
                _require_network_list(
                    getattr(self, name), f"{label}.{name}", limit, routable=routable
                ),
            )
        object.__setattr__(
            self, "domains", _require_domain_list(self.domains, f"{label}.domains")
        )
        _require_state_consistency(
            label,
            self.state,
            self.sha256,
            count=self.count,
            full_tunnel=self.full_tunnel,
            truncated=self.truncated,
            lists_empty=not (
                self.networks
                or self.covered
                or self.pool
                or self.infrastructure
                or self.domains
            ),
        )
        if self.count < len(self.networks):
            raise ContractError(f"{label}.count is smaller than the network list")
        if self.truncated:
            # Only a list that reached its bound can have been cut, and the order,
            # overlap, and containment checks below still hold for what remains.
            networks_cut = (
                self.count > MAX_OFFERED_NETWORKS
                and len(self.networks) == MAX_OFFERED_NETWORKS
            )
            covered_cut = (
                self.count == len(self.networks)
                and len(self.covered) == MAX_OFFERED_NETWORKS
            )
            if not (networks_cut or covered_cut):
                raise ContractError(f"{label}.truncated is set on lists below the limit")
        elif self.count != len(self.networks):
            raise ContractError(f"{label}.count differs from an untruncated network list")
        # Both lists are sorted, and two networks are either nested or disjoint, so
        # one pass and one bisection per entry decide containment for 512 entries
        # without a quadratic scan.
        previous: Network | None = None
        for offset, network in enumerate(self.networks):
            if (
                previous is not None
                and previous.version == network.version
                and network.network_address <= previous.broadcast_address  # type: ignore[operator]
            ):
                raise ContractError(
                    f"{label}.networks[{offset}] is contained in another network"
                )
            previous = network
        starts = [network_sort_key(network) for network in self.networks]
        for offset, network in enumerate(self.covered):
            index = bisect.bisect_right(
                starts, (network.version, int(network.network_address), 129)
            ) - 1
            container = self.networks[index] if index >= 0 else None
            if (
                container is None
                or container == network
                or container.version != network.version
                or not network.subnet_of(container)  # type: ignore[arg-type]
            ):
                raise ContractError(
                    f"{label}.covered[{offset}] is not contained in an offered network"
                )
        if self.state is OfferedRoutesState.READY and not self.truncated:
            expected = offered_routes_fingerprint(
                (*self.networks, *self.covered),
                self.pool,
                self.full_tunnel,
                self.domains,
            )
            if expected != self.sha256:
                raise ContractError(f"{label}.sha256 does not match the offered networks")

    def summary(self) -> OfferedRoutesSummary:
        return OfferedRoutesSummary(
            state=self.state,
            count=self.count,
            full_tunnel=self.full_tunnel,
            truncated=self.truncated,
            sha256=self.sha256,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "state": self.state.value,
            "sha256": self.sha256,
            "full_tunnel": self.full_tunnel,
            "truncated": self.truncated,
            "count": self.count,
            "networks": [str(item) for item in self.networks],
            "covered": [str(item) for item in self.covered],
            "pool": [str(item) for item in self.pool],
            "infrastructure": [str(item) for item in self.infrastructure],
            **({"domains": list(self.domains)} if self.domains else {}),
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "routes") -> "OfferedRoutesDocument":
        data = _require_mapping(payload, label)
        expected = {
            "contract_version",
            "state",
            "sha256",
            "full_tunnel",
            "truncated",
            "count",
            "networks",
            "covered",
            "pool",
            "infrastructure",
        }
        if set(data) - {"domains"} != expected:
            raise ContractError(f"{label} must contain exactly {sorted(expected)}")
        return cls(
            contract_version=_require_version(
                data["contract_version"], f"{label}.contract_version"
            ),
            state=_require_offered_state(data["state"], f"{label}.state"),
            sha256=_require_digest(data["sha256"], f"{label}.sha256"),
            full_tunnel=_require_bool(data["full_tunnel"], f"{label}.full_tunnel"),
            truncated=_require_bool(data["truncated"], f"{label}.truncated"),
            count=_require_count(data["count"], f"{label}.count"),
            networks=_require_network_list(
                data["networks"], f"{label}.networks", MAX_OFFERED_NETWORKS, routable=True
            ),
            covered=_require_network_list(
                data["covered"], f"{label}.covered", MAX_OFFERED_NETWORKS, routable=True
            ),
            pool=_require_network_list(data["pool"], f"{label}.pool", MAX_POOL_NETWORKS),
            infrastructure=_require_network_list(
                data["infrastructure"],
                f"{label}.infrastructure",
                MAX_INFRASTRUCTURE_NETWORKS,
            ),
            domains=_require_domain_list(data.get("domains", []), f"{label}.domains"),
        )


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContractError(f"{label} must be an object")
    return value


def _require_str(value: Any, label: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{label} must be a non-empty string")
    text = value.strip()
    if pattern is not None and not pattern.fullmatch(text):
        raise ContractError(f"{label} has an invalid value")
    return text


def _require_port(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ContractError(f"{label} must be a port between 1 and 65535")
    return value


def _require_int(value: Any, label: str, minimum: int = 0) -> int:
    # Exactly an integer: `int()` would accept "2", True and 1.5, and raise a plain
    # ValueError for "many" that a caller catching ContractError does not expect.
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ContractError(f"{label} must be an integer of at least {minimum}")
    return value


def _require_version(value: Any, label: str) -> str:
    version = _require_str(value, label)
    if version != CONTRACT_VERSION:
        raise ContractError(
            f"{label} is {version!r}; this build implements contract version "
            f"{CONTRACT_VERSION!r}"
        )
    return version


def _require_message_code(value: Any, label: str) -> str:
    code = _require_str(value, label, MESSAGE_CODE_RE)
    if len(code) > MAX_MESSAGE_CODE_LENGTH:
        raise ContractError(f"{label} is too long")
    return code


def _require_message_arguments(value: Any, label: str) -> dict[str, Any]:
    data = _require_mapping(value, label)
    if len(data) > MAX_MESSAGE_ARGUMENTS:
        raise ContractError(f"{label} has too many fields")
    clean: dict[str, Any] = {}
    for name, argument in data.items():
        if name not in SAFE_MESSAGE_ARGUMENT_NAMES:
            raise ContractError(f"{label} contains an unreviewed field")
        if not isinstance(argument, (str, int, float, bool)):
            raise ContractError(f"{label}.{name} must be a scalar value")
        if isinstance(argument, str) and len(argument) > MAX_MESSAGE_ARGUMENT_STRING_LENGTH:
            raise ContractError(f"{label}.{name} is too long")
        if isinstance(argument, float) and not math.isfinite(argument):
            raise ContractError(f"{label}.{name} must be finite")
        clean[name] = argument
    if len(json.dumps(clean, ensure_ascii=False).encode("utf-8")) > MAX_MESSAGE_PAYLOAD_BYTES:
        raise ContractError(f"{label} is too large")
    return clean


@dataclass(frozen=True)
class ValidationWarning:
    """A non-fatal finding from driver configuration validation."""

    code: str
    message_code: str
    message_arguments: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_message_code(self.message_code, "warning.message_code")
        object.__setattr__(
            self,
            "message_arguments",
            _require_message_arguments(self.message_arguments, "warning.message_arguments"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Endpoint:
    """One approved VPN endpoint the kill switch may open a hole for.

    Addresses, not hostnames: the firewall is installed before any name can be
    resolved, so the host resolves them and the driver only widens its policy to
    exactly what it was given.
    """

    address: str
    port: int
    protocol: str = "tcp"
    # Added within contract version 1. A document without it means `gateway`, which
    # is how every endpoint was treated before the field existed, and an older agent
    # ignores it, so neither side of a mixed host and image fails because of it.
    role: str = ENDPOINT_ROLE_GATEWAY

    def __post_init__(self) -> None:
        try:
            ipaddress.ip_address(self.address)
        except ValueError as error:
            raise ContractError(
                f"endpoint address must be a literal IP: {self.address!r}"
            ) from error
        _require_port(self.port, "endpoint.port")
        if self.protocol not in {"tcp", "udp"}:
            raise ContractError("endpoint.protocol must be tcp or udp")
        if self.role not in ENDPOINT_ROLES:
            raise ContractError("endpoint.role must be gateway or identity")

    @property
    def version(self) -> int:
        return ipaddress.ip_address(self.address).version

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: Any, label: str = "endpoint") -> "Endpoint":
        data = _require_mapping(payload, label)
        return cls(
            address=_require_str(data.get("address"), f"{label}.address"),
            port=_require_port(data.get("port"), f"{label}.port"),
            protocol=str(data.get("protocol", "tcp")),
            role=str(data.get("role", ENDPOINT_ROLE_GATEWAY)),
        )


@dataclass(frozen=True)
class Capabilities:
    """What the host cannot already know and what actually varies per driver.

    Isolation and the kill switch are absent on purpose: they are mandatory
    contract requirements, not declarations a driver may opt out of.
    """

    kind: str
    auth_methods: tuple[AuthMethod, ...]
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_str(self.kind, "capabilities.kind", DRIVER_KIND_RE)
        _require_version(self.contract_version, "capabilities.contract_version")
        if not self.auth_methods:
            raise ContractError("capabilities.auth_methods must not be empty")
        if len(set(self.auth_methods)) != len(self.auth_methods):
            raise ContractError("capabilities.auth_methods contains duplicates")

    def supports(self, method: AuthMethod) -> bool:
        return method in self.auth_methods

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "kind": self.kind,
            "auth_methods": [method.value for method in self.auth_methods],
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "capabilities") -> "Capabilities":
        data = _require_mapping(payload, label)
        raw_methods = data.get("auth_methods")
        if not isinstance(raw_methods, list):
            raise ContractError(f"{label}.auth_methods must be an array")
        methods: list[AuthMethod] = []
        for offset, value in enumerate(raw_methods):
            try:
                methods.append(AuthMethod(value))
            except ValueError as error:
                raise ContractError(
                    f"{label}.auth_methods[{offset}] is not a known method: {value!r}"
                ) from error
        return cls(
            kind=_require_str(data.get("kind"), f"{label}.kind", DRIVER_KIND_RE),
            auth_methods=tuple(methods),
            contract_version=_require_version(
                data.get("contract_version"), f"{label}.contract_version"
            ),
        )


@dataclass(frozen=True)
class DriverConfig:
    """The read-only bundle mounted at `/tunnelboard/config/driver.json`.

    Secrets are deliberately absent. Credentials arrive on stdin or a protected
    descriptor at the moment they are needed and are never written here.
    """

    kind: str
    client: str
    authentication: AuthMethod
    endpoints: tuple[Endpoint, ...] = ()
    options: Mapping[str, Any] = field(default_factory=dict)
    internal_probe: tuple[str, int] | None = None
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_str(self.kind, "driver.kind", DRIVER_KIND_RE)
        _require_str(self.client, "driver.client", CLIENT_NAME_RE)
        _require_version(self.contract_version, "driver.contract_version")
        if not isinstance(self.options, dict):
            raise ContractError("driver.options must be an object")
        if self.internal_probe is not None:
            host, port = self.internal_probe
            _require_str(host, "driver.internal_probe.host")
            _require_port(port, "driver.internal_probe.port")

    def option(self, name: str, default: Any = None) -> Any:
        return self.options.get(name, default)

    def require_option(self, name: str) -> Any:
        if name not in self.options:
            raise ContractError(f"driver.options.{name} is required by {self.kind}")
        return self.options[name]

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "kind": self.kind,
            "client": self.client,
            "authentication": self.authentication.value,
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "options": dict(self.options),
            "internal_probe": (
                {"host": self.internal_probe[0], "port": self.internal_probe[1]}
                if self.internal_probe
                else None
            ),
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "driver") -> "DriverConfig":
        data = _require_mapping(payload, label)
        raw_endpoints = data.get("endpoints", [])
        if not isinstance(raw_endpoints, list):
            raise ContractError(f"{label}.endpoints must be an array")
        try:
            authentication = AuthMethod(data.get("authentication"))
        except ValueError as error:
            raise ContractError(
                f"{label}.authentication is not a known method: "
                f"{data.get('authentication')!r}"
            ) from error
        probe_value = data.get("internal_probe")
        probe: tuple[str, int] | None = None
        if probe_value is not None:
            probe_data = _require_mapping(probe_value, f"{label}.internal_probe")
            probe = (
                _require_str(probe_data.get("host"), f"{label}.internal_probe.host"),
                _require_port(probe_data.get("port"), f"{label}.internal_probe.port"),
            )
        return cls(
            kind=_require_str(data.get("kind"), f"{label}.kind", DRIVER_KIND_RE),
            client=_require_str(data.get("client"), f"{label}.client", CLIENT_NAME_RE),
            authentication=authentication,
            endpoints=tuple(
                Endpoint.from_dict(item, f"{label}.endpoints[{offset}]")
                for offset, item in enumerate(raw_endpoints)
            ),
            options=_require_mapping(data.get("options", {}), f"{label}.options"),
            internal_probe=probe,
            contract_version=_require_version(
                data.get("contract_version"), f"{label}.contract_version"
            ),
        )


@dataclass(frozen=True)
class Challenge:
    """An authentication request the driver cannot answer on its own.

    It never carries the material needed to complete the login. What travels here is
    the fact that a sign-in is pending, where its callback must land, and — only when
    the driver is the one that can build it — where the operator must go.
    """

    id: str
    method: AuthMethod
    prompt_code: str = "driver.auth.waiting"
    prompt_arguments: Mapping[str, Any] = field(default_factory=dict)
    # How long this request still has, not how long it was given. A plugin declares
    # the initial window when it asks; the agent recomputes this on every observation,
    # because it is the only number a poller can act on — counting down from the
    # initial window promises time that may already be gone.
    expires_in: int = 300
    callback_port: int | None = None
    # Set only by a driver whose sign-in address it alone can construct, such as an
    # OAuth authorize URL carrying a PKCE challenge the driver generated. It is not a
    # credential: PKCE assumes the authorize request is public, and the verifier that
    # redeems it never leaves the container. It is still shown only to the active
    # local UI and dropped from the operation record once the sign-in settles.
    sign_in_url: str | None = None
    # A public certificate identity that needs explicit operator confirmation.
    # Keeping it typed avoids scraping a vendor error or embedding presentation
    # copy in the driver contract.
    gateway_certificate_sha256: str | None = None

    def __post_init__(self) -> None:
        _require_str(self.id, "challenge.id", CHALLENGE_ID_RE)
        _require_message_code(self.prompt_code, "challenge.prompt_code")
        object.__setattr__(
            self,
            "prompt_arguments",
            _require_message_arguments(self.prompt_arguments, "challenge.prompt_arguments"),
        )
        if not 1 <= self.expires_in <= 900:
            raise ContractError("challenge.expires_in must be between 1 and 900 seconds")
        if self.callback_port is not None:
            _require_port(self.callback_port, "challenge.callback_port")
        if self.sign_in_url is not None:
            url = _require_str(self.sign_in_url, "challenge.sign_in_url")
            if not url.startswith("https://") or len(url) > 2048:
                raise ContractError(
                    "challenge.sign_in_url must be an HTTPS address of at most 2048 "
                    "characters"
                )
        if self.gateway_certificate_sha256 is not None:
            _require_str(
                self.gateway_certificate_sha256,
                "challenge.gateway_certificate_sha256",
                SHA256_DIGEST_RE,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "method": self.method.value,
            "prompt_code": self.prompt_code,
            "prompt_arguments": dict(self.prompt_arguments),
            "expires_in": self.expires_in,
            "callback_port": self.callback_port,
            "sign_in_url": self.sign_in_url,
            "gateway_certificate_sha256": self.gateway_certificate_sha256,
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "challenge") -> "Challenge":
        data = _require_mapping(payload, label)
        try:
            method = AuthMethod(data.get("method"))
        except ValueError as error:
            raise ContractError(
                f"{label}.method is not a known method: {data.get('method')!r}"
            ) from error
        port = data.get("callback_port")
        return cls(
            id=_require_str(data.get("id"), f"{label}.id", CHALLENGE_ID_RE),
            method=method,
            prompt_code=_require_message_code(
                data.get("prompt_code"), f"{label}.prompt_code"
            ),
            prompt_arguments=_require_message_arguments(
                data.get("prompt_arguments", {}), f"{label}.prompt_arguments"
            ),
            expires_in=_require_int(data.get("expires_in", 300), f"{label}.expires_in", 1),
            callback_port=_require_port(port, f"{label}.callback_port")
            if port is not None
            else None,
            sign_in_url=data.get("sign_in_url") or None,
            gateway_certificate_sha256=(
                _require_str(
                    data.get("gateway_certificate_sha256"),
                    f"{label}.gateway_certificate_sha256",
                    SHA256_DIGEST_RE,
                )
                if data.get("gateway_certificate_sha256") is not None
                else None
            ),
        )


@dataclass(frozen=True)
class ChallengeResponse:
    """The operator's answer, matched by challenge ID and never persisted."""

    challenge_id: str
    fields: Mapping[str, str]

    def __post_init__(self) -> None:
        _require_str(self.challenge_id, "response.challenge_id", CHALLENGE_ID_RE)
        if not isinstance(self.fields, dict) or not self.fields:
            raise ContractError("response.fields must be a non-empty object")
        for name, value in self.fields.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ContractError("response.fields must map strings to strings")

    def to_dict(self) -> dict[str, Any]:
        return {"challenge_id": self.challenge_id, "fields": dict(self.fields)}

    @classmethod
    def from_dict(cls, payload: Any, label: str = "response") -> "ChallengeResponse":
        data = _require_mapping(payload, label)
        return cls(
            challenge_id=_require_str(
                data.get("challenge_id"), f"{label}.challenge_id", CHALLENGE_ID_RE
            ),
            fields=_require_mapping(data.get("fields"), f"{label}.fields"),
        )

    def __repr__(self) -> str:  # pragma: no cover - defensive against log leaks
        return f"ChallengeResponse(challenge_id={self.challenge_id!r}, fields=<redacted>)"


@dataclass(frozen=True)
class Observation:
    """The bounded status document the host polls through the control socket.

    Nothing secret may appear here, including complete SAML URLs: the same
    document reaches operation records and the UI.
    """

    state: TunnelState
    kind: str
    client: str
    killswitch_active: bool = False
    proxy_listening: bool = False
    tunnel_interface: str | None = None
    connected_since: str | None = None
    restart_count: int = 0
    last_health_at: str | None = None
    error_code: ErrorCode = ErrorCode.NONE
    message_code: str = "driver.state.unknown"
    message_arguments: Mapping[str, Any] = field(default_factory=dict)
    challenge: Challenge | None = None
    gateway_certificate_sha256: str | None = None
    # Absent in images older than route synchronization; the host then reports the
    # check as unavailable for that connection rather than as an error.
    offered_routes: OfferedRoutesSummary | None = None
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_message_code(self.message_code, "observation.message_code")
        if self.offered_routes is not None and not isinstance(
            self.offered_routes, OfferedRoutesSummary
        ):
            raise ContractError("observation.offered_routes has an invalid value")
        object.__setattr__(
            self,
            "message_arguments",
            _require_message_arguments(
                self.message_arguments, "observation.message_arguments"
            ),
        )

    @property
    def healthy(self) -> bool:
        """Health is the conjunction, never "the process is running".

        A driver that reports `connected` without a live kill switch and an
        accepting proxy is not healthy; that is the whole point of the invariant.
        """
        return (
            self.state is TunnelState.CONNECTED
            and self.killswitch_active
            and self.proxy_listening
        )

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "contract_version": self.contract_version,
            "state": self.state.value,
            "kind": self.kind,
            "client": self.client,
            "killswitch_active": self.killswitch_active,
            "proxy_listening": self.proxy_listening,
            "tunnel_interface": self.tunnel_interface,
            "connected_since": self.connected_since,
            "restart_count": self.restart_count,
            "last_health_at": self.last_health_at,
            "error_code": self.error_code.value,
            "message_code": self.message_code,
            "message_arguments": dict(self.message_arguments),
            "challenge": self.challenge.to_dict() if self.challenge else None,
            "gateway_certificate_sha256": self.gateway_certificate_sha256,
            "healthy": self.healthy,
        }
        if self.offered_routes is not None:
            document["offered_routes"] = self.offered_routes.to_dict()
        return document

    @classmethod
    def from_dict(cls, payload: Any, label: str = "observation") -> "Observation":
        data = _require_mapping(payload, label)
        allowed_fields = {
            "contract_version",
            "state",
            "kind",
            "client",
            "killswitch_active",
            "proxy_listening",
            "tunnel_interface",
            "connected_since",
            "restart_count",
            "last_health_at",
            "error_code",
            "message_code",
            "message_arguments",
            "challenge",
            "gateway_certificate_sha256",
            "healthy",
            "offered_routes",
        }
        if set(data) - allowed_fields:
            raise ContractError(f"{label} contains unsupported fields")
        try:
            state = TunnelState(data.get("state"))
        except ValueError as error:
            raise ContractError(
                f"{label}.state is not a known state: {data.get('state')!r}"
            ) from error
        try:
            error_code = ErrorCode(data.get("error_code", ErrorCode.NONE.value))
        except ValueError as error:
            raise ContractError(
                f"{label}.error_code is not a known code: {data.get('error_code')!r}"
            ) from error
        challenge = data.get("challenge")
        return cls(
            state=state,
            kind=_require_str(data.get("kind"), f"{label}.kind", DRIVER_KIND_RE),
            client=_require_str(data.get("client"), f"{label}.client", CLIENT_NAME_RE),
            killswitch_active=bool(data.get("killswitch_active", False)),
            proxy_listening=bool(data.get("proxy_listening", False)),
            tunnel_interface=data.get("tunnel_interface") or None,
            connected_since=data.get("connected_since") or None,
            restart_count=_require_int(
                data.get("restart_count", 0), f"{label}.restart_count"
            ),
            last_health_at=data.get("last_health_at") or None,
            error_code=error_code,
            message_code=_require_message_code(
                data.get("message_code"), f"{label}.message_code"
            ),
            message_arguments=_require_message_arguments(
                data.get("message_arguments", {}), f"{label}.message_arguments"
            ),
            challenge=Challenge.from_dict(challenge, f"{label}.challenge")
            if challenge
            else None,
            gateway_certificate_sha256=(
                _require_str(
                    data.get("gateway_certificate_sha256"),
                    f"{label}.gateway_certificate_sha256",
                    SHA256_DIGEST_RE,
                )
                if data.get("gateway_certificate_sha256") is not None
                else None
            ),
            offered_routes=(
                OfferedRoutesSummary.from_dict(
                    data["offered_routes"], f"{label}.offered_routes"
                )
                # Absent in older images; a present field must be an object, as
                # observation-1.json requires, so null is refused like any value.
                if "offered_routes" in data
                else None
            ),
            contract_version=_require_version(
                data.get("contract_version"), f"{label}.contract_version"
            ),
        )
