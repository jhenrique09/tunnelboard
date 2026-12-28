# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""What a vendor plugin implements, and what the agent does for it.

The split is deliberate. A plugin owns exactly one thing — translating a vendor
client into `VendorState` — and owns none of the things every driver must get
identically right. The firewall, the proxy, the control socket, redaction, health,
and the challenge lifecycle live in the agent, so a new vendor cannot get them
subtly wrong.
"""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Callable

from tunnelboard_tunnel_contract import (
    AuthMethod,
    Capabilities,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    Endpoint,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)

from .dns_hook import EMBEDDED_RESOLVER


CHALLENGE_ID_BYTES = 24
MAX_PRE_TUNNEL_DNS_SERVERS = 8


class UnsupportedProfile(ValueError):
    """The supplied vendor profile is one this driver cannot run.

    Raised from `validate` or `prepare`. Any other `ValueError` there means the
    configuration itself is invalid.
    """


class InvalidResponse(ValueError):
    """The answer is malformed or no longer applies; it was not a rejection.

    Raised from `submit_auth` for a missing field, a value the vendor cannot carry,
    or a question the vendor is no longer asking. The challenge stays answerable.
    A plain `ValueError` there means the answer itself was refused.
    """


def new_challenge_id() -> str:
    """An unpredictable, single-use identifier for one authentication request."""
    return secrets.token_urlsafe(CHALLENGE_ID_BYTES)


@dataclass(frozen=True)
class VendorState:
    """A plugin's whole report. The agent composes the wire `Observation` from it.

    A plugin never reports whether the kill switch is active or the proxy is
    listening, because it does not own either. That is what keeps "healthy" from
    degrading into "my process is running".
    """

    state: TunnelState
    tunnel_interface: str | None = None
    error_code: ErrorCode = ErrorCode.NONE
    message_code: str = "driver.state.unknown"
    message_arguments: dict[str, str | int | float | bool] = field(default_factory=dict)
    challenge: Challenge | None = None
    # A public, non-secret identity discovered while establishing the tunnel. The
    # host may persist it as a pin; session cookies and tokens never belong here.
    gateway_certificate_sha256: str | None = None
    # Vendor-discovered transport addresses, such as Pangolin's current WireGuard
    # peers. They widen only the outer transport policy; application traffic still
    # leaves exclusively through tunnel_interface and the agent-owned proxy.
    transport_endpoints: tuple[Endpoint, ...] = ()
    # The plugin is scheduling unattended retries with a reusable session. This
    # extends connection deadlines only, never authentication or firewall checks.
    retrying: bool = False


@dataclass
class PluginContext:
    """The services the agent lends a plugin for the life of one connection."""

    config: DriverConfig
    log: Callable[[str], None]
    # Ports the agent must open inbound for a vendor client that runs its own
    # loopback listener. Declared here so the firewall stays the single place
    # that decides what may enter, and so the hole is visible in the ruleset.
    inbound_ports: list[int] = field(default_factory=list)
    # A vendor that must resolve server-issued transport hostnames before its
    # tunnel exists may request narrowly scoped access to a literal DNS server.
    pre_tunnel_dns: list[str] = field(default_factory=list)
    # The container runtime's own DNS server: Docker's embedded resolver, or the
    # network gateway on Podman. The agent supplies the detected address.
    runtime_resolver: str = EMBEDDED_RESOLVER
    # Rewrites the container resolver to the runtime's own. A plugin calls it
    # before it relaunches a vendor client that died, because that client never
    # restored the resolver it changed. The agent supplies the real one; a plugin
    # built without an agent, as in tests, gets a no-op.
    reset_resolver: Callable[[], None] = field(default=lambda: None)

    def request_inbound_port(self, port: int) -> None:
        if port not in self.inbound_ports:
            self.inbound_ports.append(port)

    def request_pre_tunnel_dns(self, address: str) -> None:
        try:
            normalized = str(ipaddress.ip_address(address))
        except ValueError as error:
            raise ValueError(
                "a pre-tunnel DNS server must be a literal IP address"
            ) from error
        if normalized in self.pre_tunnel_dns:
            return
        if len(self.pre_tunnel_dns) >= MAX_PRE_TUNNEL_DNS_SERVERS:
            raise ValueError("too many pre-tunnel DNS servers were requested")
        self.pre_tunnel_dns.append(normalized)

    def request_gateway_lookup(self, gateway: str) -> None:
        """Let a vendor client that dials its gateway by name resolve that name.

        Docker's embedded resolver answers on loopback, which the kill switch always
        allows. Podman's answers on the network gateway, which it blocks unless the
        plugin asks for it here. A literal address needs no lookup and opens nothing.
        """
        try:
            ipaddress.ip_address(gateway)
        except ValueError:
            self.request_pre_tunnel_dns(self.runtime_resolver)


class TunnelPlugin:
    """Base class for a vendor implementation.

    The agent, not the plugin, presents the host-facing behaviour that
    `tunnelboard_tunnel_contract.TunnelDriver` describes; a plugin reports vendor
    state and the agent turns it into observations. Cancelling a challenge is an
    ordered agent shutdown that ends in `stop()`, so plugins need no cancel hook.
    """

    kind: str = ""
    auth_methods: tuple[AuthMethod, ...] = ()

    def __init__(self, context: PluginContext) -> None:
        self.context = context

    @classmethod
    def declared_capabilities(cls) -> Capabilities:
        return Capabilities(kind=cls.kind, auth_methods=cls.auth_methods)

    def capabilities(self) -> Capabilities:
        return self.declared_capabilities()

    @classmethod
    def validate(cls, config: DriverConfig) -> Sequence[ValidationWarning]:
        """Reject a configuration this vendor cannot serve, before any container work."""
        if config.kind != cls.kind:
            raise ValueError(
                f"this image runs the {cls.kind} driver; the configuration asks for "
                f"{config.kind}"
            )
        if config.authentication not in cls.auth_methods:
            declared = ", ".join(method.value for method in cls.auth_methods)
            raise ValueError(
                f"{cls.kind} cannot perform {config.authentication.value} "
                f"authentication; it declares: {declared}"
            )
        return ()

    async def prepare(self) -> None:
        """Work that must happen before the firewall closes, such as resolution."""

    async def start(self) -> None:
        """Start the vendor client. Returns once it is supervised, not once it is up."""
        raise NotImplementedError

    async def observe(self) -> VendorState:
        raise NotImplementedError

    async def submit_auth(self, response: ChallengeResponse) -> None:
        """Answer the active challenge.

        Raise `InvalidResponse` for an answer that cannot be used as given, and a
        plain `ValueError` only for one that was refused.
        """
        raise NotImplementedError(
            f"{self.kind} declared an interactive method but cannot accept a response"
        )

    async def recover(self) -> bool:
        """Request one in-process recovery after an established tunnel is lost.

        Return true only when the plugin actually initiated recovery. The default
        leaves recovery to a vendor client that cannot safely replay its session.
        """
        return False

    def infrastructure_networks(
        self,
    ) -> Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Tunnel routes that carry this client's own control plane.

        The agent classifies a tunnel route as infrastructure only when it matches
        one of these exactly; it is reported for diagnostics and never offered. The
        hook cannot add a network to the offer or hide one it does not match, and a
        plugin must derive each value from its client's own state, never from a
        guess about address ranges. The default declares nothing.
        """
        return ()

    async def stop(self) -> None:
        raise NotImplementedError
