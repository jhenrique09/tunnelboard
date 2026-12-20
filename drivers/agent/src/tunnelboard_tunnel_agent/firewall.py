# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The transactional default-deny policy that makes the kill switch real.

This is the half of the invariant that holds when detection is unavailable. It is
installed *before* the proxy ever accepts a connection and it survives the driver
process being wedged or dead, which is exactly the window a detection loop cannot
cover.

nftables applies a whole file as one transaction, so every change here is a full
re-render of the table rather than an incremental edit. There is no state in which
half a policy is loaded.
"""

from __future__ import annotations

import asyncio
import ipaddress
import shutil
from dataclasses import dataclass
from typing import Sequence

from tunnelboard_tunnel_contract import CONTAINER_SOCKS_PORT, Endpoint

from .redact import redact_line


TABLE = "tunnelboard"
NFT_BINARY = "nft"


class FirewallError(RuntimeError):
    """A policy transaction failed. The caller must fail closed."""


@dataclass(frozen=True)
class FirewallPolicy:
    """Everything the rendered policy needs, so rendering stays a pure function."""

    endpoints: tuple[Endpoint, ...] = ()
    tunnel_interface: str | None = None
    proxy_port: int = CONTAINER_SOCKS_PORT
    # Set only when a vendor must resolve a server-issued transport hostname
    # before its tunnel exists. It is a hole, so it is narrow and visible here.
    pre_tunnel_dns: tuple[str, ...] = ()
    # Extra loopback-published inbound ports, such as a vendor client's own SAML
    # callback listener. Inbound only; it never widens what may leave.
    extra_inbound_ports: tuple[int, ...] = ()


def render(policy: FirewallPolicy) -> str:
    """Render the complete ruleset. Deterministic, so it is testable on any host."""
    lines = [
        f"table inet {TABLE} {{",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        "    iif lo accept",
        "    ct state established,related accept",
        # The proxy port is reachable from the container bridge, which is where the
        # host's published loopback mapping lands. Nothing else may enter.
        f"    tcp dport {policy.proxy_port} accept",
    ]
    for port in policy.extra_inbound_ports:
        lines.append(f"    tcp dport {port} accept")
    lines.extend(
        [
            "  }",
            "  chain forward {",
            "    type filter hook forward priority 0; policy drop;",
            "  }",
            "  chain output {",
            "    type filter hook output priority 0; policy drop;",
            "    oif lo accept",
            "    ct state established,related accept",
        ]
    )
    for endpoint in policy.endpoints:
        family = "ip" if endpoint.version == 4 else "ip6"
        lines.append(
            f"    {family} daddr {endpoint.address} {endpoint.protocol} "
            f"dport {endpoint.port} accept"
        )
    for server in policy.pre_tunnel_dns:
        address = ipaddress.ip_address(server)
        family = "ip" if address.version == 4 else "ip6"
        if address.is_loopback:
            # Docker redirects its embedded 127.0.0.11 resolver to an ephemeral
            # port before the filter hook. Match the original tuple so the policy
            # still means exactly DNS to the requested resolver and port 53.
            for protocol in ("udp", "tcp"):
                lines.append(
                    f"    meta l4proto {protocol} ct original {family} daddr "
                    f"{server} ct original proto-dst 53 accept"
                )
        else:
            lines.append(f"    {family} daddr {server} udp dport 53 accept")
            lines.append(f"    {family} daddr {server} tcp dport 53 accept")
    if policy.tunnel_interface:
        # The only rule that lets ordinary traffic out, and it names the tunnel
        # explicitly. If the interface disappears, this rule stops matching and the
        # policy drop takes over without anything having to notice.
        lines.append(f"    oifname \"{policy.tunnel_interface}\" accept")
    lines.extend(["  }", "}"])
    return "\n".join(lines) + "\n"


def render_transaction(policy: FirewallPolicy) -> str:
    """Render a replace-or-create transaction for `nft -f -`.

    `add table` is idempotent and `delete table` then needs the table to exist, so
    the pair is the documented way to replace a table atomically.
    """
    return (
        f"add table inet {TABLE}\n"
        f"delete table inet {TABLE}\n"
        f"{render(policy)}"
    )


class Firewall:
    """Owns the container's policy for the life of the driver process."""

    def __init__(self, *, binary: str = NFT_BINARY, timeout: float = 10.0) -> None:
        self.binary = binary
        self.timeout = timeout
        self._policy: FirewallPolicy | None = None
        self._installed = False

    @property
    def installed(self) -> bool:
        return self._installed

    @property
    def policy(self) -> FirewallPolicy | None:
        return self._policy

    @property
    def tunnel_allowed(self) -> bool:
        return bool(self._policy and self._policy.tunnel_interface)

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    async def apply(self, policy: FirewallPolicy) -> None:
        """Replace the policy atomically, or raise without having changed it."""
        await self._run(render_transaction(policy))
        self._policy = policy
        self._installed = True

    async def allow_tunnel(self, interface: str) -> None:
        """Widen the policy to exactly one tunnel interface, once it exists."""
        if self._policy is None:
            raise FirewallError("the base policy must be installed before the tunnel")
        await self.apply(
            FirewallPolicy(
                endpoints=self._policy.endpoints,
                tunnel_interface=interface,
                proxy_port=self._policy.proxy_port,
                pre_tunnel_dns=(),
                extra_inbound_ports=self._policy.extra_inbound_ports,
            )
        )

    async def replace_endpoints(self, endpoints: Sequence[Endpoint]) -> None:
        """Atomically replace approved outer transport endpoints."""
        if self._policy is None:
            raise FirewallError(
                "the base policy must be installed before endpoints change"
            )
        await self.apply(
            FirewallPolicy(
                endpoints=tuple(endpoints),
                tunnel_interface=self._policy.tunnel_interface,
                proxy_port=self._policy.proxy_port,
                pre_tunnel_dns=self._policy.pre_tunnel_dns,
                extra_inbound_ports=self._policy.extra_inbound_ports,
            )
        )

    async def revoke_tunnel(self) -> None:
        """Narrow back to the pre-tunnel policy after the tunnel is gone."""
        if self._policy is None:
            return
        await self.apply(
            FirewallPolicy(
                endpoints=self._policy.endpoints,
                tunnel_interface=None,
                proxy_port=self._policy.proxy_port,
                pre_tunnel_dns=self._policy.pre_tunnel_dns,
                extra_inbound_ports=self._policy.extra_inbound_ports,
            )
        )

    async def active(self) -> bool:
        """Verify the policy is really loaded, rather than trusting our own state.

        Health asks this every cycle: a table that was flushed from outside must
        show up as a kill-switch failure, and those are immediately fatal.
        """
        if not self._installed:
            return False
        try:
            output = await self._run_output(["list", "table", "inet", TABLE])
        except FirewallError:
            return False
        return "policy drop" in output

    async def teardown(self) -> None:
        """Remove the table on shutdown. Best effort: the container is going away."""
        if not self._installed:
            return
        try:
            await self._run(f"delete table inet {TABLE}\n")
        except FirewallError:
            pass
        self._installed = False
        self._policy = None

    async def _spawn(self, *arguments: str, stdin: int | None = None):
        # A spawn can fail on its own, most likely from descriptor exhaustion.
        # That is a firewall failure, which every caller already fails closed on,
        # not an exception that escapes the supervision loop.
        try:
            return await asyncio.create_subprocess_exec(
                self.binary,
                *arguments,
                stdin=stdin,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            raise FirewallError(
                f"could not run {self.binary}: {redact_line(str(error))}"
            ) from error

    async def _run(self, ruleset: str) -> None:
        process = await self._spawn("-f", "-", stdin=asyncio.subprocess.PIPE)
        try:
            _, stderr = await asyncio.wait_for(
                process.communicate(ruleset.encode("utf-8")), self.timeout
            )
        except asyncio.TimeoutError as error:
            process.kill()
            await process.wait()
            raise FirewallError("the firewall transaction timed out") from error
        except FileNotFoundError as error:  # pragma: no cover - image build error
            raise FirewallError(f"{self.binary} is not installed in this image") from error
        if process.returncode != 0:
            raise FirewallError(
                f"firewall transaction failed: "
                f"{redact_line(stderr.decode('utf-8', 'replace')) or 'unknown error'}"
            )

    async def _run_output(self, arguments: Sequence[str]) -> str:
        process = await self._spawn(*arguments)
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), self.timeout)
        except asyncio.TimeoutError as error:
            process.kill()
            await process.wait()
            raise FirewallError("the firewall query timed out") from error
        if process.returncode != 0:
            raise FirewallError(
                redact_line(stderr.decode("utf-8", "replace")) or "firewall query failed"
            )
        return stdout.decode("utf-8", "replace")
