# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The container process supervisor that every driver image runs as its entrypoint.

It owns the ordering that makes the kill-switch invariant true:

    validate -> install default-deny -> start vendor -> tunnel up
             -> widen policy to the tunnel -> open the proxy

and the reverse on the way down, proxy first. Nothing here is vendor-specific; a
plugin only translates its client into `VendorState`.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import itertools
import socket
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Callable

from tunnelboard_tunnel_contract import (
    COMMAND_ROUTES,
    CONTAINER_SOCKS_PORT,
    CONTRACT_VERSION,
    MAX_OFFERED_NETWORKS,
    Challenge,
    ChallengeResponse,
    ContractError,
    DriverConfig,
    Endpoint,
    ErrorCode,
    Observation,
    TunnelState,
)

from .control import ControlServer
from .dns_hook import EMBEDDED_RESOLVER
from .firewall import Firewall, FirewallError, FirewallPolicy
from .offered_routes import OfferedRouteMonitor
from .plugin import (
    InvalidResponse,
    PluginContext,
    TunnelPlugin,
    UnsupportedProfile,
    VendorState,
)
from .redact import redact_line
from .socks import ProxyError, Socks5Proxy
from .tunnel_dns import TunnelResolver


POLL_INTERVAL = 1.0
# A vendor reconnect retains its in-memory credentials and can recover without the
# operator. Keep failing closed while it does: the SOCKS endpoint stays shut and the
# kill switch stays loaded. Kill-switch loss itself is never tolerated.
RECONNECT_TIMEOUT = 90.0
# Give the vendor's own reconnect loop a short head start, then request one explicit
# recovery while the agent still owns the credentials and session state. Waiting only
# for the outer timeout leaves a recoverable connection degraded until it is killed.
RECOVERY_ATTEMPT_DELAY = 15.0
INTERNAL_PROBE_TIMEOUT = 5.0
STARTUP_TIMEOUT = 180.0
# A plugin shutdown must never keep the agent alive indefinitely. Vendor supervisors
# already have their own bounded process termination, and this outer bound also
# covers callback bridges and management sockets around that process.
PLUGIN_STOP_TIMEOUT = 25.0
OPERATOR_FAILURE_GRACE = 5.0
MAX_DYNAMIC_ENDPOINTS = 64
# A sanity bound on what a plugin may declare as infrastructure. Matching uses the
# whole declaration; only the reported list is cut to the contract's limit.
MAX_DECLARED_INFRASTRUCTURE = 4 * MAX_OFFERED_NETWORKS
# These failures cannot improve by replaying the same immutable container config or
# rejected operator input. Exit cleanly so Compose's bounded on-failure policy does
# not reopen the same prompt; an explicit start after correction is the retry.
OPERATOR_ACTION_ERRORS = frozenset(
    {
        ErrorCode.CONFIG_INVALID,
        ErrorCode.CERTIFICATE_REJECTED,
        ErrorCode.CREDENTIALS_REJECTED,
        ErrorCode.AUTH_TIMEOUT,
        ErrorCode.UNSUPPORTED_PROFILE,
    }
)


class _StartupRejected(Exception):
    """Startup ended with a typed reason the host can act on."""

    def __init__(self, error_code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _print_line(line: str) -> None:
    print(line, flush=True)


@dataclass
class _ActiveChallenge:
    """One pending authentication request, single-use and short-lived."""

    challenge: Challenge
    deadline: float
    answered: bool = False


class DriverAgent:
    """Runs one connection for the life of its container."""

    def __init__(
        self,
        config: DriverConfig,
        plugin_class: type[TunnelPlugin],
        *,
        firewall: Firewall | None = None,
        proxy: Socks5Proxy | None = None,
        control: ControlServer | None = None,
        proxy_port: int = CONTAINER_SOCKS_PORT,
        clock=asyncio.get_running_loop,
        log_sink: Callable[[str], None] | None = None,
        offered_routes: OfferedRouteMonitor | None = None,
        resolver_reset: Callable[[], bool] | None = None,
        runtime_resolver: str = EMBEDDED_RESOLVER,
        tunnel_domains: Callable[[], tuple[str, ...]] | None = None,
    ) -> None:
        self.config = config
        # Like the resolver reset, the container entrypoint passes the real reader:
        # an agent built outside a container never reports its machine's domains.
        self._tunnel_domains = tunnel_domains or (lambda: ())
        self._sink = log_sink or _print_line
        # The container entrypoint passes the real `dns_hook.reset_resolver`. The
        # default does nothing, so an agent built outside a container never
        # rewrites the resolver of the machine it runs on.
        self._reset_resolver: Callable[[], bool] = resolver_reset or (lambda: True)
        self.context = PluginContext(
            config=config,
            log=self._log,
            runtime_resolver=runtime_resolver,
            reset_resolver=self._reset_container_resolver,
        )
        self.plugin = plugin_class(self.context)
        self.firewall = firewall or Firewall()
        self.tunnel_dns = TunnelResolver(runtime_resolver=runtime_resolver)
        self.proxy = proxy or Socks5Proxy(
            port=proxy_port, logger=self._log, tunnel_dns=self.tunnel_dns
        )
        self.control = control or ControlServer(self._handle_control)
        self._clock = clock
        self._state = TunnelState.STOPPED
        self._error_code = ErrorCode.NONE
        self._message_code = "driver.state.stopped"
        self._message_arguments: dict[str, str | int | float | bool] = {}
        self._tunnel_interface: str | None = None
        self._connected_since: str | None = None
        self._last_health_at: str | None = None
        self._challenge: _ActiveChallenge | None = None
        self._interactive_auth_started = False
        self._auth_rejected = False
        self._reconnect_started_at: float | None = None
        self._recovery_attempted = False
        self._vendor_retrying = False
        self._restart_count = 0
        self._startup_deadline = float("inf")
        self._stopping = asyncio.Event()
        self._transport_endpoints: tuple[Endpoint, ...] = tuple(config.endpoints)
        self._gateway_certificate_sha256: str | None = None
        self.offered_routes = offered_routes or OfferedRouteMonitor(
            clock=lambda: self._clock().time()
        )
        self._infrastructure_hook_failed = False
        # The plugin's last successful declaration. A failing hook reuses it, so
        # infrastructure never turns into an offer because a status read failed.
        self._last_infrastructure: tuple[
            ipaddress.IPv4Network | ipaddress.IPv6Network, ...
        ] | None = None
        self._offered_routes_failed = False

    # ------------------------------------------------------------------ logging

    def _log(self, message: str) -> None:
        line = redact_line(message)
        if not line:
            return
        # Diagnostics only. The control socket is the protocol; this is for a human
        # reading `compose logs`.
        self._sink(f"[{self.config.kind}] {line}")

    def _reset_container_resolver(self) -> None:
        if not self._reset_resolver():
            # Not fatal: the vendor may still reach its gateway by address, and its
            # own failure then says more than this would.
            self._log("could not reset the container resolver to its default")

    # ------------------------------------------------------------- observation

    def observation(self) -> Observation:
        return Observation(
            state=self._state,
            kind=self.config.kind,
            client=self.config.client,
            killswitch_active=self.firewall.installed,
            proxy_listening=self.proxy.listening,
            tunnel_interface=self._tunnel_interface,
            connected_since=self._connected_since,
            restart_count=self._restart_count,
            last_health_at=self._last_health_at,
            error_code=self._error_code,
            message_code=self._message_code,
            message_arguments=self._message_arguments,
            challenge=self._pending_challenge(),
            gateway_certificate_sha256=self._gateway_certificate_sha256,
            offered_routes=self.offered_routes.summary(),
            contract_version=CONTRACT_VERSION,
        )

    def _pending_challenge(self) -> Challenge | None:
        """The active challenge, carrying the time it actually has left.

        Only this process knows the deadline, so only this process can answer "how
        long is left". An interface given the initial window instead either shows no
        window at all or counts down from the full one every time it is opened, which
        promises time that is already gone. A request past its deadline is not pending
        and is not reported as such; the next cycle fails it.
        """
        active = self._challenge
        if active is None:
            return None
        remaining = int(active.deadline - self._clock().time())
        if remaining <= 0:
            return None
        return replace(active.challenge, expires_in=min(remaining, 900))

    def _enter(
        self,
        state: TunnelState,
        *,
        error_code: ErrorCode = ErrorCode.NONE,
        message_code: str = "driver.state.unknown",
        message_arguments: dict[str, str | int | float | bool] | None = None,
    ) -> None:
        if self._state is TunnelState.FAILED and state not in {
            TunnelState.STOPPING,
            TunnelState.STOPPED,
        }:
            # A failure is terminal and its reason is what the host must see. A
            # vendor report later in the same cycle, or a second failure that is
            # only its consequence, must not replace it.
            return
        if state is not self._state:
            # With the reason, always. A driver that logs `auth_required -> failed` and
            # then exits leaves nothing to diagnose from: the observation carrying the
            # reason dies with the process, and the container is restarted underneath
            # whoever was looking. The message is already redacted by every path that
            # produces one.
            detail = ""
            if error_code is not ErrorCode.NONE:
                detail = f" ({error_code.value}; {message_code})"
            elif message_code:
                detail = f" ({message_code})"
            self._log(f"state {self._state.value} -> {state.value}{detail}")
        if (
            self._state is TunnelState.AUTH_REQUIRED
            and state is not TunnelState.AUTH_REQUIRED
        ):
            # The operator's time is not the tunnel's. The bound restarts once the
            # answer is in, so a slow answer is not spent on an immediate failure.
            self._startup_deadline = self._clock().time() + STARTUP_TIMEOUT
        self._state = state
        self._error_code = error_code
        self._message_code = message_code
        self._message_arguments = dict(message_arguments or {})

    # ----------------------------------------------------------------- run loop

    async def run(self) -> int:
        """Serve one connection. Returns the process exit status."""
        await self.control.start()
        try:
            try:
                await self._startup()
            except _StartupRejected as error:
                self._fail(error.error_code, str(error))
            except FirewallError as error:
                self._fail(ErrorCode.KILLSWITCH_FAILED, str(error))
            else:
                await self._supervise()
            if self._state is TunnelState.FAILED:
                # Keep the typed final observation reachable briefly. The host can
                # then surface a certificate fingerprint, a rejected credential or
                # an invalid configuration instead of reducing the exit to
                # "container stopped", whether or not Compose restarts it next. A
                # termination signal changes the state and cuts this grace short
                # on the next small tick.
                deadline = self._clock().time() + OPERATOR_FAILURE_GRACE
                while (
                    self._state is TunnelState.FAILED
                    and self._clock().time() < deadline
                ):
                    await asyncio.sleep(min(0.1, OPERATOR_FAILURE_GRACE))
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001 - every failure must fail closed
            self._fail(ErrorCode.INTERNAL, str(error))
        finally:
            await self._shutdown()
        if self._state in {TunnelState.STOPPED, TunnelState.STOPPING}:
            return 0
        return 0 if self._needs_explicit_retry() else 1

    def _needs_explicit_retry(self) -> bool:
        """Return whether replaying this container would require the operator.

        Interactive material lives only in this process or its tmpfs. Restarting
        after a later tunnel failure therefore cannot be an unattended retry: it
        discards the authorized session and opens a fresh sign-in while the host is
        still waiting on the original attempt. Keep that failure observable and let
        the next Start action create the next challenge explicitly.
        """
        return (
            self._error_code in OPERATOR_ACTION_ERRORS
            or self._interactive_auth_started
        )

    async def _startup(self) -> None:
        self._enter(TunnelState.STARTING, message_code="driver.state.validating")
        try:
            self.plugin.validate(self.config)
            await self.plugin.prepare()
        except UnsupportedProfile as error:
            raise _StartupRejected(ErrorCode.UNSUPPORTED_PROFILE, str(error)) from error
        except ValueError as error:
            # The configuration is immutable for the life of this container, so a
            # restart would only reach the same verdict. Say so, typed.
            raise _StartupRejected(ErrorCode.CONFIG_INVALID, str(error)) from error

        if not self.firewall.available():
            raise FirewallError(
                "this image has no nftables tooling, so the kill switch cannot be "
                "installed; refusing to open the proxy"
            )
        # Before anything vendor-specific runs, and before the proxy exists at all.
        await self.firewall.apply(
            FirewallPolicy(
                endpoints=self.config.endpoints,
                tunnel_interface=None,
                proxy_port=self.proxy.port,
                pre_tunnel_dns=self._pre_tunnel_dns(),
                extra_inbound_ports=tuple(self.context.inbound_ports),
            )
        )
        self._log("default-deny policy installed; only approved endpoints are reachable")

        self._enter(TunnelState.CONNECTING, message_code="driver.state.starting")
        # An unclean stop can leave the previous tunnel's nameservers in the
        # resolver file, which outlives the container. Start from the default.
        self._reset_container_resolver()
        await self.plugin.start()

    def _pre_tunnel_dns(self) -> tuple[str, ...]:
        """Return only the DNS holes explicitly required before the tunnel."""
        requested = tuple(self.context.pre_tunnel_dns)
        if requested:
            return requested
        if self.config.endpoints:
            return ()
        servers = self.config.option("pre_tunnel_dns", [])
        return tuple(str(server) for server in servers) if isinstance(servers, list) else ()

    async def _supervise(self) -> None:
        self._startup_deadline = self._clock().time() + STARTUP_TIMEOUT
        while not self._stopping.is_set():
            await self._cycle()
            self._refresh_offered_routes()
            if self._state is TunnelState.FAILED:
                return
            if (
                self._connected_since is None
                and self._state
                not in {TunnelState.CONNECTED, TunnelState.AUTH_REQUIRED}
                and self._clock().time() > self._startup_deadline
                and not self._vendor_retrying
            ):
                self._fail(
                    ErrorCode.TUNNEL_SETUP_FAILED,
                    f"the tunnel did not come up within {STARTUP_TIMEOUT:.0f} seconds",
                )
                return
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), POLL_INTERVAL)

    async def _cycle(self) -> None:
        # The kill switch is checked first and is never debounced. A policy that
        # vanished is not a symptom to confirm; it is the failure itself.
        if (self.proxy.listening or self._vendor_retrying) and not await self.firewall.active():
            await self.proxy.stop()
            self._fail(
                ErrorCode.KILLSWITCH_FAILED,
                "the kill-switch policy is no longer loaded; the proxy was closed",
            )
            return

        try:
            vendor = await self.plugin.observe()
        except Exception as error:  # noqa: BLE001 - a broken plugin must fail closed
            await self._close_proxy()
            self._fail(ErrorCode.VENDOR_PROCESS_FAILED, str(error))
            return

        if vendor.gateway_certificate_sha256 is not None:
            self._gateway_certificate_sha256 = vendor.gateway_certificate_sha256

        try:
            await self._sync_transport_endpoints(vendor.transport_endpoints)
        except FirewallError as error:
            await self._close_proxy()
            self._fail(ErrorCode.KILLSWITCH_FAILED, str(error))
            return

        self._record_challenge(vendor)
        if self._state is TunnelState.FAILED:
            return
        self._vendor_retrying = vendor.retrying and vendor.state in {
            TunnelState.CONNECTING, TunnelState.DEGRADED,
        } and vendor.challenge is None

        if vendor.state is TunnelState.CONNECTED and vendor.tunnel_interface:
            await self._on_tunnel_up(vendor)
        else:
            await self._on_tunnel_not_up(vendor)

    async def _on_tunnel_up(self, vendor: VendorState) -> None:
        if not self.proxy.listening:
            try:
                await self.firewall.allow_tunnel(vendor.tunnel_interface or "")
            except FirewallError as error:
                self._fail(ErrorCode.KILLSWITCH_FAILED, str(error))
                return
            if not await self._internal_probe():
                # Reachability through the tunnel is part of health, so a failed
                # probe keeps the endpoint closed rather than publishing a tunnel
                # that cannot carry the traffic it was created for.
                if self._connected_since is not None:
                    # Before the first connection the startup deadline bounds
                    # this; afterwards the reconnect bound does, or a tunnel that
                    # never reaches its target would stay degraded for good.
                    now = self._clock().time()
                    if self._reconnect_started_at is None:
                        self._reconnect_started_at = now
                    elif now - self._reconnect_started_at >= RECONNECT_TIMEOUT:
                        self._fail(
                            ErrorCode.TUNNEL_SETUP_FAILED,
                            "the internal target stayed unreachable through the tunnel",
                        )
                        return
                self._enter(
                    TunnelState.DEGRADED,
                    error_code=ErrorCode.TUNNEL_SETUP_FAILED,
                    message_code="driver.error.internal_probe_unreachable",
                )
                return
            try:
                await self.proxy.start()
            except ProxyError as error:
                self._fail(ErrorCode.PROXY_FAILED, str(error))
                return
            self._connected_since = self._connected_since or _now()
        self._tunnel_interface = vendor.tunnel_interface
        self._reconnect_started_at = None
        self._recovery_attempted = False
        self._last_health_at = _now()
        self._enter(TunnelState.CONNECTED, message_code="driver.state.connected")

    async def _on_tunnel_not_up(self, vendor: VendorState) -> None:
        if self.proxy.listening:
            # Proxy first: it drops the connections already established, which the
            # firewall alone would leave hanging.
            await self._close_proxy()
            self._log("tunnel state changed; the SOCKS5 endpoint was closed")
        self._tunnel_interface = vendor.tunnel_interface

        if vendor.state is TunnelState.FAILED:
            self._fail(vendor.error_code)
            return
        if vendor.state is TunnelState.CONNECTED:
            # Connected without an interface is not connected.
            self._enter(
                TunnelState.CONNECTING,
                message_code="driver.state.waiting_interface",
            )
            return
        if self._connected_since is not None and vendor.state in {
            TunnelState.CONNECTING,
            TunnelState.DEGRADED,
            TunnelState.UNKNOWN,
        }:
            now = self._clock().time()
            if self._reconnect_started_at is None:
                self._reconnect_started_at = now
                self._restart_count += 1
            if not self._vendor_retrying and now - self._reconnect_started_at >= RECONNECT_TIMEOUT:
                self._fail(ErrorCode.TUNNEL_LOST, "the established tunnel was lost")
                return
            if (
                not self._recovery_attempted
                and not self._vendor_retrying
                and now - self._reconnect_started_at >= RECOVERY_ATTEMPT_DELAY
            ):
                self._recovery_attempted = True
                try:
                    recovery_started = await self.plugin.recover()
                except Exception as error:  # noqa: BLE001 - remain fail-closed until the bound
                    self._log(f"vendor recovery attempt failed: {error}")
                else:
                    if recovery_started:
                        self._log("requested an in-process tunnel recovery")
            self._enter(
                TunnelState.DEGRADED,
                error_code=ErrorCode.TUNNEL_LOST,
                message_code="driver.state.reconnecting",
            )
            return
        self._enter(
            vendor.state,
            error_code=vendor.error_code,
            message_code=vendor.message_code,
            message_arguments=vendor.message_arguments,
        )

    def _refresh_offered_routes(self) -> None:
        """Read the tunnel's routes once per cycle. Network values are never logged.

        The offer is diagnostics for the host, never part of the tunnel's health,
        so any failure here withdraws the offer and leaves the tunnel alone.
        """
        try:
            self._read_offered_routes()
        except Exception:  # noqa: BLE001 - an offer failure must not end a healthy tunnel
            self.offered_routes.mark_unavailable()
            if not self._offered_routes_failed:
                self._offered_routes_failed = True
                self._log("the offered networks could not be read")
            return
        self._offered_routes_failed = False

    def _read_offered_routes(self) -> None:
        running = self._state not in {
            TunnelState.STOPPED,
            TunnelState.STOPPING,
            TunnelState.FAILED,
        }
        if not running:
            self._last_infrastructure = None
        healthy = (
            self._state is TunnelState.CONNECTED
            and self.firewall.installed
            and self.proxy.listening
        )
        infrastructure: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
        if healthy:
            declared = self._infrastructure_networks()
            if declared is None:
                # The hook has never answered: classifying now could offer the
                # driver's own control plane, so the offer keeps settling.
                healthy = False
            else:
                infrastructure = declared
        self.offered_routes.update(
            interface=self._tunnel_interface,
            healthy=healthy,
            running=running,
            infrastructure=infrastructure,
            # A suffix is worth routing only when the tunnel can resolve it.
            domains=(
                self._tunnel_domains()
                if healthy and self.tunnel_dns.nameservers()
                else ()
            ),
        )

    def _infrastructure_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None:
        """The plugin's exact-match infrastructure, type-checked.

        On a hook failure this is the last successful declaration, or None when
        there was none. The declaration is bounded only as a sanity limit; the
        reported list is bounded after matching, by the classification.
        """
        try:
            declared = tuple(
                itertools.islice(
                    self.plugin.infrastructure_networks(), MAX_DECLARED_INFRASTRUCTURE
                )
            )
        except Exception:  # noqa: BLE001 - a broken hook only loses diagnostics
            if not self._infrastructure_hook_failed:
                self._infrastructure_hook_failed = True
                self._log("the driver could not name its infrastructure networks")
            return self._last_infrastructure
        self._infrastructure_hook_failed = False
        self._last_infrastructure = tuple(
            network
            for network in declared
            if isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network))
        )
        return self._last_infrastructure

    async def _sync_transport_endpoints(
        self, dynamic: tuple[Endpoint, ...]
    ) -> None:
        """Keep vendor-discovered transport holes narrow and current."""
        if len(dynamic) > MAX_DYNAMIC_ENDPOINTS:
            raise FirewallError(
                f"the driver reported more than {MAX_DYNAMIC_ENDPOINTS} transport endpoints"
            )
        combined = tuple(dict.fromkeys((*self.config.endpoints, *dynamic)))
        if combined == self._transport_endpoints:
            return
        await self.firewall.replace_endpoints(combined)
        self._transport_endpoints = combined

    async def _close_proxy(self) -> None:
        if self.proxy.listening:
            await self.proxy.stop()
        with contextlib.suppress(FirewallError):
            await self.firewall.revoke_tunnel()

    async def _internal_probe(self) -> bool:
        if self.config.internal_probe is None:
            return True
        host, port = self.config.internal_probe
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), INTERNAL_PROBE_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError, socket.gaierror):
            return False
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
        del reader
        return True

    def _fail(self, error_code: ErrorCode, message: str = "") -> None:
        if message:
            self._log(message)
        self._enter(
            TunnelState.FAILED,
            error_code=error_code,
            message_code=f"driver.error.{error_code.value}",
        )
        self._stopping.set()

    # ------------------------------------------------------------- challenges

    def _record_challenge(self, vendor: VendorState) -> None:
        if vendor.challenge is None:
            # The plugin owns whether its question is still pending. Browser-based
            # flows can complete through a callback without an auth-submit command,
            # so `answered` is not the authority for their lifecycle.
            self._challenge = None
            return
        if self._challenge and self._challenge.challenge.id == vendor.challenge.id:
            if self._clock().time() > self._challenge.deadline:
                self._challenge = None
                self._fail(
                    ErrorCode.AUTH_TIMEOUT,
                    "the sign-in was not completed before the challenge expired",
                )
            return
        self._challenge = _ActiveChallenge(
            challenge=vendor.challenge,
            deadline=self._clock().time() + vendor.challenge.expires_in,
        )
        self._interactive_auth_started = True
        self._enter(
            TunnelState.AUTH_REQUIRED,
            message_code=vendor.challenge.prompt_code,
            message_arguments=dict(vendor.challenge.prompt_arguments),
        )

    async def _submit_auth(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._auth_rejected:
            # No automatic retry after a rejection: the next attempt is an explicit
            # operator action, so an account is never walked into a lockout.
            return {"ok": False, "code": "control.auth.retry_required", "arguments": {}}
        active = self._challenge
        if active is None:
            return {"ok": False, "code": "control.auth.not_pending", "arguments": {}}
        try:
            response = ChallengeResponse.from_dict(payload.get("response"))
        except ContractError as error:
            self._log(str(error))
            return {"ok": False, "code": "control.request.invalid", "arguments": {}}
        if response.challenge_id != active.challenge.id:
            return {"ok": False, "code": "control.auth.challenge_mismatch", "arguments": {}}
        if active.answered:
            return {"ok": False, "code": "control.auth.already_answered", "arguments": {}}
        if self._clock().time() > active.deadline:
            # The challenge stays recorded: the next cycle fails it as a timeout.
            # Dropping it here would let the vendor's still-pending question be
            # recorded again with a fresh window.
            return {"ok": False, "code": "control.auth.expired", "arguments": {}}
        active.answered = True
        try:
            await self.plugin.submit_auth(response)
        except InvalidResponse as error:
            # Not a refusal: nothing reached the gateway, so the operator may
            # correct the answer within the same window.
            active.answered = False
            self._log(str(error))
            return {"ok": False, "code": "control.auth.invalid_response", "arguments": {}}
        except ValueError as error:
            self._auth_rejected = True
            self._fail(ErrorCode.CREDENTIALS_REJECTED, str(error))
            return {"ok": False, "code": "control.auth.rejected", "arguments": {}}
        except Exception as error:  # noqa: BLE001 - an answer may be half-delivered
            # Whether the vendor consumed the answer is unknown, so it cannot be
            # offered again; fail closed with a reason that is not a rejection.
            self._fail(ErrorCode.VENDOR_PROCESS_FAILED, str(error))
            return {"ok": False, "code": "control.auth.failed", "arguments": {}}
        self._enter(TunnelState.CONNECTING, message_code="driver.state.completing_sign_in")
        return {"ok": True}

    async def _cancel_auth(self, payload: dict[str, Any]) -> dict[str, Any]:
        active = self._challenge
        challenge_id = str(payload.get("challenge_id", ""))
        if active is None or active.challenge.id != challenge_id:
            return {"ok": False, "code": "control.auth.not_pending", "arguments": {}}
        self._challenge = None
        # Cancellation is an explicit stop, not a process failure. Leaving the
        # agent in FAILED makes `restart: on-failure` create a fresh challenge and
        # reopen the dialog the operator just cancelled. It also follows the same
        # asynchronous path as the generic stop command: acknowledge the control
        # request first, then let the ordered shutdown close the vendor process.
        # Waiting for a vendor-specific stop here can hold the control response on
        # a browser callback or process grace period and make cancellation look dead.
        self._enter(
            TunnelState.STOPPING,
            error_code=ErrorCode.AUTH_CANCELLED,
            message_code="driver.auth.cancelled",
        )
        self._stopping.set()
        return {"ok": True}

    # ---------------------------------------------------------------- control

    async def _handle_control(self, request: dict[str, Any]) -> dict[str, Any]:
        command = request.get("command")
        if command == "status":
            return {"ok": True, "observation": self.observation().to_dict()}
        if command == "health":
            observation = self.observation()
            return {
                "ok": True,
                "healthy": observation.healthy,
                "observation": observation.to_dict(),
            }
        if command == COMMAND_ROUTES:
            return {"ok": True, "routes": self.offered_routes.document.to_dict()}
        if command == "auth-submit":
            return await self._submit_auth(request)
        if command == "auth-cancel":
            return await self._cancel_auth(request)
        if command == "stop":
            self._enter(TunnelState.STOPPING, message_code="driver.state.stopping")
            self._stopping.set()
            return {"ok": True}
        return {"ok": False, "code": "control.command.unknown", "arguments": {}}

    # --------------------------------------------------------------- shutdown

    async def _shutdown(self) -> None:
        """Close the proxy, stop the tunnel, then exit. In that order, always."""
        if self._state not in {TunnelState.FAILED}:
            self._enter(TunnelState.STOPPING, message_code="driver.state.shutting_down")
        with contextlib.suppress(Exception):
            await self.proxy.stop()
        try:
            await asyncio.wait_for(self.plugin.stop(), PLUGIN_STOP_TIMEOUT)
        except asyncio.TimeoutError:
            self._log(
                f"driver shutdown exceeded {PLUGIN_STOP_TIMEOUT:.0f} seconds; "
                "exiting the container"
            )
        except Exception:
            pass
        with contextlib.suppress(Exception):
            await self.firewall.teardown()
        with contextlib.suppress(Exception):
            await self.control.stop()
        self.offered_routes.mark_unavailable()
        if self._state is not TunnelState.FAILED:
            self._enter(TunnelState.STOPPED, message_code="driver.state.stopped")

    def request_stop(self) -> None:
        """Signal handler entry point; the loop performs the ordered shutdown."""
        self._enter(TunnelState.STOPPING, message_code="driver.state.terminated")
        self._stopping.set()
