# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Pangolin private-resource access through the official CLI.

The login process performs OAuth device authorization and stores its reusable
session in the protected account volume. The tunnel always runs attached:
detached mode starts a second process with client credentials in its argument list,
which violates the driver contract and also escapes direct process supervision.

After login, the plugin performs Olm's authenticated token exchange before starting
the tunnel and passes its resolved exit nodes to the agent. Later peer endpoints are
read from Olm's private Unix status socket. The agent atomically adds both sets to
its default-deny transport policy. They never become general application egress
holes; application traffic still leaves only through the Pangolin interface and the
agent-owned SOCKS endpoint.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from tunnelboard_tunnel_agent.dns_hook import activate as activate_dns
from tunnelboard_tunnel_agent.dns_hook import restore as restore_dns
from tunnelboard_tunnel_agent.interfaces import find_interface
from tunnelboard_tunnel_agent.offered_routes import PROC_ROOT, read_interface_routes
from tunnelboard_tunnel_agent.plugin import (
    InvalidResponse,
    PluginContext,
    TunnelPlugin,
    VendorState,
    new_challenge_id,
)
from tunnelboard_tunnel_agent.redact import redact_line
from tunnelboard_tunnel_agent.supervise import SupervisedProcess
from tunnelboard_tunnel_contract import (
    AuthMethod,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    Endpoint,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)


KIND = "pangolin"
BINARY = "pangolin"
INTERFACE = "pangolin"
SOCKET_PATH = Path("/var/run/olm.sock")
HOME = Path("/tunnelboard/state")
ACCOUNTS_PATH = HOME / ".config" / "pangolin" / "accounts.json"
LOGIN_TIMEOUT = 180
STATUS_TIMEOUT = 2.0
BOOTSTRAP_TIMEOUT = 15.0
MAX_STATUS_BYTES = 1024 * 1024
MAX_MALFORMED_STATUS_READS = 3
MAX_BOOTSTRAP_BYTES = 1024 * 1024
MAX_TRANSPORT_ENDPOINTS = 64
MAX_INFRASTRUCTURE_NETWORKS = 64
# Olm's utility subnet is a /24 (100.96.128.0/24 by default). A wider route holding
# the DNS proxy is a resource network that happens to contain it, never the utility
# subnet, so it is never declared as infrastructure.
UTILITY_SUBNET_MIN_PREFIX = 24
# Status-socket peer fields that may list a site's resource networks. A route listed
# there is a resource, whatever else it contains.
STATUS_RESOURCE_FIELDS = ("remoteSubnets", "subnets")
RETRY_INITIAL_DELAY = 5.0
RETRY_MAX_DELAY = 60.0
TUNNEL_RECOVERY_DELAY = 15.0
# Peer endpoints are names or literals reported on every status read. A name is
# resolved again only after this long, not once per supervision cycle.
PEER_RESOLVE_TTL = 60.0
SESSION_STATUS_ERRORS = frozenset({"INVALID_USER_SESSION", "USER_ID_MISMATCH"})
# Registration refusals that a new sign-in resolves. The token exchange still accepts
# such a session, so only Olm's registration reports it. Other access policies, such
# as an expired password or missing two-factor authentication, need the dashboard.
SIGN_IN_STATUS_ERRORS = SESSION_STATUS_ERRORS | {"ORG_ACCESS_POLICY_SESSION_EXPIRED"}
CONFIG_STATUS_ERRORS = frozenset({
    "OLM_NOT_FOUND", "CLIENT_ID_NOT_FOUND", "CLIENT_NOT_FOUND", "CLIENT_BLOCKED",
    "CLIENT_PENDING", "ORG_NOT_FOUND", "USER_ID_NOT_FOUND",
})
USER_CODE_RE = re.compile(r"^First copy your one-time code:\s*([A-Z0-9-]{4,32})$")
DNS_PROXY_RE = re.compile(r"\bDNS proxy started on (?P<address>[0-9.]+):53\b")
# The CLI reads these from its environment: Olm's tunnel settings since 0.17.0, and
# its own configuration keys through the PANGOLIN_CLI_ prefix. Only reviewed values
# reach the vendor process, so a stray variable cannot change its flags, open an
# HTTP API listener, disable TLS verification, or relocate the account store.
CLI_ENVIRONMENT_PASSTHROUGH = ("PATH", "TZ")
# Since CLI 0.21.0 an organization can enforce Olm's system DNS override, which
# beats --override-dns=false. On Linux it writes a backup beside /etc/resolv.conf,
# which the read-only root refuses, and Olm then never registers. A live update that
# fails leaves the tunnel registered; the agent's DNS hook already points the
# container resolver at Olm's proxy, so only the connect-time failure is terminal.
DNS_OVERRIDE_UPDATE_FAILURE = "failed to apply dns override update"

_FAILURE_MARKERS: tuple[tuple[str, ErrorCode, str], ...] = (
    (
        "device web auth code has expired",
        ErrorCode.AUTH_TIMEOUT,
        "the device authorization expired",
    ),
    (
        "unauthorized",
        ErrorCode.CREDENTIALS_REJECTED,
        "the Pangolin sign-in was rejected",
    ),
    (
        "failed to get token with status code: 401",
        ErrorCode.CREDENTIALS_REJECTED,
        "the Pangolin sign-in was rejected",
    ),
    (
        "failed to get token with status code: 403",
        ErrorCode.CREDENTIALS_REJECTED,
        "the Pangolin sign-in was rejected",
    ),
    (
        "failed to start device web auth",
        ErrorCode.ENDPOINT_UNREACHABLE,
        "the Pangolin server did not start device authorization",
    ),
    (
        "failed to get user information",
        ErrorCode.ENDPOINT_UNREACHABLE,
        "Pangolin could not load the authorized account",
    ),
    (
        "no organization",
        ErrorCode.CONFIG_INVALID,
        "the Pangolin account has no selectable organization",
    ),
    (
        "failed to setup dns override",
        ErrorCode.CONFIG_INVALID,
        "the Pangolin organization enforces a system DNS override that the "
        "isolated container cannot apply",
    ),
)


class SessionRejected(ValueError):
    """The server explicitly rejected the saved authorization."""


class ServerUnavailable(ValueError):
    """The saved authorization cannot be checked while the server is unavailable."""


class CertificateRejected(ValueError):
    """TLS verification failed; do not retry or fall back to device login."""


def _endpoint_url(config: DriverConfig) -> str:
    raw = str(config.require_option("endpoint")).strip().rstrip("/")
    parsed = urllib.parse.urlsplit(raw)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("options.endpoint has an invalid port") from error
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError(
            "options.endpoint must be an HTTPS origin without credentials or a path"
        )
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("options.endpoint has an invalid port")
    return raw


class PangolinPlugin(TunnelPlugin):
    """Supervise device login and one attached Pangolin tunnel process."""

    kind = KIND
    auth_methods = (AuthMethod.DEVICE,)

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._login: SupervisedProcess | None = None
        self._tunnel: SupervisedProcess | None = None
        self._challenge: Challenge | None = None
        self._failure: tuple[ErrorCode, str] | None = None
        self._last_process_error = ""
        self._bootstrap_transport_endpoints: tuple[Endpoint, ...] = ()
        self._transport_endpoints: tuple[Endpoint, ...] = ()
        self._resolved_peers: dict[str, tuple[Endpoint, ...]] = {}
        self._peer_resolved_at: dict[str, float] = {}
        self._bootstrap_ready = False
        self._bootstrap_approval_pending = False
        self._dns_proxy: str | None = None
        self._dns_configured = False
        self._malformed_status_reads = 0
        self._session_available = False
        # Set while an explicit start reuses a saved session that has not connected
        # yet: a rejection then opens one device login instead of ending the attempt.
        self._may_sign_in_again = False
        self._retry_at: float | None = None
        self._retry_delay = RETRY_INITIAL_DELAY
        self._disconnected_at: float | None = None
        self._established = False
        self._stopped = False
        self._last_status: Mapping[str, Any] | None = None
        self._proc_root = PROC_ROOT

    @classmethod
    def validate(cls, config: DriverConfig) -> Sequence[ValidationWarning]:
        super().validate(config)
        _endpoint_url(config)
        return ()

    async def prepare(self) -> None:
        HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
        HOME.chmod(0o700)
        # Olm excludes loopback resolvers from automatic host-DNS discovery and
        # otherwise falls back to a public resolver that the kill switch blocks.
        # Pin its pre-tunnel lookup to the container runtime's own resolver.
        self.context.request_pre_tunnel_dns(self.context.runtime_resolver)

    async def start(self) -> None:
        self._stopped = False
        if _active_account_matches_endpoint(self.context.config):
            self._session_available = True
            self._may_sign_in_again = True
            try:
                self._bootstrap_transport_endpoints = await self._bootstrap_endpoints()
            except ServerUnavailable:
                self._schedule_retry()
                return
            except SessionRejected:
                # An expired or revoked cached session falls back to the normal
                # device authorization instead of becoming a restart loop.
                self._session_available = False
            except CertificateRejected:
                self._failure = (ErrorCode.CERTIFICATE_REJECTED, "")
                return
            except ValueError:
                self._failure = (ErrorCode.CONFIG_INVALID, "")
                return
            else:
                self._transport_endpoints = self._bootstrap_transport_endpoints
                self._bootstrap_ready = True
                self._bootstrap_approval_pending = True
                self.context.log("reusing stored Pangolin device authorization")
                return

        await self._start_login()

    async def _start_login(self) -> None:
        self._may_sign_in_again = False
        environment = _cli_environment()
        environment["BROWSER"] = "/bin/true"
        self._login = SupervisedProcess(
            [BINARY, "login", _endpoint_url(self.context.config)],
            on_line=self._on_line,
            on_raw_line=self._on_raw_line,
            env=environment,
        )
        await self._login.start()
        # The CLI's browser goroutine is optional and polling starts immediately.
        # EOF prevents it from waiting on a terminal that this image does not have.
        self._login.close_stdin()
        self.context.log("started Pangolin device authorization")

    async def _sign_in_again(self) -> VendorState:
        """Replace a saved session the server refused with one new device login.

        The session can expire under an organization policy while the token exchange
        still accepts it. Failing here would make every later start reuse the same
        session and fail the same way, with no sign-in ever offered.
        """
        await self._stop_processes()
        if self._stopped:
            return VendorState(TunnelState.STOPPED)
        self.context.reset_resolver()
        self._session_available = False
        self._failure = None
        self._last_process_error = ""
        self._retry_at = None
        self._retry_delay = RETRY_INITIAL_DELAY
        self._disconnected_at = None
        self.context.log("the saved Pangolin session was refused; a new sign-in is required")
        await self._start_login()
        return VendorState(
            TunnelState.CONNECTING, message_code="driver.auth.device_requesting"
        )

    def _on_raw_line(self, line: str) -> None:
        match = USER_CODE_RE.fullmatch(line.strip())
        if match is None or self._challenge is not None:
            return
        code = match.group(1)
        sign_in_url = (
            f"{_endpoint_url(self.context.config)}/auth/login/device?"
            + urllib.parse.urlencode({"code": code})
        )
        self._challenge = Challenge(
            id=new_challenge_id(),
            method=AuthMethod.DEVICE,
            prompt_code="driver.auth.device_required",
            expires_in=LOGIN_TIMEOUT,
            sign_in_url=sign_in_url,
        )

    def _on_line(self, line: str) -> None:
        lowered = line.lower()
        match = DNS_PROXY_RE.search(line)
        if match is not None:
            try:
                self._dns_proxy = str(ipaddress.IPv4Address(match.group("address")))
            except ipaddress.AddressValueError:
                pass
        if "error" in lowered or "failed" in lowered:
            self._last_process_error = redact_line(line)
        if DNS_OVERRIDE_UPDATE_FAILURE in lowered:
            return
        for marker, code, message in _FAILURE_MARKERS:
            if marker in lowered:
                if self._failure is not None and self._failure[0] is not ErrorCode.ENDPOINT_UNREACHABLE:
                    return
                self._failure = (code, message)
                if code is not ErrorCode.ENDPOINT_UNREACHABLE:
                    self._retry_at = None
                return

    async def observe(self) -> VendorState:
        if self._stopped:
            return VendorState(TunnelState.STOPPED)
        if self._retry_at is not None:
            recovered = await self._recovered_while_waiting()
            if recovered is not None:
                return recovered
            if time.monotonic() >= self._retry_at:
                await self._retry_session()
            if self._stopped:
                return VendorState(TunnelState.STOPPED)
            if self._retry_at is not None:
                return self._retry_state()
        state = await self._observe()
        if self._stopped:
            return VendorState(TunnelState.STOPPED)
        if state.state is TunnelState.CONNECTED:
            self._established = True
            self._may_sign_in_again = False
            self._disconnected_at = None
            self._retry_delay = RETRY_INITIAL_DELAY
        elif self._session_available:
            if state.state is TunnelState.FAILED and (
                state.error_code in {
                    ErrorCode.ENDPOINT_UNREACHABLE, ErrorCode.VENDOR_PROCESS_FAILED,
                }
                or (state.error_code is ErrorCode.TUNNEL_SETUP_FAILED
                    and state.message_code != "driver.pangolin.dns_failed")
            ):
                self._schedule_retry()
                return self._retry_state()
            if state.state is TunnelState.CONNECTING:
                now = time.monotonic()
                if self._disconnected_at is None:
                    self._disconnected_at = now
                if now - self._disconnected_at >= TUNNEL_RECOVERY_DELAY:
                    self._schedule_retry()
                    return self._retry_state()
                return replace(state, retrying=self._established)
        return state

    async def _recovered_while_waiting(self) -> VendorState | None:
        """Keep observing a live client while a retry is pending.

        Olm can reconnect on its own before the scheduled retry. Restarting it
        then would drop a tunnel that is already back, so a connection seen here
        cancels the retry instead.
        """
        if self._tunnel is None or not self._tunnel.running:
            return None
        state = await self._observe()
        if self._stopped:
            return VendorState(TunnelState.STOPPED)
        if self._login is not None:
            # The refused session was replaced by a sign-in, which ends the retry.
            return state
        if state.state is not TunnelState.CONNECTED:
            return None
        self._retry_at = None
        self._established = True
        self._may_sign_in_again = False
        self._disconnected_at = None
        self._retry_delay = RETRY_INITIAL_DELAY
        self.context.log("the Pangolin tunnel recovered before its scheduled retry")
        return state

    def _schedule_retry(self) -> None:
        self._retry_at = time.monotonic() + self._retry_delay
        self.context.log(f"Pangolin session recovery scheduled in {self._retry_delay:.0f} seconds")
        self._retry_delay = min(self._retry_delay * 2, RETRY_MAX_DELAY)

    def _retry_state(self) -> VendorState:
        # `retrying` suspends the agent's startup and reconnect bounds. Before a
        # first connection there is nothing proven to come back to, so the bound
        # stays in force and an endpoint that never works still ends the attempt.
        return VendorState(
            TunnelState.CONNECTING,
            message_code="driver.state.reconnecting",
            transport_endpoints=self._transport_endpoints,
            retrying=self._established,
        )

    async def _retry_session(self) -> None:
        # The previous observation let the agent close SOCKS and tunnel egress.
        # Stop Olm and restore bootstrap DNS before reusing the protected account.
        await self._stop_processes()
        if self._stopped:
            return
        # A killed Olm leaves the resolver on its own, now absent, DNS proxy when
        # the restore above had no backup to use. Bootstrap must resolve by name.
        self.context.reset_resolver()
        self._retry_at = None
        self._failure = None
        self._last_process_error = ""
        try:
            endpoints = await self._bootstrap_endpoints()
        except ServerUnavailable:
            if not self._stopped:
                self._schedule_retry()
        except SessionRejected:
            self._failure = (ErrorCode.CREDENTIALS_REJECTED, "")
        except CertificateRejected:
            self._failure = (ErrorCode.CERTIFICATE_REJECTED, "")
        except ValueError:
            self._failure = (ErrorCode.CONFIG_INVALID, "")
        else:
            if not self._stopped:
                self._bootstrap_transport_endpoints = endpoints
                self._transport_endpoints = endpoints
                self._bootstrap_ready = True
                self._bootstrap_approval_pending = True
                self._disconnected_at = None

    async def _observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            if code is ErrorCode.CREDENTIALS_REJECTED and self._may_sign_in_again:
                return await self._sign_in_again()
            return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")

        if self._tunnel is None:
            if self._bootstrap_approval_pending:
                self._bootstrap_approval_pending = False
                return VendorState(
                    TunnelState.CONNECTING,
                    message_code="driver.pangolin.bootstrap_approving",
                    transport_endpoints=self._transport_endpoints,
                )
            await self._advance_login()
            if self._failure is not None:
                code, message = self._failure
                return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")
            if self._tunnel is None:
                state = (
                    TunnelState.AUTH_REQUIRED
                    if self._challenge
                    else TunnelState.CONNECTING
                )
                return VendorState(
                    state,
                    challenge=self._challenge,
                    message_code=(
                        "driver.pangolin.bootstrap_approving"
                        if self._bootstrap_ready
                        else "driver.auth.device_required"
                        if self._challenge
                        else "driver.auth.device_requesting"
                    ),
                    transport_endpoints=self._transport_endpoints,
                )

        if not self._tunnel.running:
            detail = (
                f": {self._last_process_error}" if self._last_process_error else ""
            )
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.VENDOR_PROCESS_FAILED,
                message_code="driver.error.vendor_process_failed",
                message_arguments={"exit_code": self._tunnel.returncode or 1},
                transport_endpoints=self._transport_endpoints,
            )

        status = await self._read_status()
        self._last_status = status
        if status is None:
            return VendorState(
                TunnelState.CONNECTING,
                message_code="driver.pangolin.status_waiting",
                transport_endpoints=self._transport_endpoints,
            )
        # Olm may publish the peer that just failed and its error in the same
        # response. Preserve that endpoint in the final observation so the agent
        # can synchronize the narrow transport hole before it records the failure.
        # This also keeps the useful peer set available in diagnostics and retries.
        peer_endpoints = await self._peer_endpoints(status)
        self._transport_endpoints = _merge_transport_endpoints(
            self._bootstrap_transport_endpoints, peer_endpoints
        )
        failure = status.get("error")
        if isinstance(failure, Mapping) and failure.get("message"):
            message = redact_line(str(failure["message"]), limit=320)
            code = redact_line(str(failure.get("code", "")), limit=80)
            detail = f"{code}: {message}" if code else message
            if code in SIGN_IN_STATUS_ERRORS and self._may_sign_in_again:
                return await self._sign_in_again()
            if code in SESSION_STATUS_ERRORS or code.startswith("ORG_ACCESS_POLICY_"):
                error_code = ErrorCode.CREDENTIALS_REJECTED
            elif code in CONFIG_STATUS_ERRORS or code.startswith("TERMINATED_"):
                error_code = ErrorCode.CONFIG_INVALID
            else:
                error_code = ErrorCode.TUNNEL_SETUP_FAILED
            return VendorState(
                TunnelState.FAILED,
                error_code=error_code,
                message_code=f"driver.error.{error_code.value}",
                transport_endpoints=self._transport_endpoints,
            )

        interface = find_interface((INTERFACE,))
        if (
            status.get("connected") is True
            and status.get("registered") is True
            and interface
        ):
            if self._dns_proxy is None:
                return VendorState(
                    TunnelState.CONNECTING,
                    message_code="driver.pangolin.dns_waiting",
                    transport_endpoints=self._transport_endpoints,
                )
            if not self._dns_configured:
                try:
                    configured = activate_dns((self._dns_proxy,))
                except OSError:
                    configured = False
                if not configured:
                    return VendorState(
                        TunnelState.FAILED,
                        error_code=ErrorCode.TUNNEL_SETUP_FAILED,
                        message_code="driver.pangolin.dns_failed",
                        transport_endpoints=self._transport_endpoints,
                    )
                self._dns_configured = True
                self.context.log("installed Pangolin tunnel DNS")
            self._challenge = None
            peers = status.get("peers")
            peer_states = (
                tuple(peer for peer in peers.values() if isinstance(peer, Mapping))
                if isinstance(peers, Mapping)
                else ()
            )
            if peer_states and not any(
                peer.get("connected") is True for peer in peer_states
            ):
                return VendorState(
                    TunnelState.CONNECTING,
                    message_code="driver.pangolin.peer_waiting",
                    transport_endpoints=self._transport_endpoints,
                )
            return VendorState(
                TunnelState.CONNECTED,
                tunnel_interface=interface,
                message_code="driver.state.connected",
                transport_endpoints=self._transport_endpoints,
            )
        return VendorState(
            TunnelState.CONNECTING,
            message_code="driver.pangolin.peer_connecting",
            transport_endpoints=self._transport_endpoints,
        )

    async def _advance_login(self) -> None:
        login = self._login
        if login is None:
            if self._bootstrap_ready:
                self._bootstrap_ready = False
                await self._start_tunnel()
            return
        if login.running:
            return
        if login.returncode != 0:
            self._failure = (
                ErrorCode.VENDOR_PROCESS_FAILED,
                f"{BINARY} login exited with status {login.returncode}",
            )
            return
        self._protect_session_files()
        self._challenge = None
        self._login = None
        self._session_available = True
        self.context.log("Pangolin device authorization completed")
        try:
            self._bootstrap_transport_endpoints = await self._bootstrap_endpoints()
            self._transport_endpoints = self._bootstrap_transport_endpoints
        except ServerUnavailable:
            self._schedule_retry()
            return
        except SessionRejected:
            self._failure = (ErrorCode.CREDENTIALS_REJECTED, "")
            return
        except CertificateRejected:
            self._failure = (ErrorCode.CERTIFICATE_REJECTED, "")
            return
        except ValueError as error:
            self._failure = (ErrorCode.CONFIG_INVALID, str(error))
            return
        self._bootstrap_ready = True
        self.context.log("approved Pangolin bootstrap transport endpoints")

    async def _start_tunnel(self) -> None:
        environment = _cli_environment()
        self._tunnel = SupervisedProcess(
            [
                BINARY,
                "up",
                "--attach",
                f"--interface-name={INTERFACE}",
                "--override-dns=false",
                f"--netstack-dns={self.context.runtime_resolver}",
            ],
            on_line=self._on_line,
            env=environment,
        )
        await self._tunnel.start()
        self._tunnel.close_stdin()
        self.context.log("started the attached Pangolin tunnel client")

    async def _bootstrap_endpoints(self) -> tuple[Endpoint, ...]:
        """Fetch the authenticated exit nodes before Olm attempts hole punching."""
        account = _load_active_account()
        try:
            payload = await asyncio.wait_for(
                asyncio.to_thread(
                    _request_exit_nodes,
                    _endpoint_url(self.context.config),
                    account,
                ),
                BOOTSTRAP_TIMEOUT,
            )
        except urllib.error.HTTPError as error:
            if error.code in {401, 403}:
                raise SessionRejected("Pangolin rejected the saved session") from error
            if error.code in {408, 429} or 500 <= error.code <= 599:
                raise ServerUnavailable("Pangolin is temporarily unavailable") from error
            raise ValueError("Pangolin rejected the bootstrap request") from error
        except (ssl.SSLCertVerificationError, urllib.error.URLError) as error:
            if isinstance(error, ssl.SSLCertVerificationError) or isinstance(
                getattr(error, "reason", None), ssl.SSLCertVerificationError
            ):
                raise CertificateRejected("Pangolin TLS verification failed") from error
            raise ServerUnavailable("Pangolin is temporarily unavailable") from error
        except (OSError, TimeoutError) as error:
            raise ServerUnavailable(
                "Pangolin bootstrap endpoints could not be retrieved"
            ) from error

        data = payload.get("data")
        nodes = data.get("exitNodes") if isinstance(data, Mapping) else None
        if not isinstance(nodes, list):
            raise ValueError("Pangolin returned no bootstrap endpoints")

        found: list[Endpoint] = []
        has_endpoint = False
        for node in nodes:
            if not isinstance(node, Mapping):
                continue
            host = _exit_node_host(node.get("endpoint"))
            port = node.get("relayPort")
            if host is None or isinstance(port, bool) or not isinstance(port, int):
                continue
            if not 1 <= port <= 65535:
                continue
            has_endpoint = True
            value = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            for endpoint in await _resolve_udp_endpoint(value):
                if endpoint not in found:
                    found.append(endpoint)
                if len(found) >= MAX_TRANSPORT_ENDPOINTS:
                    return tuple(found)
        if not found:
            if has_endpoint or not nodes:
                raise ServerUnavailable("Pangolin returned no usable bootstrap endpoints")
            raise ValueError("Pangolin returned no usable bootstrap endpoints")
        return tuple(found)

    def _protect_session_files(self) -> None:
        for path in HOME.rglob("*"):
            try:
                path.chmod(0o700 if path.is_dir() else 0o600)
            except OSError as error:
                raise ValueError("could not protect the Pangolin session store") from error

    async def _read_status(self) -> dict[str, Any] | None:
        """Return Olm's status, or None while it cannot be read yet.

        A malformed reply is tolerated a few times in a row, because Olm can answer
        while it is still starting or restarting its listener; only a persistent
        one is a failure.
        """
        if not SOCKET_PATH.exists():
            return None
        try:
            raw = await asyncio.wait_for(self._request_status(), STATUS_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        if len(raw) > MAX_STATUS_BYTES:
            raise ValueError("the Pangolin status response exceeded its size limit")
        try:
            payload = _parse_status_response(raw)
        except ValueError:
            self._malformed_status_reads += 1
            if self._malformed_status_reads >= MAX_MALFORMED_STATUS_READS:
                raise
            return None
        self._malformed_status_reads = 0
        return payload

    @staticmethod
    async def _request_status() -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(SOCKET_PATH))
        try:
            # HTTP/1.0: the server answers with a plain body that ends when it
            # closes the connection, so no chunked framing is needed to find it.
            writer.write(b"GET /status HTTP/1.0\r\nHost: localhost\r\n\r\n")
            await writer.drain()
            raw = bytearray()
            while chunk := await reader.read(64 * 1024):
                raw.extend(chunk)
                if len(raw) > MAX_STATUS_BYTES:
                    break
            return bytes(raw)
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def _peer_endpoints(self, status: Mapping[str, Any]) -> tuple[Endpoint, ...]:
        peers = status.get("peers")
        if not isinstance(peers, Mapping):
            return self._transport_endpoints
        found: list[Endpoint] = []
        current: list[str] = []
        for peer in peers.values():
            if not isinstance(peer, Mapping):
                continue
            raw = peer.get("endpoint")
            if not isinstance(raw, str) or not raw.strip():
                continue
            if raw.strip() not in current:
                current.append(raw.strip())
            if len(current) >= MAX_TRANSPORT_ENDPOINTS:
                break
        now = time.monotonic()
        stale = [
            value
            for value in current
            if value not in self._resolved_peers
            or now - self._peer_resolved_at.get(value, float("-inf")) >= PEER_RESOLVE_TTL
        ]
        # Concurrently: each lookup is bounded, but in sequence they add up to a
        # supervision cycle that no longer runs once a second.
        results = await asyncio.gather(*(_resolve_udp_endpoint(value) for value in stale))
        for value, resolved in zip(stale, results):
            if resolved:
                self._resolved_peers[value] = resolved
                self._peer_resolved_at[value] = now
        for value in current:
            for endpoint in self._resolved_peers.get(value, ()):
                if endpoint not in found:
                    found.append(endpoint)
                if len(found) >= MAX_TRANSPORT_ENDPOINTS:
                    return tuple(found)
        self._resolved_peers = {
            value: endpoints
            for value, endpoints in self._resolved_peers.items()
            if value in current
        }
        self._peer_resolved_at = {
            value: moment
            for value, moment in self._peer_resolved_at.items()
            if value in self._resolved_peers
        }
        return tuple(found)

    def infrastructure_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Olm's own control-plane routes on the tunnel, derived from client state.

        Read from the pinned client (CLI 0.24.3, olm v1.11.2, newt v1.22.2):

        - the utility subnet, which holds Olm's DNS proxy and every alias address,
          is the most specific tunnel route containing the DNS proxy address this
          plugin already accepts from Olm's lifecycle output. It must be at least a
          /24 and not a resource network the status socket lists, so a resource
          that merely contains the proxy is never hidden when the utility route is
          missing;
        - a site server address is each status-socket `peerAddress`, as a host
          network. Olm v1.11.2 declares that field but never fills it, so with the
          pinned client there is nothing to derive and nothing is guessed;
        - the exit-node server is `exitNode.endpoint` in the status socket, which
          Olm's exit-node monitor sets to the bare server address.

        newt v1.22.2 installs server host routes in the kernel only on macOS, so on
        Linux the last two normally match no route; they are declared anyway so an
        upgrade that adds them cannot turn a server address into an offer.
        """
        found: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        proxy = self._dns_proxy
        status = self._last_status
        if proxy is not None:
            try:
                routes = read_interface_routes(INTERFACE, self._proc_root)
            except OSError:
                routes = ()
            address = ipaddress.ip_address(proxy)
            resources = _status_resource_networks(status)
            # Without the utility route, a wide resource holding the proxy address
            # would be the narrowest match. Only a route as narrow as the utility
            # subnet, and not listed as a resource, can be it.
            containing = [
                route
                for route in routes
                if route.version == address.version
                and route.prefixlen >= UTILITY_SUBNET_MIN_PREFIX
                and address in route
                and route not in resources
            ]
            if containing:
                found.append(max(containing, key=lambda route: route.prefixlen))
        if isinstance(status, Mapping):
            peers = status.get("peers")
            if isinstance(peers, Mapping):
                for peer in peers.values():
                    if isinstance(peer, Mapping):
                        host = _host_network(peer.get("peerAddress"))
                        if host is not None:
                            found.append(host)
            exit_node = status.get("exitNode")
            if isinstance(exit_node, Mapping):
                host = _host_network(exit_node.get("endpoint"))
                if host is not None:
                    found.append(host)
        return tuple(dict.fromkeys(found))[:MAX_INFRASTRUCTURE_NETWORKS]

    async def submit_auth(self, response: ChallengeResponse) -> None:
        raise InvalidResponse("Pangolin device authorization is completed in the browser")

    async def stop(self) -> None:
        self._stopped = True
        self._retry_at = None
        await self._stop_processes()

    async def _stop_processes(self) -> None:
        tunnel, self._tunnel = self._tunnel, None
        login, self._login = self._login, None
        try:
            if tunnel is not None:
                await tunnel.stop()
            if login is not None:
                await login.stop()
        finally:
            if self._dns_configured:
                restore_dns()
            self._dns_configured = False
            self._dns_proxy = None
            self._challenge = None
            self._bootstrap_ready = False
            self._bootstrap_approval_pending = False
            self._bootstrap_transport_endpoints = ()
            self._transport_endpoints = ()
            self._resolved_peers.clear()
            self._last_status = None
            self._peer_resolved_at.clear()
            SOCKET_PATH.unlink(missing_ok=True)


def _cli_environment() -> dict[str, str]:
    """Return the complete, reviewed environment for one CLI process."""
    environment = {
        name: os.environ[name]
        for name in CLI_ENVIRONMENT_PASSTHROUGH
        if name in os.environ
    }
    environment.update(
        {
            "HOME": str(HOME),
            "NO_COLOR": "1",
            "PANGOLIN_CLI_DISABLE_UPDATE_CHECK": "true",
            # Companion mode would replace the protected account store with a
            # desktop client's read-only session. The image ships no desktop
            # client; this keeps the account store authoritative regardless.
            "PANGOLIN_CLI_DISABLE_COMPANION_MODE": "true",
        }
    )
    return environment


def _status_resource_networks(
    status: Any,
) -> frozenset[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Resource networks a status-socket document lists for its peers, if any."""
    found: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    peers = status.get("peers") if isinstance(status, Mapping) else None
    if not isinstance(peers, Mapping):
        return frozenset()
    for peer in peers.values():
        if not isinstance(peer, Mapping):
            continue
        for name in STATUS_RESOURCE_FIELDS:
            values = peer.get(name)
            if not isinstance(values, list):
                continue
            for value in values[:MAX_INFRASTRUCTURE_NETWORKS * 16]:
                if not isinstance(value, str):
                    continue
                try:
                    found.add(ipaddress.ip_network(value.strip(), strict=False))
                except ValueError:
                    continue
    return frozenset(found)


def _host_network(
    value: Any,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """A literal server address from the status socket as a host network.

    Olm keeps server addresses with or without a prefix and routes them as host
    routes, so any prefix is dropped. Hostnames and endpoints with ports are not
    server addresses and are ignored.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        address = ipaddress.ip_address(value.strip().split("/", 1)[0])
    except ValueError:
        return None
    return ipaddress.ip_network(f"{address}/{address.max_prefixlen}")
def _parse_status_response(raw: bytes) -> dict[str, Any]:
    """Parse one complete HTTP response from Olm's status socket."""
    head, separator, body = raw.partition(b"\r\n\r\n")
    status_line, _, header_block = head.partition(b"\r\n")
    if not separator or not re.fullmatch(rb"HTTP/1\.[01] 200( .*)?", status_line):
        raise ValueError("the Pangolin status socket returned an invalid response")
    headers = {
        name.strip().lower(): value.strip().lower()
        for name, _, value in (
            line.partition(b":") for line in header_block.split(b"\r\n") if line
        )
    }
    if b"chunked" in headers.get(b"transfer-encoding", b""):
        body = _dechunk(body)
    try:
        payload = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("the Pangolin status socket returned invalid JSON") from error
    if not isinstance(payload, dict):
        raise ValueError("the Pangolin status response is not an object")
    return payload


def _dechunk(body: bytes) -> bytes:
    decoded = bytearray()
    remainder = body
    while True:
        size_line, separator, remainder = remainder.partition(b"\r\n")
        if not separator:
            raise ValueError("the Pangolin status response has a truncated chunk")
        try:
            size = int(size_line.split(b";", 1)[0].strip(), 16)
        except ValueError as error:
            raise ValueError("the Pangolin status response has an invalid chunk") from error
        if size == 0:
            return bytes(decoded)
        if len(remainder) < size + 2 or remainder[size : size + 2] != b"\r\n":
            raise ValueError("the Pangolin status response has a truncated chunk")
        decoded.extend(remainder[:size])
        remainder = remainder[size + 2 :]


def _merge_transport_endpoints(
    *groups: Sequence[Endpoint],
) -> tuple[Endpoint, ...]:
    """Keep bootstrap coordination reachable while peer endpoints rotate."""
    merged: list[Endpoint] = []
    for group in groups:
        for endpoint in group:
            if endpoint not in merged:
                merged.append(endpoint)
            if len(merged) >= MAX_TRANSPORT_ENDPOINTS:
                return tuple(merged)
    return tuple(merged)


def _load_active_account() -> Mapping[str, Any]:
    """Read only the protected account selected by the completed CLI login."""
    if ACCOUNTS_PATH.is_symlink() or not ACCOUNTS_PATH.is_file():
        raise ValueError("the Pangolin account store is unavailable")
    raw = ACCOUNTS_PATH.read_bytes()
    if len(raw) > MAX_BOOTSTRAP_BYTES:
        raise ValueError("the Pangolin account store is too large")
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("the Pangolin account store is invalid") from error
    if not isinstance(payload, Mapping):
        raise ValueError("the Pangolin account store is invalid")
    active_user = _mapping_value(payload, "activeUserId")
    accounts = _mapping_value(payload, "accounts")
    account = accounts.get(active_user) if isinstance(accounts, Mapping) else None
    if not isinstance(active_user, str) or not isinstance(account, Mapping):
        raise ValueError("the Pangolin account store has no active account")
    credentials = _mapping_value(account, "olmCredentials")
    required = (
        _mapping_value(account, "sessionToken"),
        _mapping_value(account, "orgId"),
        _mapping_value(credentials, "id")
        if isinstance(credentials, Mapping)
        else None,
        _mapping_value(credentials, "secret")
        if isinstance(credentials, Mapping)
        else None,
    )
    if not all(isinstance(value, str) and value for value in required):
        raise ValueError("the Pangolin active account is incomplete")
    return {
        "host": _mapping_value(account, "host"),
        "sessionToken": required[0],
        "orgId": required[1],
        "olmCredentials": {"id": required[2], "secret": required[3]},
    }


def _active_account_matches_endpoint(config: DriverConfig) -> bool:
    """Reuse only a complete account issued by the configured Pangolin origin."""
    try:
        account = _load_active_account()
    except ValueError:
        return False
    host = account.get("host")
    return isinstance(host, str) and host.rstrip("/") == _endpoint_url(config)


def _mapping_value(mapping: Mapping[str, Any], name: str) -> Any:
    """Read a Viper JSON key without depending on its emitted capitalization."""
    wanted = name.casefold()
    for key, value in mapping.items():
        if isinstance(key, str) and key.casefold() == wanted:
            return value
    return None


def _request_exit_nodes(
    endpoint: str, account: Mapping[str, Any]
) -> Mapping[str, Any]:
    """Use Pangolin's Olm token exchange without exposing its returned token."""
    credentials = account["olmCredentials"]
    assert isinstance(credentials, Mapping)
    body = json.dumps(
        {
            "olmId": credentials["id"],
            "secret": credentials["secret"],
            "userToken": account["sessionToken"],
            "orgId": account["orgId"],
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{endpoint}/api/v1/auth/olm/get-token",
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-CSRF-Token": "x-csrf-protection",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _RejectRedirects()
    )
    with opener.open(request, timeout=BOOTSTRAP_TIMEOUT) as response:
        raw = response.read(MAX_BOOTSTRAP_BYTES + 1)
    if len(raw) > MAX_BOOTSTRAP_BYTES:
        raise ValueError("the Pangolin bootstrap response is too large")
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        # A 200 that is not JSON comes from something in front of the server, such
        # as a maintenance page or a proxy, not from a rejected configuration.
        raise ServerUnavailable("the Pangolin bootstrap response is not JSON") from error
    if not isinstance(payload, Mapping) or payload.get("success") is not True:
        raise ValueError("the Pangolin bootstrap request was rejected")
    return payload


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Keep the protected token request on the configured HTTPS origin."""

    def redirect_request(self, request, file_pointer, code, message, headers, url):
        del request, file_pointer, code, message, headers, url
        return None


def _exit_node_host(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    parsed = urllib.parse.urlsplit(f"//{value.strip()}")
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        return None
    return parsed.hostname


async def _resolve_udp_endpoint(value: str) -> tuple[Endpoint, ...]:
    """Resolve one Olm `host:port` endpoint to bounded literal UDP holes."""
    parsed = urllib.parse.urlsplit(f"//{value}")
    try:
        port = parsed.port
    except ValueError:
        return ()
    host = parsed.hostname
    if not host or port is None or not 1 <= port <= 65535:
        return ()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            results = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(
                    host, port, type=socket.SOCK_DGRAM
                ),
                STATUS_TIMEOUT,
            )
        except (OSError, asyncio.TimeoutError):
            return ()
        addresses = [result[4][0] for result in results]
    else:
        addresses = [host]
    unique: list[Endpoint] = []
    for address in addresses:
        try:
            endpoint = Endpoint(address, port, "udp")
        except ValueError:
            continue
        if endpoint not in unique:
            unique.append(endpoint)
    return tuple(unique[:8])
