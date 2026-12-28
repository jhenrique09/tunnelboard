# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fortinet SSL VPN through `openfortivpn`, the client that actually runs headless.

The architecture document originally made the official FortiClient the primary
Fortinet driver, for its vendor support guarantee. A retired `forticlient-gui` spike
withdrew that: its tunnel worker stops at `Get DBUS session bus
address` and then spins, allocating without bound, because the SSL-VPN worker in that
build is coupled to a desktop session that a container does not have. The
`openfortivpn` spike beside it then proved this client end to end against the same
gateway.

Two design notes, because both differ from the document and the reasons matter:

**State comes from the interface, not from the log.** `openfortivpn` has no control
API, so there is no typed surface to read. Rather than promote its output to a
protocol, the authoritative signal here is the PPP interface itself — present, up
and running — which is the same evidence the firewall rule keys on. Output is used
only to classify *why* something failed, which is what an operator message is for.

**SAML uses the client's own callback listener.** The document prefers a host-side
listener on an ephemeral port with the cookie delivered on stdin. That is not
reachable for Fortinet: the gateway dictates the redirect target from its own
`sso_port`, so an ephemeral port is not an option, and performing the id-to-cookie
exchange on the host would mean reimplementing an undocumented gateway endpoint.
Keeping the exchange inside the vendor client avoids guessing at it. The collision
the document worried about is real but unavoidable either way, so the host
serialises interactive sign-ins instead.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path

from tunnelboard_tunnel_agent.bridge import BridgeError, LoopbackBridge
from tunnelboard_tunnel_agent.callback import SUCCESS_CALLBACK_RESPONSE, callback_response
from tunnelboard_tunnel_agent.interfaces import NET_CLASS, find_interface
from tunnelboard_tunnel_agent.plugin import (
    InvalidResponse,
    PluginContext,
    TunnelPlugin,
    VendorState,
    new_challenge_id,
)
from tunnelboard_tunnel_agent.supervise import SupervisedProcess
from tunnelboard_tunnel_agent.recovery import SessionRecovery
from tunnelboard_tunnel_contract import (
    AuthMethod,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)

from .pinentry import PINENTRY_BINARY, SECRET_SOCKET


KIND = "fortinet"
BINARY = "openfortivpn"
PPP_DEVICE = "/dev/ppp"
PPP_MAJOR = 108
PPP_MINOR = 0
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
CERT_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{40,128}$")
REALM_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
TRUSTED_CERT_OUTPUT_RE = re.compile(
    r"^\s*(?:ERROR:\s*)?--trusted-cert\s+([0-9a-fA-F]{64})\s*$"
)
FIRST_USE_CERT_OUTPUT_RE = re.compile(
    r"^\s*(?:INFO:\s*)?--trusted-cert\s+([0-9a-fA-F]{64})\s*$"
)
FORTINET_CALLBACK_SUCCESS = b"SAML session id received from Fortinet server."
SAML_CALLBACK_TIMEOUT = 180
DEFAULT_SAML_CALLBACK_PORT = 8020
DEFAULT_RECONNECT_INTERVAL_SECONDS = 5
MAX_RECONNECT_INTERVAL_SECONDS = 60

# Output markers, used to classify a failure rather than to decide success.
_FAILURE_MARKERS: tuple[tuple[str, ErrorCode, str], ...] = (
    (
        "the certificate digest is not in the local whitelist",
        ErrorCode.CERTIFICATE_REJECTED,
        "the gateway certificate is not trusted; record its digest in the "
        "connection's trusted_cert option",
    ),
    (
        "gateway certificate validation failed",
        ErrorCode.CERTIFICATE_REJECTED,
        "the gateway certificate could not be validated",
    ),
    (
        # openfortivpn 1.24 reports `ret=6` this way and then exits through the
        # generic authentication failure. The password was not rejected, so it is
        # not classified as rejected credentials, which would discard a saved one.
        "replied to authentication with an unsupported challenge",
        ErrorCode.UNSUPPORTED_PROFILE,
        "the gateway asked for a sign-in challenge that openfortivpn does not support",
    ),
    ("authentication failed", ErrorCode.CREDENTIALS_REJECTED, "the gateway rejected the sign-in"),
    ("wrong credentials", ErrorCode.CREDENTIALS_REJECTED, "the gateway rejected the credentials"),
    ("access denied", ErrorCode.CREDENTIALS_REJECTED, "the gateway denied access"),
    (
        "could not authenticate to gateway",
        ErrorCode.CREDENTIALS_REJECTED,
        "the gateway did not accept this sign-in",
    ),
    (
        "finally failed to retrieve saml authentication token",
        ErrorCode.AUTH_TIMEOUT,
        "the browser callback was not accepted within the gateway's 3-minute window",
    ),
    (
        "lacks ppp kernel support",
        ErrorCode.TUNNEL_SETUP_FAILED,
        "the container was denied /dev/ppp; the runtime needs the PPP device "
        "cgroup rule, not more privilege",
    ),
    (
        "could not open the /dev/ppp device",
        ErrorCode.TUNNEL_SETUP_FAILED,
        "the container was denied /dev/ppp; add the PPP device cgroup rule to the "
        "runtime, which is what is missing, rather than privileged mode",
    ),
    (
        "couldn't set tty to ppp discipline",
        ErrorCode.TUNNEL_SETUP_FAILED,
        "the kernel refused PPP to the container; the ppp_async module must be loaded "
        "on the machine that runs the containers",
    ),
    (
        "could not connect to gateway",
        ErrorCode.ENDPOINT_UNREACHABLE,
        "the gateway did not answer",
    ),
    ("could not resolve", ErrorCode.ENDPOINT_UNREACHABLE, "the gateway name did not resolve"),
)


# The steps between the sign-in and PPP. openfortivpn reports one that failed, waits
# for its persistent interval and repeats all of them, so on its own the failure
# looks like a negotiation that never ends.
_STAGE_FAILURES: tuple[tuple[str, ErrorCode], ...] = (
    ("error: getaddrinfo:", ErrorCode.ENDPOINT_UNREACHABLE),
    ("error: connect:", ErrorCode.ENDPOINT_UNREACHABLE),
    ("error: ssl_connect:", ErrorCode.ENDPOINT_UNREACHABLE),
    ("error: vpn allocation request failed", ErrorCode.TUNNEL_SETUP_FAILED),
    ("error: could not get vpn configuration", ErrorCode.TUNNEL_SETUP_FAILED),
    ("error: could not start tunnel", ErrorCode.TUNNEL_SETUP_FAILED),
    ("error: pppd:", ErrorCode.TUNNEL_SETUP_FAILED),
)
# One failure may be a passing network error, and giving up costs the operator
# another browser sign-in.
STAGE_FAILURE_LIMIT = 3
MAX_REPORTED_ERRORS = 20


def _fortinet_callback_response(response: bytes) -> bytes:
    """Replace vendor prose with one reviewed fixed callback outcome."""
    if FORTINET_CALLBACK_SUCCESS in response:
        return SUCCESS_CALLBACK_RESPONSE
    return callback_response("failed")


_SAML_LISTENING = "listening for saml login"
MAX_SECRET_REQUEST_BYTES = 1024
CERTIFICATE_CONFIRMATION_TIMEOUT = 180


class _SecretBroker:
    """Serve in-memory credentials to the private pinentry child."""

    def __init__(self, path: Path = SECRET_SOCKET) -> None:
        self.path = path
        self._server: asyncio.AbstractServer | None = None
        self._password: str | None = None
        self._pending_otp: asyncio.Future[str] | None = None
        self._pending_certificate: asyncio.Future[str] | None = None
        self._certificate_digest: str | None = None

    @property
    def awaiting_otp(self) -> bool:
        return self._pending_otp is not None and not self._pending_otp.done()

    @property
    def awaiting_certificate(self) -> bool:
        return (
            self._pending_certificate is not None
            and not self._pending_certificate.done()
        )

    @property
    def certificate_digest(self) -> str | None:
        return self._certificate_digest if self.awaiting_certificate else None

    async def start(self, password: str | None = None) -> None:
        self._password = password
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.parent.chmod(0o700)
        self.path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._serve, str(self.path))
        self.path.chmod(0o600)

    async def submit_otp(self, token: str) -> None:
        pending = self._pending_otp
        if pending is None or pending.done():
            raise InvalidResponse("the tunnel client is not asking for a token")
        pending.set_result(token)

    async def submit_certificate(self, digest: str) -> None:
        pending = self._pending_certificate
        if (
            pending is None
            or pending.done()
            or self._certificate_digest != digest
        ):
            raise InvalidResponse("the gateway certificate confirmation is no longer pending")
        pending.set_result(digest)

    async def stop(self) -> None:
        self._password = None
        pending, self._pending_otp = self._pending_otp, None
        if pending is not None and not pending.done():
            pending.cancel()
        certificate, self._pending_certificate = self._pending_certificate, None
        self._certificate_digest = None
        if certificate is not None and not certificate.done():
            certificate.cancel()
        server, self._server = self._server, None
        if server is not None:
            server.close()
        self.path.unlink(missing_ok=True)

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        response: dict[str, object] = {"ok": False}
        pending: asyncio.Future[str] | None = None
        try:
            raw = await asyncio.wait_for(reader.readline(), 10)
            if not raw or len(raw) > MAX_SECRET_REQUEST_BYTES:
                raise ValueError("invalid request")
            request = json.loads(raw)
            kind = request.get("kind") if isinstance(request, dict) else None
            if kind == "password" and self._password:
                response = {"ok": True, "secret": self._password}
            elif kind == "otp" and not self.awaiting_otp:
                pending = asyncio.get_running_loop().create_future()
                self._pending_otp = pending
                response = {"ok": True, "secret": await pending}
            elif kind == "certificate" and not self.awaiting_certificate:
                digest = request.get("digest")
                if not isinstance(digest, str) or not CERT_DIGEST_RE.fullmatch(digest):
                    raise ValueError("invalid certificate digest")
                pending = asyncio.get_running_loop().create_future()
                self._pending_certificate = pending
                self._certificate_digest = digest
                response = {
                    "ok": True,
                    "secret": await asyncio.wait_for(
                        pending, CERTIFICATE_CONFIRMATION_TIMEOUT
                    ),
                }
        except (OSError, ValueError, json.JSONDecodeError, asyncio.TimeoutError):
            pass
        except asyncio.CancelledError:
            raise
        finally:
            if pending is not None and self._pending_otp is pending:
                self._pending_otp = None
            if pending is not None and self._pending_certificate is pending:
                self._pending_certificate = None
                self._certificate_digest = None
            try:
                writer.write(
                    (json.dumps(response, separators=(",", ":")) + "\n").encode()
                )
                await writer.drain()
            except OSError:
                pass
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()


def _credential_config(username: str) -> int:
    """Return a read descriptor containing only the username configuration."""
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, f"username = {username}\n".encode("utf-8"))
    except Exception:
        os.close(read_fd)
        raise
    finally:
        os.close(write_fd)
    return read_fd


def _credential(value: str | None, label: str, limit: int) -> str:
    if (
        not value
        or value != value.strip()
        or any(character in value for character in "\r\n\0")
    ):
        raise InvalidResponse(f"the gateway requires a valid {label}")
    if len(value.encode("utf-8")) > limit:
        raise InvalidResponse(f"the {label} is too long for openfortivpn")
    return value


class FortinetPlugin(TunnelPlugin):
    """One `openfortivpn` process and the PPP interface it brings up."""

    kind = KIND
    auth_methods = (AuthMethod.PASSWORD, AuthMethod.OTP, AuthMethod.SAML)

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._process: SupervisedProcess | None = None
        self._bridge: LoopbackBridge | None = None
        self._challenge: Challenge | None = None
        self._failure: tuple[ErrorCode, str] | None = None
        self._interface: str | None = None
        self._saml_announced = False
        self._gateway_certificate_sha256: str | None = None
        self._secrets = _SecretBroker()
        self._username: str | None = None
        self._password: str | None = None
        self._recovery = SessionRecovery()
        self._stage_failures = 0
        self._reported_errors: set[str] = set()

    # ------------------------------------------------------------- validation

    @classmethod
    def validate(cls, config: DriverConfig) -> Sequence[ValidationWarning]:
        super().validate(config)
        warnings: list[ValidationWarning] = []
        gateway = str(config.require_option("gateway"))
        if not HOSTNAME_RE.fullmatch(gateway):
            raise ValueError(f"options.gateway is not a valid host name: {gateway!r}")
        port = config.option("port", 443)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("options.port must be a port between 1 and 65535")

        realm = config.option("realm")
        if realm is not None and not REALM_RE.fullmatch(str(realm)):
            raise ValueError("options.realm contains unsupported characters")

        trusted = config.option("trusted_cert")
        if trusted is not None and not CERT_DIGEST_RE.fullmatch(str(trusted)):
            raise ValueError("options.trusted_cert must be a hexadecimal certificate digest")
        if trusted is None:
            warnings.append(
                ValidationWarning(
                    "no_pinned_certificate",
                    "driver.warning.certificate_first_use",
                )
            )

        if config.authentication is AuthMethod.SAML:
            sso_port = config.option("sso_port", DEFAULT_SAML_CALLBACK_PORT)
            if not isinstance(sso_port, int) or isinstance(sso_port, bool) or not 1 <= sso_port <= 65535:
                raise ValueError(
                    "options.sso_port must be a port between 1 and 65535"
                )
        reconnect_interval = config.option(
            "persistent_interval", DEFAULT_RECONNECT_INTERVAL_SECONDS
        )
        if (
            not isinstance(reconnect_interval, int)
            or isinstance(reconnect_interval, bool)
            or not 0 <= reconnect_interval <= MAX_RECONNECT_INTERVAL_SECONDS
        ):
            raise ValueError(
                "options.persistent_interval must be a whole number between 0 and "
                f"{MAX_RECONNECT_INTERVAL_SECONDS}"
            )
        return warnings

    # ---------------------------------------------------------------- prepare

    async def prepare(self) -> None:
        # openfortivpn takes the gateway by name, for TLS and the realm, and resolves
        # it again on every attempt.
        self.context.request_gateway_lookup(
            str(self.context.config.require_option("gateway"))
        )
        _ensure_ppp_device()
        if self.context.config.authentication is AuthMethod.SAML:
            # Declared before the firewall is rendered, so the inbound hole for the
            # callback exists in the very first policy rather than being added later.
            self.context.request_inbound_port(
                int(self.context.config.option("sso_port", DEFAULT_SAML_CALLBACK_PORT))
            )

    # ------------------------------------------------------------------ start

    async def start(self) -> None:
        if self.context.config.authentication is AuthMethod.SAML:
            await self._start_saml()
            return
        # A password sign-in needs both credentials before the process exists,
        # because its protected configuration descriptor and credential broker must
        # exist when openfortivpn starts. The challenge therefore comes first.
        self._challenge = Challenge(
            id=new_challenge_id(),
            method=AuthMethod.PASSWORD,
            prompt_code="driver.auth.credentials_required",
        )

    async def _start_saml(self) -> None:
        sso_port = int(
            self.context.config.option("sso_port", DEFAULT_SAML_CALLBACK_PORT)
        )
        self._bridge = LoopbackBridge(
            sso_port,
            logger=self.context.log,
            response_transform=self._on_callback_response,
        )
        try:
            await self._bridge.start()
        except BridgeError as error:
            raise ValueError(str(error)) from error
        await self._launch(self._arguments())
        self._challenge = Challenge(
            id=new_challenge_id(),
            method=AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=SAML_CALLBACK_TIMEOUT,
            callback_port=sso_port,
        )

    def _arguments(self) -> list[str]:
        config = self.context.config
        gateway = str(config.require_option("gateway"))
        port = int(config.option("port", 443))
        arguments = [BINARY, f"{gateway}:{port}"]
        if config.authentication is AuthMethod.SAML:
            sso_port = int(config.option("sso_port", DEFAULT_SAML_CALLBACK_PORT))
            arguments.append(f"--saml-login={sso_port}")
        else:
            # Username and password arrive later through the driver's protected
            # challenge channel. Neither may appear in this argument list.
            arguments.append(f"--pinentry={PINENTRY_BINARY}")
        if config.authentication is AuthMethod.SAML:
            # The patched certificate verifier uses the same owner-only broker to
            # pause on a changed pin without discarding the completed SAML session.
            arguments.append(f"--pinentry={PINENTRY_BINARY}")
        if config.option("realm"):
            arguments.append(f"--realm={str(config.option('realm'))}")
        if config.option("trusted_cert"):
            arguments.append(f"--trusted-cert={str(config.option('trusted_cert'))}")
        # Routes are needed for the tunnel to carry anything. DNS is set inside the
        # container so names the proxy is asked to reach resolve through the tunnel;
        # it does not touch the host resolver, which sing-box owns.
        arguments.append(f"--set-routes={1 if config.option('set_routes', True) else 0}")
        arguments.append(f"--set-dns={1 if config.option('set_dns', True) else 0}")
        if config.option("pppd_use_peerdns", False):
            arguments.append("--pppd-use-peerdns=1")
        # openfortivpn receives SAML once before entering its documented persistent
        # run loop, so a transient transport loss can reuse the authenticated
        # session across temporary gateway outages.
        reconnect_interval = config.option(
            "persistent_interval", DEFAULT_RECONNECT_INTERVAL_SECONDS
        )
        arguments.append(f"--persistent={reconnect_interval}")
        return arguments

    async def _launch(
        self,
        arguments: list[str],
        *,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        config_fd: int | None = None
        pass_fds: tuple[int, ...] = ()
        try:
            if username is not None and password is not None:
                await self._secrets.start(password)
                config_fd = _credential_config(username)
                arguments = [
                    arguments[0],
                    f"--config=/proc/self/fd/{config_fd}",
                    *arguments[1:],
                ]
                pass_fds = (config_fd,)
            elif self.context.config.authentication is AuthMethod.SAML:
                await self._secrets.start()
            self._process = SupervisedProcess(
                arguments,
                on_line=self._on_line,
                on_raw_line=self._on_raw_line,
                pass_fds=pass_fds,
            )
            await self._process.start()
        except Exception:
            await self._secrets.stop()
            raise
        finally:
            if config_fd is not None:
                os.close(config_fd)
        self.context.log(f"started {BINARY} for the configured gateway")

    def _on_line(self, line: str) -> None:
        """Classify output. It explains a failure; it never declares success."""
        lowered = line.lower()
        if _SAML_LISTENING in lowered and not self._saml_announced:
            self._saml_announced = True
            self.context.log("the gateway sign-in callback listener is ready")
        for marker, code, message in _FAILURE_MARKERS:
            if marker in lowered:
                if code is ErrorCode.CERTIFICATE_REJECTED and "white list" in lowered:
                    # The benign whitelist path logs a validation failure immediately
                    # before saying the digest was found. Treating that as an error
                    # would fail every correctly pinned connection.
                    return
                if self._failure is None or self._failure[0] is ErrorCode.ENDPOINT_UNREACHABLE:
                    self._failure = (code, message)
                    self._report_once(message)
                return
        self._on_unexplained_error(line, lowered)

    def _report_once(self, text: str) -> None:
        """Log each distinct text once: a persistent client repeats its errors."""
        if text in self._reported_errors or len(self._reported_errors) >= MAX_REPORTED_ERRORS:
            return
        self._reported_errors.add(text)
        self.context.log(text)

    def _on_unexplained_error(self, line: str, lowered: str) -> None:
        """Keep the reason of an error no marker explains; the line is redacted."""
        if not lowered.startswith("error: "):
            return
        self._report_once(f"{BINARY} reported: {line}")
        if self._recovery.established or self._failure is not None:
            return
        for marker, code in _STAGE_FAILURES:
            if lowered.startswith(marker):
                self._stage_failures += 1
                if self._stage_failures >= STAGE_FAILURE_LIMIT:
                    self._failure = (code, line)
                return

    def _on_raw_line(self, line: str) -> None:
        """Retain only the public certificate fingerprint from vendor output."""
        first_use = FIRST_USE_CERT_OUTPUT_RE.fullmatch(line)
        if first_use is not None and "ERROR:" not in line:
            self._gateway_certificate_sha256 = first_use.group(1).lower()
            self._failure = None
            return
        match = TRUSTED_CERT_OUTPUT_RE.fullmatch(line)
        if match is None:
            return
        digest = match.group(1).lower()
        fingerprint = ":".join(
            digest[offset : offset + 2] for offset in range(0, len(digest), 2)
        )
        self._failure = (
            ErrorCode.CERTIFICATE_REJECTED,
            f"the gateway certificate SHA-256 fingerprint is {fingerprint}",
        )

    def _on_callback_response(self, response: bytes) -> bytes:
        transformed = _fortinet_callback_response(response)
        if transformed is SUCCESS_CALLBACK_RESPONSE:
            # The browser half is done. PPP negotiation that follows is bounded by
            # the agent's startup deadline, not by the window the operator had to
            # open the link, which would otherwise expire a successful sign-in.
            if (
                self._challenge is not None
                and self._challenge.method is AuthMethod.SAML
            ):
                self._challenge = None
            self.context.log("the gateway accepted the browser sign-in callback")
        else:
            self.context.log("the gateway did not accept this browser callback")
        return transformed

    # ---------------------------------------------------------------- observe

    async def observe(self) -> VendorState:
        state = await self._observe()
        persistent = self.context.config.option(
            "persistent_interval", DEFAULT_RECONNECT_INTERVAL_SECONDS
        ) > 0
        running = self._process is not None and self._process.running
        reusable = running or (
            self.context.config.authentication is AuthMethod.PASSWORD
            and self._username is not None and self._password is not None
        )
        if self._failure is not None and self._failure[0] is ErrorCode.ENDPOINT_UNREACHABLE:
            if self._recovery.established and persistent and running:
                self._failure = None
        return await self._recovery.observe(
            state, reusable=persistent and reusable,
            native_retry=running, recover=self._recover_session,
        )

    async def _recover_session(self) -> bool:
        if self._process is not None and self._process.running:
            return False
        return await self.recover()

    async def _observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")

        if self._challenge is not None and self._process is None:
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message_code="driver.auth.credentials_required",
            )
        if self._process is None:
            return VendorState(TunnelState.STARTING)

        if not self._process.running:
            code = self._process.returncode
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.VENDOR_PROCESS_FAILED,
                message_code="driver.error.vendor_process_failed",
                message_arguments={"exit_code": code},
            )

        interface = find_ppp_interface()
        if interface is not None:
            self._interface = interface
            self._challenge = None
            await self._close_bridge()
            return VendorState(
                TunnelState.CONNECTED,
                interface,
                message_code="driver.state.connected",
                gateway_certificate_sha256=self._gateway_certificate_sha256,
            )

        if self._secrets.awaiting_otp:
            if self._challenge is None or self._challenge.method is not AuthMethod.OTP:
                self._challenge = Challenge(
                    id=new_challenge_id(),
                    method=AuthMethod.OTP,
                    prompt_code="driver.auth.otp_required",
                )
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message_code=self._challenge.prompt_code,
            )
        if self._secrets.awaiting_certificate:
            digest = self._secrets.certificate_digest
            assert digest is not None
            if (
                self._challenge is None
                or self._challenge.gateway_certificate_sha256 != digest
            ):
                self._challenge = Challenge(
                    id=new_challenge_id(),
                    method=AuthMethod.CERTIFICATE,
                    expires_in=CERTIFICATE_CONFIRMATION_TIMEOUT,
                    gateway_certificate_sha256=digest,
                )
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message_code="driver.auth.certificate_required",
                gateway_certificate_sha256=digest,
            )
        if self._challenge is not None:
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message_code=(
                    "driver.auth.browser_required"
                    if self._challenge.method is AuthMethod.SAML
                    else self._challenge.prompt_code
                ),
            )
        return VendorState(TunnelState.CONNECTING, message_code="driver.state.negotiating")

    # ----------------------------------------------------------------- answer

    async def submit_auth(self, response: ChallengeResponse) -> None:
        challenge = self._challenge
        if challenge is None or challenge.id != response.challenge_id:
            raise InvalidResponse("there is no matching sign-in request")

        if challenge.method is AuthMethod.SAML:
            # The browser and the gateway complete this one between themselves; the
            # driver only needed the operator to be told to go and do it.
            raise InvalidResponse(
                "a SAML sign-in is completed in the browser, not by submitting a value"
            )

        if challenge.gateway_certificate_sha256 is not None:
            digest = response.fields.get("gateway_certificate_sha256", "").lower()
            if digest != challenge.gateway_certificate_sha256:
                raise InvalidResponse("the gateway certificate fingerprint does not match")
            await self._secrets.submit_certificate(digest)
            self._gateway_certificate_sha256 = digest
            self._challenge = None
            return

        if challenge.method is AuthMethod.OTP:
            token = response.fields.get("otp")
            if not token:
                raise InvalidResponse("the gateway requires a two-factor token")
            if self._process is None:
                raise InvalidResponse("the tunnel client is no longer running")
            token = _credential(token, "two-factor token", 64)
            await self._secrets.submit_otp(token)
            self._challenge = None
            return

        username = _credential(response.fields.get("username"), "username", 64)
        password = response.fields.get("password")
        password = _credential(password, "password", 256)
        await self._launch(self._arguments(), username=username, password=password)
        self._username = username
        self._password = password
        self._challenge = None

    async def recover(self) -> bool:
        """Restart a password-authenticated vendor process with in-memory credentials."""
        if (
            self._recovery.stopped
            or self._challenge is not None
            or self.context.config.authentication is not AuthMethod.PASSWORD
            or self._username is None
            or self._password is None
            or self._process is None
        ):
            return False
        process, self._process = self._process, None
        await process.stop()
        await self._secrets.stop()
        if self._recovery.stopped:
            return False
        self._failure = None
        self._interface = None
        # A stopped or killed openfortivpn may not have restored the resolver it
        # extended with the gateway's nameservers.
        self.context.reset_resolver()
        await self._launch(
            self._arguments(),
            username=self._username,
            password=self._password,
        )
        self.context.log("restarted openfortivpn after the tunnel was lost")
        return True

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        self._recovery.stop()
        await self._close_bridge()
        await self._secrets.stop()
        process, self._process = self._process, None
        if process is not None:
            await process.stop()
        self._username = None
        self._password = None

    async def _close_bridge(self) -> None:
        bridge, self._bridge = self._bridge, None
        if bridge is not None:
            await bridge.stop()


def find_ppp_interface(root: Path = NET_CLASS) -> str | None:
    """Return the first PPP interface that is both up and running.

    This is the authoritative connected signal. An interface that merely exists is
    not a tunnel, and a log line that says the tunnel is up is not evidence that it
    still is one poll later.
    """
    return find_interface(("ppp",), root)


def _ensure_ppp_device(path: str = PPP_DEVICE) -> None:
    """Create `/dev/ppp` if the image did not ship the node.

    No container image carries it, and the runtime's device cgroup still has to
    allow the major separately. Creating the node needs only the explicitly granted
    `CAP_MKNOD`, so this is not a request for privileged mode.
    """
    device = Path(path)
    if device.exists():
        return
    try:
        os.mknod(path, stat.S_IFCHR | 0o600, os.makedev(PPP_MAJOR, PPP_MINOR))
    except FileExistsError:
        return
    except OSError as error:
        raise ValueError(
            f"could not create {path}: {error}. The container runtime must allow the "
            "PPP device; on Docker that is a device cgroup rule, not privileged mode"
        ) from error
