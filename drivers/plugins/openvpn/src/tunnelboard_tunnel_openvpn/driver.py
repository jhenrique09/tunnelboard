# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""OpenVPN 2, driven over its management interface.

This driver replaced one built on OpenVPN 3 Linux, and the reason is architectural
rather than a matter of taste. OpenVPN 3 Linux is a desktop client: it is a set of
D-Bus services that expect a system bus, an activatable `org.freedesktop.hostname1`,
a registered resolver and a setuid launch helper. Every one of those is a privilege
the container template deliberately withholds, and granting them back — `SETPCAP`,
`SETUID`, `SETGID`, `DAC_OVERRIDE`, `DAC_READ_SEARCH`, `SYS_PTRACE`, and dropping
`no-new-privileges` — still did not produce a tunnel. `SYS_PTRACE` in particular
would let a compromised vendor process read this agent's memory, which is exactly
where a credential lives while it is being delivered.

OpenVPN 2 is one binary that opens `/dev/net/tun`, configures an interface and
speaks a documented control protocol. It needs `NET_ADMIN` and nothing else, which
is what the security template was written for. The `azure` driver in this repository
already ran it that way; this one does the same for an imported profile.

State comes from the management interface rather than the log: `>STATE:` and
`>PASSWORD:` are typed notifications, where log lines are prose that changes between
releases. And the credential is answered there rather than written to a file,
because a static challenge and a gateway-issued one are both questions asked *after*
the process exists.
"""

from __future__ import annotations

import contextlib
from collections.abc import Sequence
from pathlib import Path

from tunnelboard_tunnel_agent.interfaces import find_interface
from tunnelboard_tunnel_agent.management import (
    AUTH_REALM,
    PRIVATE_KEY_REALM,
    DynamicChallenge,
    ManagementClient,
    ManagementError,
    PasswordRequest,
    certificate_verification_failed,
    dynamic_challenge_password,
    parse_dynamic_challenge,
    parse_password_request,
    static_challenge_password,
)
from tunnelboard_tunnel_agent.plugin import (
    InvalidResponse,
    PluginContext,
    TunnelPlugin,
    UnsupportedProfile,
    VendorState,
    new_challenge_id,
)
from tunnelboard_tunnel_agent.supervise import SupervisedProcess
from tunnelboard_tunnel_agent.recovery import SessionRecovery
from tunnelboard_tunnel_contract import (
    CONFIG_MOUNT,
    RUNTIME_DIRECTORY,
    AuthMethod,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)

from .profile import ProfileError, inspect_profile, render_runtime_profile


KIND = "openvpn"
BINARY = "openvpn"
TUN_PREFIXES = ("tun",)
RUNTIME_PROFILE = f"{RUNTIME_DIRECTORY}/openvpn.ovpn"
# The client needs somewhere to write before it will start at all, and the root
# filesystem is read-only. This is on the tmpfs that holds the rest of the
# connection's ephemeral state, and it does not outlive the container.
RUNTIME_TMP = f"{RUNTIME_DIRECTORY}/tmp"
# A socket, not a port. An unauthenticated TCP management port in this container
# would be reachable through the SOCKS5 endpoint the same container publishes.
MANAGEMENT_SOCKET = f"{RUNTIME_DIRECTORY}/management.sock"


class OpenvpnPlugin(TunnelPlugin):
    """One `openvpn` process, its management interface, and the tunnel it brings up."""

    kind = KIND
    auth_methods = (AuthMethod.PASSWORD, AuthMethod.CERTIFICATE, AuthMethod.OTP)

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._profile: str | None = None
        self._process: SupervisedProcess | None = None
        self._management: ManagementClient | None = None
        self._failure: tuple[ErrorCode, str] | None = None
        self._challenge: Challenge | None = None
        # What the client is waiting for right now, and what has been collected to
        # answer it. Credentials are held for the life of the connection because a
        # renegotiation asks the same question again, roughly hourly, unattended.
        self._request: PasswordRequest | None = None
        self._username: str | None = None
        self._password: str | None = None
        self._passphrase: str | None = None
        self._response: str | None = None
        self._dynamic: DynamicChallenge | None = None
        self._recovery = SessionRecovery()

    # ------------------------------------------------------------- validation

    @classmethod
    def validate(cls, config: DriverConfig) -> Sequence[ValidationWarning]:
        super().validate(config)
        name = config.require_option("profile")
        if not isinstance(name, str) or "/" in name or name.startswith("."):
            raise ValueError("options.profile must be a plain file name")
        return ()

    # ---------------------------------------------------------------- prepare

    async def prepare(self) -> None:
        """Read and check the profile before the firewall closes around us."""
        text = self._read_profile()
        try:
            warnings = inspect_profile(text)
        except ProfileError as error:
            raise UnsupportedProfile(str(error)) from error
        for warning in warnings:
            self.context.log(warning.message)
        self._profile = text

    def _read_profile(self) -> str:
        path = Path(CONFIG_MOUNT) / str(self.context.config.require_option("profile"))
        try:
            return path.read_text(encoding="utf-8-sig")
        except FileNotFoundError as error:
            raise ValueError(f"the OpenVPN profile is not mounted at {path}") from error
        except UnicodeDecodeError as error:
            raise ValueError("the OpenVPN profile must be UTF-8 text") from error

    # ------------------------------------------------------------------ start

    async def start(self) -> None:
        assert self._profile is not None
        generated = Path(RUNTIME_PROFILE)
        generated.parent.mkdir(parents=True, exist_ok=True)
        Path(RUNTIME_TMP).mkdir(parents=True, exist_ok=True)
        Path(RUNTIME_TMP).chmod(0o700)
        generated.write_text(
            render_runtime_profile(
                self._profile,
                management_socket=MANAGEMENT_SOCKET,
                tmp_dir=RUNTIME_TMP,
            ),
            encoding="utf-8",
        )
        generated.chmod(0o600)
        self._process = SupervisedProcess(
            [BINARY, "--config", str(generated)], on_line=self._on_line
        )
        await self._process.start()
        self._management = ManagementClient(
            MANAGEMENT_SOCKET,
            on_password=self._on_password,
            logger=self.context.log,
        )
        try:
            await self._management.start()
            await self._management.release_hold()
        except ManagementError as error:
            raise ValueError(str(error)) from error

    # ---------------------------------------------------------------- observe

    def _on_line(self, line: str) -> None:
        if certificate_verification_failed(line):
            self._failure = (ErrorCode.CERTIFICATE_REJECTED, "gateway certificate rejected")
        self.context.log(line)

    async def observe(self) -> VendorState:
        state = await self._observe()
        return await self._recovery.observe(
            state,
            reusable=self._process is not None and self._challenge is None,
            native_retry=self._process is not None and self._process.running,
            recover=self.recover,
        )

    async def _observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")
        if self._process is None:
            return VendorState(TunnelState.STARTING)
        management = self._management
        if management is not None:
            if management.fatal:
                return self._fail(ErrorCode.TUNNEL_SETUP_FAILED, management.fatal)
            if management.auth_failed:
                rejection = self._on_rejection(management.auth_failure or "")
                if rejection is not None:
                    return rejection
                management.auth_failed = False
                management.auth_failure = None

        if not self._process.running:
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.VENDOR_PROCESS_FAILED,
                message_code="driver.error.vendor_process_failed",
            )

        if self._challenge is not None:
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message_code=self._challenge.prompt_code,
            )
        interface = find_interface(TUN_PREFIXES)
        if interface is not None and management is not None and management.connected:
            return VendorState(TunnelState.CONNECTED, interface, message_code="driver.state.connected")
        return VendorState(
            TunnelState.CONNECTING,
            message_code="driver.state.negotiating",
            message_arguments={"state": management.state.lower()} if management else {},
        )

    def _fail(self, code: ErrorCode, message: str) -> VendorState:
        self._failure = (code, message)
        self.context.log(message)
        return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")

    def _on_rejection(self, notice: str) -> VendorState | None:
        """Decide what a refused credential means, and return a state if it is fatal.

        A gateway can refuse a credential in order to ask a second question — that is
        what a dynamic challenge is — so a rejection is only a failure when it carries
        no challenge. Returning None means the rejection was consumed.
        """
        dynamic = parse_dynamic_challenge(notice)
        if dynamic is None:
            return self._fail(
                ErrorCode.CREDENTIALS_REJECTED,
                "the gateway rejected the credentials",
            )
        self._dynamic = dynamic
        self._response = None
        self._ask(AuthMethod.OTP, dynamic.prompt or "The gateway is asking for a code")
        self.context.log("the gateway answered with a challenge of its own")
        return None

    # ------------------------------------------------------------ credentials

    async def _on_password(self, notice: str) -> None:
        """The client is asking for something. Answer it, or ask the operator."""
        request = parse_password_request(notice)
        if request is None:
            return
        self._request = request
        await self._answer()

    async def _answer(self) -> None:
        """Answer the pending request if everything it needs is already held."""
        request, management = self._request, self._management
        if request is None or management is None:
            return
        if management.auth_failed:
            # OpenVPN reports a rejection and, with `auth-retry interact`, asks
            # again on the very next line. Decide what the rejection meant first:
            # answering with the stored password would resend a rejected one, and
            # a gateway challenge must be asked rather than re-triggered.
            notice = management.auth_failure or ""
            management.auth_failed = False
            management.auth_failure = None
            if self._on_rejection(notice) is not None:
                return
        if request.realm == PRIVATE_KEY_REALM:
            if self._passphrase is None:
                self._ask(
                    AuthMethod.CERTIFICATE,
                    "The private key in this profile is encrypted",
                )
                return
            await management.answer(request.realm, None, self._passphrase)
            self._settled()
            return
        if request.realm != AUTH_REALM:
            # The only other realm OpenVPN raises is an HTTP proxy credential, and a
            # profile that needs one is not something this driver configures.
            self.context.log(f"ignored a credential request for {request.realm!r}")
            return
        if self._dynamic is not None:
            if self._response is None:
                self._ask(AuthMethod.OTP, self._dynamic.prompt)
                return
            await management.answer(
                AUTH_REALM,
                self._dynamic.username,
                dynamic_challenge_password(self._dynamic.state, self._response),
            )
            self._dynamic = None
            self._response = None
            self._settled()
            return
        if self._username is None or self._password is None:
            self._ask(AuthMethod.PASSWORD, "The gateway is asking for a sign-in")
            return
        if request.static_challenge:
            if self._response is None:
                self._ask(AuthMethod.OTP, request.static_challenge)
                return
            password = static_challenge_password(
                self._password, self._response, request.concat
            )
            # A one-time code is spent on use; the next renegotiation asks again.
            self._response = None
        else:
            password = self._password
        await management.answer(AUTH_REALM, self._username, password)
        self._settled()

    def _ask(self, method: AuthMethod, prompt: str) -> None:
        if self._challenge is not None and self._challenge.method is method:
            return
        self.context.log(f"authentication prompt classified for {method.value}")
        prompt_code = {
            AuthMethod.PASSWORD: "driver.auth.credentials_required",
            AuthMethod.CERTIFICATE: "driver.auth.certificate_required",
            AuthMethod.OTP: "driver.auth.otp_required",
        }.get(method, "driver.auth.waiting")
        self._challenge = Challenge(
            id=new_challenge_id(), method=method, prompt_code=prompt_code
        )

    def _settled(self) -> None:
        self._request = None
        self._challenge = None

    # ----------------------------------------------------------------- answer

    async def submit_auth(self, response: ChallengeResponse) -> None:
        challenge = self._challenge
        if challenge is None or challenge.id != response.challenge_id:
            raise InvalidResponse("there is no matching credential request")
        if challenge.method is AuthMethod.PASSWORD:
            username = response.fields.get("username")
            password = response.fields.get("password")
            if not username or not password:
                raise InvalidResponse("the gateway requires a username and a password")
            self._username, self._password = username, password
        elif challenge.method is AuthMethod.OTP:
            code = response.fields.get("otp")
            if not code:
                raise InvalidResponse("the gateway requires a one-time code")
            self._response = code
        else:
            passphrase = response.fields.get("passphrase")
            if not passphrase:
                raise InvalidResponse("the private key requires a passphrase")
            self._passphrase = passphrase
        self._challenge = None
        await self._answer()

    async def cancel_auth(self, challenge_id: str) -> None:
        self._challenge = None
        await self.stop()

    async def recover(self) -> bool:
        """Ask OpenVPN to restart its connection without losing held credentials."""
        management = self._management
        if self._recovery.stopped or self._process is None:
            return False
        if not self._process.running:
            await self._stop_client()
            if self._recovery.stopped:
                return False
            self._failure = None
            self._request = self._dynamic = self._response = None
            self._challenge = None
            # A client that died never ran its `down` hook, so the resolver can
            # still name the pushed nameservers the new client cannot reach.
            self.context.reset_resolver()
            await self.start()
            self.context.log("restarted OpenVPN with retained credentials")
            return True
        if management is None:
            return False
        if not management.connected:
            # OpenVPN already owns this restart; another SIGUSR1 can be ignored
            # or reset its progress. Keep its native retry timing intact.
            return False
        await management.send("signal SIGUSR1")
        self.context.log("requested an OpenVPN SIGUSR1 connection restart")
        return True

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        self._recovery.stop()
        await self._stop_client()
        # The derived profile carries whatever the imported one inlined, so it does
        # not outlive the connection even inside an ephemeral filesystem.
        with contextlib.suppress(OSError):
            Path(RUNTIME_PROFILE).unlink(missing_ok=True)
        self._username = self._password = self._passphrase = self._response = None

    async def _stop_client(self) -> None:
        management, self._management = self._management, None
        if management is not None:
            await management.stop()
        process, self._process = self._process, None
        if process is not None:
            await process.stop()
