# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Azure point-to-site with Microsoft Entra ID, on a patched open-source client.

The spike in `pocs/azure-vpn` containerised Microsoft's own Linux client and proved
it works — and then recorded why this driver does not use it: **Microsoft retires the
Azure VPN Client for Linux on 31 August 2026**, it never left public preview, and the
package is being withdrawn. A driver built on it would ship with a removal date.

The same spike established that none of it is proprietary. The gateway speaks stock
OpenVPN with the Entra access token as the password. A stock client has independent
credential limits in its management parser, username/password field and 2 KB control
channel, so the image patches all three. This driver drives released OpenVPN source,
and the vendor library is not involved.

Three things had to be right, each found by experiment and each fatal in the same
silent way — the gateway resets the TCP connection and says nothing:

- `auth SHA256` and `key-direction 1` on the control channel;
- `cipher AES-256-GCM` pinned, because unpinned negotiation is reset right after the
  credential and reads exactly like a rejected token;
- credential and control-channel buffers large enough for the token.

They live in `profile.py`, next to the option that carries them.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import urllib.parse
from collections.abc import Sequence
from pathlib import Path

from tunnelboard_tunnel_agent.bridge import BridgeError, LoopbackBridge
from tunnelboard_tunnel_agent.callback import (
    SUCCESS_CALLBACK_BODY,
    callback_body,
    html_response,
)
from tunnelboard_tunnel_agent.interfaces import find_interface
from tunnelboard_tunnel_agent.management import (
    AUTH_REALM,
    MULTILINE_PASSWORD_VERSION,
    ManagementClient,
    ManagementError,
    certificate_verification_failed,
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
    ENDPOINT_ROLE_IDENTITY,
    RUNTIME_DIRECTORY,
    AuthMethod,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)

from . import profile as profiles
from .entra import (
    REDIRECT_PORT,
    EntraAuthError,
    EntraCertificateError,
    EntraClient,
    EntraError,
    PkceExchange,
    Tokens,
    pinned_connect,
    pinned_opener,
)


KIND = "azure"
BINARY = "openvpn"
TUN_PREFIXES = ("tun",)
GENERATED_PROFILE = f"{RUNTIME_DIRECTORY}/azure.ovpn"
RUNTIME_TMP = f"{RUNTIME_DIRECTORY}/tmp"
MANAGEMENT_SOCKET = f"{RUNTIME_DIRECTORY}/management.sock"
# The image's OpenVPN holds a password in USER_PASS_LEN bytes, 8192 with OpenP2S's
# long-credentials patch, including the terminating NUL. A longer token would be
# truncated silently and rejected by the gateway for no visible reason.
MAX_PASSWORD_BYTES = 8191
SIGN_IN_EXPIRY = 180
# One renewal attempt, end to end. urllib's timeout applies per connection
# attempt and per address, so on its own a renewal could take minutes.
RENEWAL_TIMEOUT = 45.0
REDIRECT_BODY = SUCCESS_CALLBACK_BODY
REDIRECT_FAILED = callback_body("failed")
# A code that belongs to a different request is not a missing code, and saying it is
# sends the operator looking for the wrong problem. The state changes every time the
# driver starts, so an earlier link -- a tab left open, a restarted container -- lands
# here rather than in the failure above.
REDIRECT_STALE = callback_body("stale")


class AzurePlugin(TunnelPlugin):
    """One Azure P2S tunnel, its Entra token, and the renewal that outlives it."""

    kind = KIND
    auth_methods = (AuthMethod.OIDC,)

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._profile: profiles.AzureProfile | None = None
        self._entra: EntraClient | None = None
        self._exchange = PkceExchange()
        self._tokens: Tokens | None = None
        self._challenge: Challenge | None = None
        self._redirect: asyncio.AbstractServer | None = None
        self._bridge: LoopbackBridge | None = None
        self._process: SupervisedProcess | None = None
        self._management: ManagementClient | None = None
        self._failure: tuple[ErrorCode, str] | None = None
        self._code: str | None = None
        # A refused redirect is not a failure and must not become one — an old link
        # being opened cannot be allowed to break the sign-in in progress. But the
        # operator clicked something and nothing happened, so it has to be said.
        self._stale_redirect = False
        # Token lifetimes are wall-clock instants; a monotonic clock stops while
        # some hosts sleep and would keep an expired token looking fresh.
        self._clock = time.time
        self._recovery = SessionRecovery()
        self._password_requested = False
        self._refresh_retry_at = 0.0
        self._refresh_retry_delay = 5.0
        self._refresh_lock = asyncio.Lock()
        self._renewal: asyncio.Task[None] | None = None
        # One forced refresh per connection when the gateway rejects a token the
        # driver still believed valid (revoked, or the clock was wrong).
        self._force_refresh = False
        self._forced_refresh_used = False
        # How a pinned Entra request dials one address; replaced in tests.
        self._connector = pinned_connect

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
        raw = self._read_profile()
        try:
            self._profile = profiles.parse(raw)
        except profiles.ProfileError as error:
            raise UnsupportedProfile(str(error)) from error
        self._entra = self._entra_client(self._profile)
        # Declared before the policy is rendered, so the inbound hole for the
        # sign-in redirect is in the very first ruleset rather than added later.
        self.context.request_inbound_port(REDIRECT_PORT)
        # The generated OpenVPN configuration names the gateway by its FQDN.
        self.context.request_gateway_lookup(self._profile.fqdn)

    def _entra_client(self, profile: profiles.AzureProfile) -> EntraClient:
        """Reach Entra through the addresses the host approved, when it named them.

        The kill switch admits only addresses resolved before the container started;
        a name resolved again here, after Entra's addresses moved, would point at a
        hole that does not exist. A host older than the endpoint role names none,
        and then the token endpoint is resolved by name as before.
        """
        endpoint = profile.token_endpoint
        port = urllib.parse.urlsplit(endpoint).port or 443
        addresses = tuple(
            dict.fromkeys(
                item.address
                for item in self.context.config.endpoints
                if item.role == ENDPOINT_ROLE_IDENTITY
                and item.protocol == "tcp"
                and item.port == port
            )
        )
        if not addresses:
            self.context.log(
                "the host named no approved Entra addresses; resolving the token "
                "endpoint by name"
            )
            return EntraClient(endpoint, profile.scope, clock=self._clock)
        self.context.log(
            f"Entra is reached through {len(addresses)} approved address(es)"
        )
        return EntraClient(
            endpoint,
            profile.scope,
            opener=pinned_opener(endpoint, addresses, connector=self._connector),
            clock=self._clock,
        )

    def _read_profile(self) -> str:
        path = Path(CONFIG_MOUNT) / str(self.context.config.require_option("profile"))
        try:
            return path.read_text(encoding="utf-8-sig")
        except FileNotFoundError as error:
            raise ValueError(f"the Azure profile is not mounted at {path}") from error
        except UnicodeDecodeError as error:
            raise ValueError("the Azure profile must be UTF-8 text") from error

    # ------------------------------------------------------------------ start

    async def start(self) -> None:
        """Open the redirect path and ask the operator to sign in.

        Nothing is connected yet on purpose: the client is started only once a token
        exists, so a connection attempt never races the sign-in.
        """
        assert self._profile is not None
        await self._open_redirect()
        self._challenge = Challenge(
            id=new_challenge_id(),
            method=AuthMethod.OIDC,
            prompt_code="driver.auth.browser_required",
            expires_in=SIGN_IN_EXPIRY,
            callback_port=REDIRECT_PORT,
            # Built here because only this process knows the PKCE challenge it
            # embeds. The verifier that redeems it never leaves the container.
            sign_in_url=self._exchange.authorize_url(
                self._profile.authorize_endpoint, self._profile.scope
            ),
        )

    async def _open_redirect(self) -> None:
        """Listen for the browser redirect, and bridge the published port to it.

        The redirect target is `http://localhost:2023`, fixed by the Microsoft
        application registration, so the port is not ours to choose and two Azure
        sign-ins cannot run at once. The host serialises them for that reason.
        """
        self._redirect = await asyncio.start_server(
            self._on_redirect, "127.0.0.1", REDIRECT_PORT, reuse_address=True
        )
        self._bridge = LoopbackBridge(REDIRECT_PORT, logger=self.context.log)
        try:
            await self._bridge.start()
        except BridgeError as error:
            raise ValueError(str(error)) from error

    async def _on_redirect(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Read the authorization code off one HTTP request line."""
        body = REDIRECT_FAILED
        try:
            request = await asyncio.wait_for(reader.readline(), 10)
            target = request.decode("latin-1").split(" ")[1] if b" " in request else ""
            query = urllib.parse.parse_qs(urllib.parse.urlparse(target).query)
            state = (query.get("state") or [""])[0]
            code = (query.get("code") or [""])[0]
            error = (query.get("error") or [""])[0]
            if (code or error) and not self._exchange.matches(state):
                # Both success and refusal callbacks belong to a specific exchange.
                # Unsolicited errors must not cancel the operator's pending sign-in.
                body = REDIRECT_STALE
                self._stale_redirect = True
                self.context.log(
                    "discarded a redirect from an earlier sign-in attempt; the link "
                    "that was opened is not the current one"
                )
            elif error:
                # Entra reports a refusal on the redirect rather than to the token
                # endpoint, so this is where a declined consent surfaces.
                self._failure = (
                    ErrorCode.CREDENTIALS_REJECTED,
                    f"the sign-in was refused: {error}",
                )
            elif code:
                self._code = code
                body = REDIRECT_BODY
            else:
                # Browsers may request auxiliary resources such as /favicon.ico after
                # the callback page loads. These requests are expected and silent.
                pass
        except (asyncio.TimeoutError, OSError, IndexError, UnicodeDecodeError):
            pass
        finally:
            with contextlib.suppress(OSError):
                writer.write(html_response(body))
                await writer.drain()
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    # ---------------------------------------------------------------- observe

    def _on_line(self, line: str) -> None:
        if certificate_verification_failed(line):
            self._failure = (ErrorCode.CERTIFICATE_REJECTED, "gateway certificate rejected")
        self.context.log(line)

    async def observe(self) -> VendorState:
        state = await self._observe()
        return await self._recovery.observe(
            state,
            reusable=self._tokens is not None,
            native_retry=self._process is not None and self._process.running,
            recover=self.recover,
        )

    async def _observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")

        if self._tokens is None:
            if self._code is None:
                return VendorState(
                    TunnelState.AUTH_REQUIRED,
                    challenge=self._challenge,
                    message_code=(
                        "driver.auth.stale_callback"
                        if self._stale_redirect
                        else "driver.auth.browser_required"
                    ),
                )
            try:
                await self._redeem()
            except EntraAuthError as error:
                return self._fail(ErrorCode.CREDENTIALS_REJECTED, str(error))
            except EntraCertificateError as error:
                return self._fail(ErrorCode.CERTIFICATE_REJECTED, str(error))
            except EntraError as error:
                return self._fail(ErrorCode.ENDPOINT_UNREACHABLE, str(error))
            return VendorState(TunnelState.CONNECTING, message_code="driver.state.starting")

        management = self._management
        if management is not None:
            if management.fatal:
                return self._fail(ErrorCode.TUNNEL_SETUP_FAILED, management.fatal)
            if management.auth_failed and self._gateway_rejection_is_final(management):
                return self._fail(
                    ErrorCode.CREDENTIALS_REJECTED,
                    "the gateway rejected the Entra token",
                )
        # In the background: supervision, and the kill-switch check it starts
        # with, must not wait on Entra.
        self._schedule_renewal()
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message_code=f"driver.error.{code.value}")
        if self._process is not None and not self._process.running:
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.VENDOR_PROCESS_FAILED,
                message_code="driver.error.vendor_process_failed",
            )
        await self._send_pending_password()

        interface = find_interface(TUN_PREFIXES)
        if interface is not None and management is not None and management.connected:
            self._challenge = None
            self._forced_refresh_used = False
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

    # ------------------------------------------------------------- the tunnel

    async def _redeem(self) -> None:
        """Exchange the code for tokens, then start the client that needs them."""
        assert self._entra is not None and self._profile is not None
        code, self._code = self._code, None
        assert code is not None
        self._stale_redirect = False
        # Token acquisition is blocking HTTP. Keep it off the event loop so the
        # control socket and health check remain responsive while Entra answers.
        self._tokens = await asyncio.to_thread(
            self._entra.redeem, self._exchange, code
        )
        del code
        self._challenge = None
        self.context.log(
            f"signed in as {self._tokens.username}; the tunnel client can start"
        )
        await self._close_redirect()
        await self._launch()

    async def _launch(self) -> None:
        assert self._profile is not None
        generated = Path(GENERATED_PROFILE)
        generated.parent.mkdir(parents=True, exist_ok=True)
        Path(RUNTIME_TMP).mkdir(parents=True, exist_ok=True)
        Path(RUNTIME_TMP).chmod(0o700)
        generated.write_text(
            profiles.render_openvpn(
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
            on_password=self._answer_password,
            logger=self.context.log,
        )
        try:
            await self._management.start(client_version=MULTILINE_PASSWORD_VERSION)
            await self._management.release_hold()
        except ManagementError as error:
            raise ValueError(str(error)) from error

    async def _answer_password(self, notice: str) -> None:
        """Answer OpenVPN with a token that is valid *now*.

        This is called again on every renegotiation, which is the whole reason the
        credential is not a file: an hour in, the one acquired at start has expired.
        """
        if "Need" not in notice or AUTH_REALM not in notice:
            # The only other realms are a private key and an HTTP proxy, and this
            # profile configures neither.
            return
        management = self._management
        if (
            management is not None and management.auth_failed
            and self._gateway_rejection_is_final(management)
        ):
            self._failure = (
                ErrorCode.CREDENTIALS_REJECTED, "the gateway rejected the Entra token"
            )
            return
        self._password_requested = True
        # The current token answers now while it is still valid; a renewal that
        # is due runs in the background and answers once it completes, so the
        # management read loop keeps reading meanwhile.
        self._schedule_renewal()
        await self._send_pending_password()

    def _gateway_rejection_is_final(self, management) -> bool:
        """Consume a gateway rejection; only the second in a row is final.

        The first one may be a token revoked early or judged against a skewed
        clock, so it buys exactly one forced refresh. The rejected token is never
        sent again.
        """
        if self._forced_refresh_used or self._process is None or not self._process.running:
            # A client that is gone cannot be asked again, and a second rejection
            # means the gateway refuses this sign-in, not one stale token.
            return True
        management.auth_failed = False
        self._forced_refresh_used = True
        self._force_refresh = True
        self.context.log("the gateway rejected the Entra token; refreshing it once")
        self._schedule_renewal()
        return False

    async def _send_pending_password(self) -> None:
        if (
            not self._password_requested or self._failure is not None
            or self._recovery.stopped or self._force_refresh
        ):
            return
        if self._tokens is None:  # pragma: no cover - guarded by the caller
            raise ManagementError("no Entra token is available")
        if self._tokens.expiring(self._clock(), margin=0):
            # Keep the management request pending while Entra is unavailable.
            # Sending an expired token would turn an outage into AUTH_FAILED.
            return
        management = self._management
        if management is None:  # pragma: no cover - it asked us, so it exists
            raise ManagementError("the management interface is gone")
        self._password_requested = False
        if len(self._tokens.access_token.encode("utf-8")) > MAX_PASSWORD_BYTES:
            self._failure = (
                ErrorCode.TUNNEL_SETUP_FAILED,
                f"the Entra access token is longer than the {MAX_PASSWORD_BYTES} "
                "bytes OpenVPN accepts",
            )
            return
        # The token is far longer than one management parameter, so it goes in the
        # multi-line base64 form, exactly as OpenP2S delivers it.
        await management.answer_multiline(
            AUTH_REALM, self._tokens.username, self._tokens.access_token
        )

    def _schedule_renewal(self) -> None:
        tokens = self._tokens
        if (
            tokens is None
            or self._failure is not None
            or self._recovery.stopped
            or not (self._force_refresh or tokens.expiring(self._clock()))
            or self._clock() < self._refresh_retry_at
            or (self._renewal is not None and not self._renewal.done())
        ):
            return
        self._renewal = asyncio.create_task(self._renew_in_background())

    async def _renew_in_background(self) -> None:
        try:
            await self._renew_if_expiring()
            await self._send_pending_password()
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001 - reported, then retried
            self.context.log(f"token renewal could not complete: {error}")

    async def _renew_if_expiring(self) -> None:
        async with self._refresh_lock:
            await self._refresh_tokens()

    async def _refresh_tokens(self) -> None:
        tokens, entra = self._tokens, self._entra
        if (
            tokens is None or entra is None or self._failure is not None
            or self._recovery.stopped
            or not (self._force_refresh or tokens.expiring(self._clock()))
            or self._clock() < self._refresh_retry_at
        ):
            return
        try:
            # Blocking HTTP, so it runs off the event loop; the supervision cycle
            # and the management interface both keep running while it does.
            try:
                refreshed = await asyncio.wait_for(
                    asyncio.to_thread(entra.refresh, tokens), RENEWAL_TIMEOUT
                )
            except asyncio.TimeoutError as error:
                raise EntraError("Microsoft Entra ID did not answer in time") from error
            if self._recovery.stopped:
                return
            self._tokens = refreshed
            self._force_refresh = False
            self._refresh_retry_at = 0.0
            self._refresh_retry_delay = 5.0
            self.context.log("renewed the Entra token without a browser")
        except EntraAuthError as error:
            self._failure = (
                ErrorCode.CREDENTIALS_REJECTED,
                f"{error}. Signing in again needs the operator.",
            )
        except EntraCertificateError:
            self._failure = (ErrorCode.CERTIFICATE_REJECTED, "Entra TLS verification failed")
        except EntraError as error:
            # Transient: the current token may still have life left, so this is not
            # fatal on its own and the next cycle tries again.
            self._refresh_retry_at = self._clock() + self._refresh_retry_delay
            self._refresh_retry_delay = min(self._refresh_retry_delay * 2, 60.0)
            self.context.log("token renewal temporarily unavailable; retry scheduled")

    async def recover(self) -> bool:
        """Reuse Entra tokens without opening another browser authorization."""
        if self._recovery.stopped or self._tokens is None or self._failure is not None:
            return False
        if self._process is not None and self._process.running:
            if self._management is not None and self._management.connected:
                await self._management.send("signal SIGUSR1")
                return True
            return False
        await self._renew_if_expiring()
        if (
            self._recovery.stopped or self._tokens is None
            or self._failure is not None or self._tokens.expiring(self._clock(), margin=0)
        ):
            return False
        await self._stop_client()
        if self._recovery.stopped:
            return False
        self._password_requested = False
        # A client that died never ran its `down` hook, so the resolver can still
        # name the gateway's nameservers, unreachable without the tunnel.
        self.context.reset_resolver()
        await self._launch()
        self.context.log("restarted the Azure tunnel with retained Entra authorization")
        return True

    # ----------------------------------------------------------------- answer

    async def submit_auth(self, response: ChallengeResponse) -> None:
        challenge = self._challenge
        if challenge is None or challenge.id != response.challenge_id:
            raise InvalidResponse("there is no matching sign-in request")
        raise InvalidResponse(
            "this sign-in is completed in the browser, not by submitting a value"
        )

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        self._recovery.stop()
        renewal, self._renewal = self._renewal, None
        if renewal is not None and not renewal.done():
            renewal.cancel()
            await asyncio.gather(renewal, return_exceptions=True)
        await self._close_redirect()
        await self._stop_client()
        # The rendered profile carries the gateway's static key, so it does not
        # outlive the connection even inside an ephemeral filesystem.
        with contextlib.suppress(OSError):
            Path(GENERATED_PROFILE).unlink(missing_ok=True)
        self._tokens = None
        self._password_requested = False

    async def _stop_client(self) -> None:
        management, self._management = self._management, None
        if management is not None:
            await management.stop()
        process, self._process = self._process, None
        if process is not None:
            await process.stop()

    async def _close_redirect(self) -> None:
        server, self._redirect = self._redirect, None
        if server is not None:
            server.close()
            with contextlib.suppress(OSError):
                await server.wait_closed()
        bridge, self._bridge = self._bridge, None
        if bridge is not None:
            await bridge.stop()
