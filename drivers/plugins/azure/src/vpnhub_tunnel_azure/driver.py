"""Azure point-to-site with Microsoft Entra ID, on a patched open-source client.

The spike in `pocs/azure-vpn` containerised Microsoft's own Linux client and proved
it works — and then recorded why this driver does not use it: **Microsoft retires the
Azure VPN Client for Linux on 31 August 2026**, it never left public preview, and the
package is being withdrawn. A driver built on it would ship with a removal date.

The same spike established that none of it is proprietary. The gateway speaks stock
OpenVPN with the Entra access token as the password, and the only thing stopping a
stock client is a 2 KB control-channel buffer that the image patches. So this driver
drives released OpenVPN source, and the vendor library is not involved.

Three things had to be right, each found by experiment and each fatal in the same
silent way — the gateway resets the TCP connection and says nothing:

- `auth SHA256` and `key-direction 1` on the control channel;
- `cipher AES-256-GCM` pinned, because unpinned negotiation is reset right after the
  credential and reads exactly like a rejected token;
- a control-channel buffer large enough for the credential.

They live in `profile.py`, next to the option that carries them.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import urllib.parse
from collections.abc import Sequence
from pathlib import Path

from vpnhub_tunnel_agent.bridge import BridgeError, LoopbackBridge
from vpnhub_tunnel_agent.interfaces import find_interface
from vpnhub_tunnel_agent.management import (
    AUTH_REALM,
    ManagementClient,
    ManagementError,
)
from vpnhub_tunnel_agent.plugin import (
    PluginContext,
    TunnelPlugin,
    VendorState,
    new_challenge_id,
)
from vpnhub_tunnel_agent.supervise import SupervisedProcess
from vpnhub_tunnel_contract import (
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

from . import profile as profiles
from .entra import (
    REDIRECT_PORT,
    EntraAuthError,
    EntraClient,
    EntraError,
    PkceExchange,
    Tokens,
)


KIND = "azure"
BINARY = "openvpn"
TUN_PREFIXES = ("tun",)
GENERATED_PROFILE = f"{RUNTIME_DIRECTORY}/azure.ovpn"
RUNTIME_TMP = f"{RUNTIME_DIRECTORY}/tmp"
MANAGEMENT_SOCKET = f"{RUNTIME_DIRECTORY}/management.sock"
SIGN_IN_EXPIRY = 600
REDIRECT_BODY = (
    b"<!doctype html><meta charset=utf-8><title>Signed in</title>"
    b"<h2>Signed in. You can close this window and return to VPN Hub.</h2>"
)
REDIRECT_FAILED = (
    b"<!doctype html><meta charset=utf-8><title>Sign-in failed</title>"
    b"<h2>No authorization code was received. Return to VPN Hub and try again.</h2>"
)
# A code that belongs to a different request is not a missing code, and saying it is
# sends the operator looking for the wrong problem. The state changes every time the
# driver starts, so an earlier link -- a tab left open, a restarted container -- lands
# here rather than in the failure above.
REDIRECT_STALE = (
    b"<!doctype html><meta charset=utf-8><title>Sign-in expired</title>"
    b"<h2>This sign-in link belongs to an earlier attempt.</h2>"
    b"<p>Return to VPN Hub, open the sign-in page again, and use the new link.</p>"
)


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
        self._clock = time.monotonic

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
            raise ValueError(str(error)) from error
        self._entra = EntraClient(
            self._profile.token_endpoint, self._profile.scope, clock=self._clock
        )
        # Declared before the policy is rendered, so the inbound hole for the
        # sign-in redirect is in the very first ruleset rather than added later.
        self.context.request_inbound_port(REDIRECT_PORT)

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
            prompt="Sign in with your Microsoft account to reach this gateway",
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
            if error:
                # Entra reports a refusal on the redirect rather than to the token
                # endpoint, so this is where a declined consent surfaces.
                self._failure = (
                    ErrorCode.CREDENTIALS_REJECTED,
                    f"the sign-in was refused: {error}",
                )
            elif code and self._exchange.matches(state):
                self._code = code
                body = REDIRECT_BODY
            elif code:
                # A mismatched state is the one thing this listener must refuse: the
                # code did not come from the request we started. The pending sign-in is
                # left alone on purpose — an old link being opened must not be able to
                # fail the one the operator is in the middle of.
                body = REDIRECT_STALE
                self._stale_redirect = True
                self.context.log(
                    "discarded a redirect from an earlier sign-in attempt; the link "
                    "that was opened is not the current one"
                )
            else:
                # No code at all: the browser asking for a favicon after rendering the
                # page, or something probing the port. Calling that a stale sign-in
                # link was actively misleading — it is the message that sent this
                # investigation after the wrong thing.
                self.context.log("ignored a request to the callback with no sign-in code")
        except (asyncio.TimeoutError, OSError, IndexError, UnicodeDecodeError):
            pass
        finally:
            with contextlib.suppress(OSError):
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                    b"Connection: close\r\nContent-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\n\r\n"
                    + body
                )
                await writer.drain()
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    # ---------------------------------------------------------------- observe

    async def observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message=message)

        if self._tokens is None:
            if self._code is None:
                return VendorState(
                    TunnelState.AUTH_REQUIRED,
                    challenge=self._challenge,
                    message=(
                        "A sign-in link from an earlier attempt was opened, so it was "
                        "refused. Use the link here, in a new tab."
                        if self._stale_redirect
                        else "Waiting for the browser sign-in"
                    ),
                )
            try:
                await self._redeem()
            except EntraAuthError as error:
                return self._fail(ErrorCode.CREDENTIALS_REJECTED, str(error))
            except EntraError as error:
                return self._fail(ErrorCode.ENDPOINT_UNREACHABLE, str(error))
            return VendorState(TunnelState.CONNECTING, message="Starting the tunnel")

        if self._process is not None and not self._process.running:
            return self._fail(
                ErrorCode.VENDOR_PROCESS_FAILED,
                f"{BINARY} exited with status {self._process.returncode}",
            )
        management = self._management
        if management is not None:
            if management.fatal:
                return self._fail(ErrorCode.TUNNEL_SETUP_FAILED, management.fatal)
            if management.auth_failed:
                return self._fail(
                    ErrorCode.CREDENTIALS_REJECTED,
                    "the gateway rejected the Entra token",
                )
        await self._renew_if_expiring()

        interface = find_interface(TUN_PREFIXES)
        if interface is not None and management is not None and management.connected:
            self._challenge = None
            return VendorState(TunnelState.CONNECTED, interface, message="Tunnel is up")
        return VendorState(
            TunnelState.CONNECTING,
            message=f"Negotiating the tunnel ({management.state.lower()})"
            if management
            else "Negotiating the tunnel",
        )

    def _fail(self, code: ErrorCode, message: str) -> VendorState:
        self._failure = (code, message)
        return VendorState(TunnelState.FAILED, error_code=code, message=message)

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
            [BINARY, "--config", str(generated)], on_line=self.context.log
        )
        await self._process.start()
        self._management = ManagementClient(
            MANAGEMENT_SOCKET,
            on_password=self._answer_password,
            logger=self.context.log,
        )
        try:
            await self._management.start()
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
        await self._renew_if_expiring()
        if self._tokens is None:  # pragma: no cover - guarded by the caller
            raise ManagementError("no Entra token is available")
        management = self._management
        if management is None:  # pragma: no cover - it asked us, so it exists
            raise ManagementError("the management interface is gone")
        await management.answer(
            AUTH_REALM, self._tokens.username, self._tokens.access_token
        )

    async def _renew_if_expiring(self) -> None:
        tokens, entra = self._tokens, self._entra
        if tokens is None or entra is None or not tokens.expiring(self._clock()):
            return
        try:
            # Blocking HTTP, so it runs off the event loop; the supervision cycle
            # and the management interface both keep running while it does.
            self._tokens = await asyncio.to_thread(entra.refresh, tokens)
            self.context.log("renewed the Entra token without a browser")
        except EntraAuthError as error:
            self._failure = (
                ErrorCode.CREDENTIALS_REJECTED,
                f"{error}. Signing in again needs the operator.",
            )
        except EntraError as error:
            # Transient: the current token may still have life left, so this is not
            # fatal on its own and the next cycle tries again.
            self.context.log(f"token renewal failed, will retry: {error}")

    # ----------------------------------------------------------------- answer

    async def submit_auth(self, response: ChallengeResponse) -> None:
        challenge = self._challenge
        if challenge is None or challenge.id != response.challenge_id:
            raise ValueError("there is no matching sign-in request")
        raise ValueError(
            "this sign-in is completed in the browser, not by submitting a value"
        )

    async def cancel_auth(self, challenge_id: str) -> None:
        self._challenge = None
        await self.stop()

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        await self._close_redirect()
        management, self._management = self._management, None
        if management is not None:
            await management.stop()
        process, self._process = self._process, None
        if process is not None:
            await process.stop()
        # The rendered profile carries the gateway's static key, so it does not
        # outlive the connection even inside an ephemeral filesystem.
        with contextlib.suppress(OSError):
            Path(GENERATED_PROFILE).unlink(missing_ok=True)
        self._tokens = None

    async def _close_redirect(self) -> None:
        server, self._redirect = self._redirect, None
        if server is not None:
            server.close()
            with contextlib.suppress(OSError):
                await server.wait_closed()
        bridge, self._bridge = self._bridge, None
        if bridge is not None:
            await bridge.stop()
