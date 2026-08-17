"""Fortinet SSL VPN through `openfortivpn`, the client that actually runs headless.

The architecture document originally made the official FortiClient the primary
Fortinet driver, for its vendor support guarantee. `pocs/forticlient-gui/FINDINGS.md`
in the vpnhub-doc repository
withdrew that: its tunnel worker stops at `Get DBUS session bus address` and then
spins, allocating without bound, because the SSL-VPN worker in that build is coupled
to a desktop session that a container does not have. `pocs/openfortivpn` there then proved
this client end to end against the same gateway.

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

import os
import re
import stat
from collections.abc import Sequence
from pathlib import Path

from vpnhub_tunnel_agent.bridge import BridgeError, LoopbackBridge
from vpnhub_tunnel_agent.plugin import (
    PluginContext,
    TunnelPlugin,
    VendorState,
    new_challenge_id,
)
from vpnhub_tunnel_agent.supervise import SupervisedProcess
from vpnhub_tunnel_contract import (
    AuthMethod,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)


KIND = "fortinet-openfortivpn"
BINARY = "openfortivpn"
PPP_DEVICE = "/dev/ppp"
PPP_MAJOR = 108
PPP_MINOR = 0
NET_CLASS = Path("/sys/class/net")
IFF_UP = 0x1
IFF_RUNNING = 0x40
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
CERT_DIGEST_RE = re.compile(r"^[0-9a-fA-F]{40,128}$")
REALM_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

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
    ("authentication failed", ErrorCode.CREDENTIALS_REJECTED, "the gateway rejected the sign-in"),
    ("wrong credentials", ErrorCode.CREDENTIALS_REJECTED, "the gateway rejected the credentials"),
    ("access denied", ErrorCode.CREDENTIALS_REJECTED, "the gateway denied access"),
    (
        "could not authenticate to gateway",
        ErrorCode.CREDENTIALS_REJECTED,
        "the gateway did not accept this sign-in",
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
        "could not connect to gateway",
        ErrorCode.ENDPOINT_UNREACHABLE,
        "the gateway did not answer",
    ),
    ("could not resolve", ErrorCode.ENDPOINT_UNREACHABLE, "the gateway name did not resolve"),
)

_PASSWORD_PROMPTS = ("password:",)
_TOKEN_PROMPTS = ("two-factor", "token:", "otp")
_SAML_LISTENING = "listening for saml login"


class OpenfortivpnPlugin(TunnelPlugin):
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
        self._awaiting_token = False
        self._saml_announced = False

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
                    "no gateway certificate digest is pinned; the connection relies on "
                    "the public CA store, which many corporate gateways are not in",
                )
            )

        if config.authentication is AuthMethod.SAML:
            sso_port = config.option("sso_port")
            if not isinstance(sso_port, int) or isinstance(sso_port, bool) or not 1 <= sso_port <= 65535:
                raise ValueError(
                    "options.sso_port is required for a SAML gateway; it is the port "
                    "the gateway redirects the browser to and it comes from the "
                    "gateway's own /remote/info"
                )
        else:
            if not str(config.option("username", "")).strip():
                raise ValueError("options.username is required for a password sign-in")
        return warnings

    # ---------------------------------------------------------------- prepare

    async def prepare(self) -> None:
        _ensure_ppp_device()
        if self.context.config.authentication is AuthMethod.SAML:
            # Declared before the firewall is rendered, so the inbound hole for the
            # callback exists in the very first policy rather than being added later.
            self.context.request_inbound_port(int(self.context.config.require_option("sso_port")))

    # ------------------------------------------------------------------ start

    async def start(self) -> None:
        if self.context.config.authentication is AuthMethod.SAML:
            await self._start_saml()
            return
        # A password sign-in needs the secret before the process exists, because it
        # is delivered on stdin and never as an argument. So the challenge comes
        # first and `_launch` happens when it is answered.
        self._challenge = Challenge(
            id=new_challenge_id(),
            method=AuthMethod.PASSWORD,
            prompt=f"Sign in to {self.context.config.require_option('gateway')}",
        )

    async def _start_saml(self) -> None:
        sso_port = int(self.context.config.require_option("sso_port"))
        self._bridge = LoopbackBridge(sso_port, logger=self.context.log)
        try:
            await self._bridge.start()
        except BridgeError as error:
            raise ValueError(str(error)) from error
        await self._launch(self._arguments())
        self._challenge = Challenge(
            id=new_challenge_id(),
            method=AuthMethod.SAML,
            prompt="Complete the sign-in in your browser",
            callback_port=sso_port,
        )

    def _arguments(self) -> list[str]:
        config = self.context.config
        gateway = str(config.require_option("gateway"))
        port = int(config.option("port", 443))
        arguments = [BINARY, f"{gateway}:{port}"]
        if config.authentication is AuthMethod.SAML:
            arguments.append(f"--saml-login={int(config.require_option('sso_port'))}")
        else:
            arguments.extend(
                [
                    f"--username={str(config.option('username'))}",
                    # Never `--password=`: an argument list is readable through
                    # /proc and lands in every diagnostic that records a command.
                    "--password-on-stdin",
                ]
            )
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
        return arguments

    async def _launch(self, arguments: list[str]) -> None:
        self._process = SupervisedProcess(arguments, on_line=self._on_line)
        await self._process.start()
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
                self._failure = (code, message)
                return
        if any(prompt in lowered for prompt in _TOKEN_PROMPTS) and self._process is not None:
            self._awaiting_token = True

    # ---------------------------------------------------------------- observe

    async def observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message=message)

        if self._challenge is not None and self._process is None:
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message=self._challenge.prompt,
            )
        if self._process is None:
            return VendorState(TunnelState.STARTING)

        if not self._process.running:
            code = self._process.returncode
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.VENDOR_PROCESS_FAILED,
                message=f"{BINARY} exited with status {code}",
            )

        interface = find_ppp_interface()
        if interface is not None:
            self._interface = interface
            self._challenge = None
            await self._close_bridge()
            return VendorState(TunnelState.CONNECTED, interface, message="Tunnel is up")

        if self._awaiting_token:
            if self._challenge is None or self._challenge.method is not AuthMethod.OTP:
                self._challenge = Challenge(
                    id=new_challenge_id(),
                    method=AuthMethod.OTP,
                    prompt="The gateway is asking for a two-factor token",
                )
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message=self._challenge.prompt,
            )
        if self._challenge is not None:
            return VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=self._challenge,
                message=self._challenge.prompt,
            )
        return VendorState(TunnelState.CONNECTING, message="Negotiating the tunnel")

    # ----------------------------------------------------------------- answer

    async def submit_auth(self, response: ChallengeResponse) -> None:
        challenge = self._challenge
        if challenge is None or challenge.id != response.challenge_id:
            raise ValueError("there is no matching sign-in request")

        if challenge.method is AuthMethod.SAML:
            # The browser and the gateway complete this one between themselves; the
            # driver only needed the operator to be told to go and do it.
            raise ValueError(
                "a SAML sign-in is completed in the browser, not by submitting a value"
            )

        if challenge.method is AuthMethod.OTP:
            token = response.fields.get("otp")
            if not token:
                raise ValueError("the gateway requires a two-factor token")
            if self._process is None:
                raise ValueError("the tunnel client is no longer running")
            await self._process.write_secret(f"{token}\n", close=True)
            self._awaiting_token = False
            self._challenge = None
            return

        password = response.fields.get("password")
        if not password:
            raise ValueError("the gateway requires a password")
        await self._launch(self._arguments())
        assert self._process is not None
        # Kept open: the client prompts again if the gateway then asks for a token.
        await self._process.write_secret(f"{password}\n", close=False)
        self._challenge = None

    async def cancel_auth(self, challenge_id: str) -> None:
        self._challenge = None
        await self.stop()

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        await self._close_bridge()
        process, self._process = self._process, None
        if process is not None:
            await process.stop()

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
    try:
        candidates = sorted(
            entry for entry in root.iterdir() if entry.name.startswith("ppp")
        )
    except OSError:
        return None
    for entry in candidates:
        try:
            flags = int((entry / "flags").read_text(encoding="ascii").strip(), 16)
        except (OSError, ValueError):
            continue
        if flags & IFF_UP and flags & IFF_RUNNING:
            return entry.name
    return None


def _ensure_ppp_device(path: str = PPP_DEVICE) -> None:
    """Create `/dev/ppp` if the image did not ship the node.

    No container image carries it, and the runtime's device cgroup still has to
    allow the major separately. Creating the node needs only `CAP_MKNOD`, which is
    in the default set, so this is not a request for more privilege.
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
