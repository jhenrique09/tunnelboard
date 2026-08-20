"""Interactive authentication, riding the operations model rather than a new one.

An interactive login is a long operation with a pause in the middle, which
`OperationExecutor` already expresses. So there is no streaming transport here and
no separate challenge store: the driver owns the challenge, the operation record
carries it, and the UI that already polls that record renders the action.

What this module adds is the one decision the driver cannot make — whether the host
can answer without the operator. A gateway reachable with a stored username and
password needs no interactive flow at all; the same driver, the same challenge, and
nobody is asked anything.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from vpnhub_tunnel_contract import AuthMethod, Challenge, TunnelState

from .core import Client, Settings
from .errors import VpnHubError
from .tunnel import TunnelAdapter, interactive_sign_in_lock


# The ignored `.env` compatibility store. Future desktop builds should prefer the
# operating-system keychain; until then this is where a password already lives.
ENV_LINE_RE = re.compile(r'^\s*(?:export\s+)?([A-Z0-9_]{1,64})\s*=\s*(.*)\s*$')
USERNAME_KEYS = ("OPENVPN_USER", "VPN_USERNAME", "FORTIVPN_USER")
PASSWORD_KEYS = ("OPENVPN_PASSWORD", "VPN_PASSWORD", "FORTIVPN_PASSWORD")
MAX_ENV_BYTES = 64 * 1024

CHALLENGE_POLL_INTERVAL = 1.0
DEFAULT_CHALLENGE_TIMEOUT = 180.0
# How long to keep waiting while the driver has not asked for anything yet, whether
# because it is not answering or because it is still deciding. A driver that never
# asks and never connects is a readiness problem, not an authentication one, so it
# belongs to the caller's own wait rather than holding a start operation open for the
# full challenge timeout.
SETTLE_GRACE = 30.0
# The states in which the driver has not finished deciding whether it needs anything.
# A credential request arrives when the vendor client asks for it, which is a moment
# *after* the connection attempt begins, so treating the first `connecting` as "no
# sign-in pending" is how a start hands over to the readiness wait while a credential
# nobody is going to deliver holds the endpoint closed.
UNSETTLED_STATES = frozenset({TunnelState.STARTING, TunnelState.CONNECTING})


def read_env_credentials(project_root: Path, client: Client) -> dict[str, str]:
    """Read the stored username and password, or return nothing.

    Values are returned to the caller and never logged, echoed, or written back.
    """
    path = project_root / "clients" / client.name / ".env"
    try:
        if path.is_symlink() or path.stat().st_size > MAX_ENV_BYTES:
            return {}
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return {}
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = ENV_LINE_RE.match(line)
        if not match:
            continue
        raw = match.group(2).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
            raw = raw[1:-1]
        values[match.group(1)] = raw
    credentials: dict[str, str] = {}
    for key in USERNAME_KEYS:
        if values.get(key):
            credentials["username"] = values[key]
            break
    for key in PASSWORD_KEYS:
        if values.get(key):
            credentials["password"] = values[key]
            break
    return credentials if credentials.get("password") else {}


def has_stored_credentials(project_root: Path, client: Client) -> bool:
    return bool(read_env_credentials(project_root, client))


@dataclass(frozen=True)
class ChallengeView:
    """What the operation record shows the operator. Never the answer itself."""

    id: str
    method: str
    prompt: str
    expires_in: int
    client: str
    interactive: bool
    fields: tuple[str, ...]
    sign_in_url: str | None = None
    callback_port: int | None = None
    gateway_certificate_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "method": self.method,
            "prompt": self.prompt,
            "expires_in": self.expires_in,
            "client": self.client,
            "interactive": self.interactive,
            "fields": list(self.fields),
            "sign_in_url": self.sign_in_url,
            "callback_port": self.callback_port,
            "gateway_certificate_sha256": self.gateway_certificate_sha256,
        }


# Which response fields each method needs. The UI renders from this rather than
# hard-coding a form per driver.
METHOD_FIELDS: dict[AuthMethod, tuple[str, ...]] = {
    AuthMethod.PASSWORD: ("username", "password"),
    AuthMethod.CERTIFICATE: ("passphrase",),
    AuthMethod.OTP: ("otp",),
    # Both are completed in a browser, so there is nothing for the operator to type
    # back and no field for the interface to render.
    AuthMethod.SAML: (),
    AuthMethod.OIDC: (),
    AuthMethod.DEVICE: (),
}
BROWSER_METHODS = {AuthMethod.SAML, AuthMethod.OIDC, AuthMethod.DEVICE}
# Only callback listeners contend for a fixed loopback port. Device authorization
# polls remotely and can run alongside any other sign-in.
SERIALIZED_BROWSER_METHODS = {AuthMethod.SAML, AuthMethod.OIDC}


def challenge_view(
    challenge: Challenge, client: Client, sign_in_url: str | None
) -> ChallengeView:
    return ChallengeView(
        id=challenge.id,
        method=challenge.method.value,
        prompt=challenge.prompt,
        expires_in=challenge.expires_in,
        client=client.name,
        interactive=challenge.method.interactive,
        fields=(
            ()
            if challenge.gateway_certificate_sha256 is not None
            else METHOD_FIELDS.get(challenge.method, ())
        ),
        # A driver that can build its own address wins, because only it knows what
        # the address must contain. The host's fallback covers the drivers that
        # cannot. Either way this reaches the active local UI and is dropped from
        # the operation record as soon as the sign-in settles.
        sign_in_url=(
            challenge.sign_in_url
            or (sign_in_url if challenge.method in BROWSER_METHODS else None)
        ),
        callback_port=challenge.callback_port,
        gateway_certificate_sha256=challenge.gateway_certificate_sha256,
    )


class AuthCoordinator:
    """Drives a start operation through whatever sign-in the driver asks for."""

    def __init__(
        self,
        tunnels: TunnelAdapter,
        project_root: Path,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.tunnels = tunnels
        self.project_root = project_root
        self._sleep = sleep
        self._clock = clock

    def submit(
        self,
        settings: Settings,
        client: Client,
        challenge_id: str,
        fields: Mapping[str, str],
    ) -> None:
        """Forward the operator's answer. Single use and expiry are the driver's."""
        self.tunnels.submit_auth(settings, client, challenge_id, fields)

    def cancel(self, settings: Settings, client: Client, challenge_id: str) -> None:
        self.tunnels.cancel_auth(settings, client, challenge_id)

    def await_authentication(
        self,
        settings: Settings,
        client: Client,
        update: Callable[..., None],
        *,
        timeout: float = DEFAULT_CHALLENGE_TIMEOUT,
    ) -> None:
        """Block a start operation only for as long as a sign-in is really pending.

        Returns as soon as the driver stops asking, whether because the host
        answered from stored credentials or because the operator did.
        """
        started = self._clock()
        deadline = started + timeout
        settle_deadline = started + min(SETTLE_GRACE, timeout)
        answered: set[str] = set()
        challenge_seen = False
        holding_lock = False
        lock = interactive_sign_in_lock()
        try:
            while self._clock() < deadline:
                status = self.tunnels.status(settings, client)
                observation = status.observation
                if observation is None or observation.state in UNSETTLED_STATES:
                    if observation is None and challenge_seen:
                        # A cancellation stops the driver by design. Once a real
                        # challenge has been published, silence means that attempt
                        # has ended; retaining the old 30-second settle grace keeps
                        # the start operation and its UI controls stuck after the
                        # container has already exited.
                        return
                    # Not answering yet, or still deciding. Bounded, then handed to
                    # the caller's readiness wait, which is where a container that
                    # never comes up is actually diagnosed.
                    if self._clock() >= settle_deadline:
                        return
                    self._sleep(CHALLENGE_POLL_INTERVAL)
                    continue
                if observation.state is not TunnelState.AUTH_REQUIRED:
                    return
                challenge = observation.challenge
                if challenge is None:
                    self._sleep(CHALLENGE_POLL_INTERVAL)
                    continue
                challenge_seen = True
                # A sign-in is pending, so the grace period is pushed out: while the
                # driver keeps asking, the bound is the operator's own timeout, and
                # after an answer there is another window for the follow-up question
                # a gateway may ask — a one-time code after a password, typically.
                settle_deadline = min(self._clock() + SETTLE_GRACE, deadline)
                if challenge.id in answered:
                    self._sleep(CHALLENGE_POLL_INTERVAL)
                    continue

                stored = self._answer_from_store(client, challenge)
                if stored:
                    answered.add(challenge.id)
                    update(
                        "authenticating",
                        f'Signing in to "{client.name}" with stored credentials',
                    )
                    self.submit(settings, client, challenge.id, stored)
                    stored.clear()
                    continue

                if challenge.method in SERIALIZED_BROWSER_METHODS and not holding_lock:
                    # Neither callback port is ours to choose: a Fortinet gateway
                    # dictates its own, and Entra's is fixed by the Microsoft
                    # application registration. Two sign-ins at once collide on it,
                    # so serialise rather than pretend they cannot.
                    lock.acquire()
                    holding_lock = True
                view = challenge_view(
                    challenge, client, self.tunnels.sign_in_url(client)
                )
                update(
                    "awaiting_authentication",
                    (
                        "Waiting for gateway certificate confirmation"
                        if challenge.gateway_certificate_sha256 is not None
                        else challenge.prompt
                        or f'Waiting for you to sign in to "{client.name}"'
                    ),
                    view.to_dict(),
                )
                self._sleep(CHALLENGE_POLL_INTERVAL)
            raise VpnHubError(
                f'the sign-in for "{client.name}" was not completed within '
                f"{timeout:.0f} seconds"
            )
        finally:
            if holding_lock:
                lock.release()

    def _answer_from_store(
        self, client: Client, challenge: Challenge
    ) -> dict[str, str]:
        """Answer without the operator when the method allows it and we can.

        Only non-interactive methods qualify. An OTP or a SAML sign-in is by
        definition something only the operator can produce.
        """
        if challenge.method.interactive:
            return {}
        if challenge.method is not AuthMethod.PASSWORD:
            return {}
        return read_env_credentials(self.project_root, client)
