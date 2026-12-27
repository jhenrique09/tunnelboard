# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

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

import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from tunnelboard_tunnel_contract import AuthMethod, Challenge, TunnelState

from .core import Client, Settings
from .credentials import (
    CredentialStore,
    CredentialStoreError,
    CredentialStoreOutcome,
)
from .errors import TunnelBoardError
from .localization import Message
from .tunnel import TunnelAdapter, interactive_sign_in_lock


CHALLENGE_POLL_INTERVAL = 1.0
DEFAULT_CHALLENGE_TIMEOUT = 180.0
# How long to keep waiting while the driver has not asked for anything yet, whether
# because it is not answering or because it is still deciding. A driver that never
# asks and never connects is a readiness problem, not an authentication one, so it
# belongs to the caller's own wait rather than holding a start operation open for the
# full challenge timeout.
SETTLE_GRACE = 30.0
# A container that fails at once is restarted a few times and looks stopped in between,
# so only one that stays stopped over this many polls has really ended.
STOPPED_POLLS = 3
# The states in which the driver has not finished deciding whether it needs anything.
# A credential request arrives when the vendor client asks for it, which is a moment
# *after* the connection attempt begins, so treating the first `connecting` as "no
# sign-in pending" is how a start hands over to the readiness wait while a credential
# nobody is going to deliver holds the endpoint closed.
UNSETTLED_STATES = frozenset({TunnelState.STARTING, TunnelState.CONNECTING})


@dataclass(frozen=True)
class ChallengeView:
    """What the operation record shows the operator. Never the answer itself."""

    id: str
    method: str
    prompt_code: str
    prompt_arguments: dict[str, object]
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
            "prompt_code": self.prompt_code,
            "prompt_arguments": self.prompt_arguments,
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
        prompt_code=challenge.prompt_code,
        prompt_arguments=dict(challenge.prompt_arguments),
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
        credential_store: CredentialStore,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.tunnels = tunnels
        self.credentials = credential_store
        self._sleep = sleep
        self._clock = clock
        self._lookup_lock = threading.Lock()
        self._pending_lookups: set[tuple[str, str]] = set()
        self._lookup_failures: dict[tuple[str, str], str] = {}
        self._answering: dict[str, int] = {}

    def answering(self, client: str) -> bool:
        """Whether a host loop is currently able to answer this client's sign-in.

        A stored password is answered only from inside `await_authentication`. A
        challenge the driver raises after that loop has ended — a reconnect that
        asks again, or a route reapply whose resume loop gave up before the driver
        was up — has nobody to answer it, so it must reach the operator.
        """
        with self._lookup_lock:
            return self._answering.get(client, 0) > 0

    def _enter_answering(self, client: str) -> None:
        with self._lookup_lock:
            self._answering[client] = self._answering.get(client, 0) + 1

    def _leave_answering(self, client: str) -> None:
        with self._lookup_lock:
            remaining = self._answering.get(client, 0) - 1
            if remaining > 0:
                self._answering[client] = remaining
            else:
                self._answering.pop(client, None)

    def lookup_pending(self, client: str, challenge: str) -> bool:
        with self._lookup_lock:
            return (client, challenge) in self._pending_lookups

    def lookup_failure(self, client: str, challenge: str) -> str | None:
        with self._lookup_lock:
            return self._lookup_failures.get((client, challenge))

    def _clear_lookup_state(self, client: str, challenge: str | None = None) -> None:
        with self._lookup_lock:
            if challenge is not None:
                self._lookup_failures.pop((client, challenge), None)
                return
            for marker in [item for item in self._lookup_failures if item[0] == client]:
                self._lookup_failures.pop(marker, None)

    def submit(
        self,
        settings: Settings,
        client: Client,
        challenge_id: str,
        fields: Mapping[str, str],
    ) -> None:
        """Forward the operator's answer. Single use and expiry are the driver's."""
        self.tunnels.submit_auth(settings, client, challenge_id, fields)
        self._clear_lookup_state(client.name, challenge_id)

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
        lookup_attempted: set[str] = set()
        lookup_failures: dict[str, str] = {}
        stored_credentials_submitted = False
        challenge_seen = False
        stopped_polls = 0
        holding_lock = False
        lock = interactive_sign_in_lock()
        self._enter_answering(client.name)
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
                        self._clear_lookup_state(client.name)
                        return
                    # Not answering yet, or still deciding. Bounded, then handed to
                    # the caller's readiness wait, which is where a container that
                    # never comes up is actually diagnosed.
                    if self._clock() >= settle_deadline:
                        return
                    # Except one that has already ended: it will not ask any more.
                    if observation is None and self.tunnels.stopped(settings, client):
                        stopped_polls += 1
                        if stopped_polls >= STOPPED_POLLS:
                            return
                    else:
                        stopped_polls = 0
                    self._sleep(CHALLENGE_POLL_INTERVAL)
                    continue
                if observation.state is not TunnelState.AUTH_REQUIRED:
                    self._clear_lookup_state(client.name)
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

                stored: dict[str, str] = {}
                lookup_error = lookup_failures.get(challenge.id)
                if (
                    challenge.method is AuthMethod.PASSWORD
                    and stored_credentials_submitted
                    and challenge.id not in answered
                ):
                    lookup_error = "rejected"
                    lookup_failures[challenge.id] = lookup_error
                    lookup_attempted.add(challenge.id)
                    with self._lookup_lock:
                        self._lookup_failures[(client.name, challenge.id)] = lookup_error
                elif challenge.id not in lookup_attempted:
                    lookup_attempted.add(challenge.id)
                    try:
                        stored = self._answer_from_store(client, challenge)
                    except CredentialStoreError as error:
                        lookup_error = error.outcome.value
                        lookup_failures[challenge.id] = lookup_error
                        with self._lookup_lock:
                            self._lookup_failures[(client.name, challenge.id)] = (
                                error.outcome.value
                            )
                if stored:
                    stored_credentials_submitted = True
                    answered.add(challenge.id)
                    update(
                        "authenticating",
                        "operation.auth.stored_credentials",
                    )
                    self.submit(settings, client, challenge.id, stored)
                    stored.clear()
                    continue

                if challenge.method in SERIALIZED_BROWSER_METHODS and not holding_lock:
                    # Neither callback port is ours to choose: a Fortinet gateway
                    # dictates its own, and Entra's is fixed by the Microsoft
                    # application registration. Two sign-ins at once collide on it,
                    # so serialise rather than pretend they cannot.
                    #
                    # Wait in poll-sized slices rather than indefinitely: while another
                    # connection waits minutes for its operator, this one must still
                    # notice its own container being stopped or removed, and its own
                    # deadline, instead of holding its operation open behind the lock.
                    if not lock.acquire(timeout=CHALLENGE_POLL_INTERVAL):
                        continue
                    holding_lock = True
                view = challenge_view(
                    challenge, client, self.tunnels.sign_in_url(client)
                )
                update(
                    "awaiting_authentication",
                    (
                        "operation.auth.certificate_required"
                        if challenge.gateway_certificate_sha256 is not None
                        else "operation.auth.credential_not_found"
                        if lookup_error == "not_found"
                        else "operation.auth.credential_lookup_failed"
                        if lookup_error is not None and lookup_error != "rejected"
                        else "operation.auth.waiting"
                    ),
                    {},
                    view.to_dict(),
                )
                self._sleep(CHALLENGE_POLL_INTERVAL)
            raise TunnelBoardError(
                f'the sign-in for "{client.name}" was not completed within '
                f"{timeout:.0f} seconds",
                operator_message=Message("driver.error.auth_timeout", {}),
            )
        finally:
            self._leave_answering(client.name)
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
        if client.credential_ref is None:
            return {}
        marker = (client.name, challenge.id)
        with self._lookup_lock:
            self._pending_lookups.add(marker)
        try:
            credential = self.credentials.get(client.credential_ref)
            if credential is None:
                raise CredentialStoreError(
                    CredentialStoreOutcome.NOT_FOUND,
                    "get",
                    client.credential_ref,
                )
            return {"username": credential.username, "password": credential.password}
        finally:
            with self._lookup_lock:
                self._pending_lookups.discard(marker)
