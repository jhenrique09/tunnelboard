# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The Microsoft Entra ID half: acquire a token, then keep one.

This is the interesting part of the driver, and the tunnel is not. The wire protocol
to the gateway is stock OpenVPN; what is Azure-specific is that the password is a
bearer token which expires in about an hour, while OpenVPN renegotiates on its own
schedule and must be handed a valid one each time.

So there are two flows and only the first needs a human:

- **Authorization code with PKCE**, once. Device code was refused for this
  application (`AADSTS7000218`), so the loopback redirect is the only public-client
  path, which is why the vendor client uses it too.
- **Refresh**, every time after that, with nobody watching. Entra rotates the
  refresh token on each use, so keeping the old one breaks the next renewal.

Standard library only: this runs inside a container that holds `NET_ADMIN`, and
every dependency there is attack surface.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field


# The Microsoft-registered Azure VPN Client application. Its redirect URI is fixed at
# http://localhost:2023, which is why that port is not ours to choose.
CLIENT_ID = "c632b3df-fb67-4d84-bdcf-b95ad541b5c8"
REDIRECT_URI = "http://localhost:2023"
REDIRECT_PORT = 2023
VERIFIER_BYTES = 40
TOKEN_TIMEOUT = 30.0
# Renew this far before expiry rather than on failure: a renegotiation that arrives
# with an expired token is indistinguishable, from the gateway's side, from a wrong
# one, and it drops the tunnel.
RENEWAL_MARGIN_SECONDS = 300.0
MAX_RESPONSE_BYTES = 256 * 1024
# One connection attempt to one approved address. A blackholed address must not
# spend the whole request budget, so the next one still gets a turn.
PINNED_CONNECT_TIMEOUT = 10.0


class EntraError(RuntimeError):
    """A sign-in or renewal failed, with the reason Entra gave."""


class EntraAuthError(EntraError):
    """The credential itself was refused. Retrying without the operator will not help."""


class EntraCertificateError(EntraError):
    """TLS verification failed; an unattended retry cannot approve the certificate."""


@dataclass
class PkceExchange:
    """One pending authorization-code exchange.

    The verifier never leaves this process. That is the whole point of PKCE: the
    authorize URL and the code that comes back are both public, and useless without
    it, which is what makes it safe for the host to carry the URL to a browser.
    """

    verifier: str = field(default_factory=lambda: _b64url(os.urandom(VERIFIER_BYTES)))
    state: str = field(default_factory=lambda: secrets.token_urlsafe(16))

    @property
    def challenge(self) -> str:
        return _b64url(hashlib.sha256(self.verifier.encode("ascii")).digest())

    def authorize_url(self, authorize_endpoint: str, scope: str) -> str:
        query = urllib.parse.urlencode(
            {
                "client_id": CLIENT_ID,
                "response_type": "code",
                "redirect_uri": REDIRECT_URI,
                # offline_access is what returns a refresh token, and without one
                # the tunnel cannot outlive a single access token.
                "scope": f"{scope} offline_access",
                "state": self.state,
                "code_challenge": self.challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{authorize_endpoint}?{query}"

    def matches(self, state: str) -> bool:
        return state.isascii() and secrets.compare_digest(self.state, state)

    def __repr__(self) -> str:  # pragma: no cover - defensive against log leaks
        return f"PkceExchange(state={self.state!r}, verifier=<redacted>)"


@dataclass(frozen=True)
class Tokens:
    """An access token, what renews it, and when it stops being usable."""

    access_token: str
    refresh_token: str | None
    expires_at: float
    username: str

    def expiring(self, now: float, margin: float = RENEWAL_MARGIN_SECONDS) -> bool:
        return now >= self.expires_at - margin

    def __repr__(self) -> str:  # pragma: no cover - defensive against log leaks
        return f"Tokens(username={self.username!r}, expires_at={self.expires_at})"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def claims(access_token: str) -> dict[str, object]:
    """Read a JWT's payload without verifying it.

    Verification is the gateway's job, not ours; this only answers "which user is
    this token for", because the gateway wants the UPN as the OpenVPN username.
    """
    parts = access_token.split(".")
    if len(parts) != 3:
        return {}
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def username_from(access_token: str) -> str:
    """The UPN the gateway expects as the OpenVPN username.

    Tried in the order Entra populates them. Every alternative here was tested
    against the live gateway; the UPN was right and the rest were not.
    """
    payload = claims(access_token)
    for name in ("upn", "preferred_username", "unique_name", "email"):
        value = payload.get(name)
        if isinstance(value, str) and value:
            return value
    raise EntraError(
        "the access token carries no user principal name, so the gateway has no "
        "username to authenticate"
    )


Connector = Callable[[tuple[str, int], float], socket.socket]


def pinned_connect(address: tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(address, timeout=timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a named host, dialled at addresses someone else already approved.

    The kill switch admits only the addresses the host resolved before the container
    started, so resolving the name again here could pick one it never opened. The
    connection therefore dials those addresses in order, while TLS still sends the
    real name as SNI and verifies the certificate against it, and the request still
    carries it as Host. Nothing about the server's identity is relaxed: only the
    lookup is skipped.
    """

    def __init__(
        self,
        host: str,
        *,
        addresses: Sequence[str],
        deadline: float,
        connector: Connector,
        tls: ssl.SSLContext,
        timeout: float | None = None,
        **_ignored: object,
    ) -> None:
        super().__init__(host, timeout=timeout, context=tls)
        self._addresses = tuple(addresses)
        self._deadline = deadline
        self._connector = connector
        self._tls = tls

    def connect(self) -> None:
        failure: OSError | None = None
        for address in self._addresses:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                raw = self._connector(
                    (address, self.port), min(PINNED_CONNECT_TIMEOUT, remaining)
                )
            except OSError as error:
                failure = error
                continue
            try:
                # Reads are bounded by what is left of the same budget.
                raw.settimeout(max(self._deadline - time.monotonic(), 0.001))
                self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)
            except ssl.SSLCertVerificationError:
                # A certificate that does not verify for this name is not a
                # reachability problem another address could solve.
                raw.close()
                raise
            except OSError as error:
                raw.close()
                failure = error
                continue
            return
        if failure is not None:
            raise failure
        raise TimeoutError("no approved Microsoft Entra ID address answered in time")


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        host: str,
        addresses: Sequence[str],
        *,
        budget: float,
        connector: Connector,
        tls: ssl.SSLContext,
    ) -> None:
        super().__init__(context=tls)
        self._host = host
        self._addresses = tuple(addresses)
        self._budget = budget
        self._connector = connector
        self._tls = tls

    def https_open(self, request: urllib.request.Request):
        hostname = urllib.parse.urlsplit(request.full_url).hostname or ""
        if hostname.lower() != self._host:
            # A redirect elsewhere would have no approved address and no hole.
            raise urllib.error.URLError(f"{hostname} is not the approved identity host")
        deadline = time.monotonic() + self._budget

        def connection(host: str, **options: object) -> _PinnedHTTPSConnection:
            return _PinnedHTTPSConnection(
                host,
                addresses=self._addresses,
                deadline=deadline,
                connector=self._connector,
                tls=self._tls,
                timeout=options.get("timeout"),  # type: ignore[arg-type]
            )

        return self.do_open(connection, request)


def pinned_opener(
    endpoint: str,
    addresses: Sequence[str],
    *,
    budget: float = TOKEN_TIMEOUT,
    connector: Connector = pinned_connect,
    tls: ssl.SSLContext | None = None,
):
    """An `urlopen` replacement that reaches `endpoint`'s host only at `addresses`.

    `budget` bounds one request end to end, across every address, rather than
    per address as `urlopen`'s timeout does. Proxies from the environment are
    ignored: a proxy would be another destination the kill switch never approved.
    """
    host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
    if not host:
        raise ValueError("the identity endpoint has no host name")
    approved = tuple(str(ipaddress.ip_address(address)) for address in addresses)
    if not approved:
        raise ValueError("no approved identity address was given")
    context = tls if tls is not None else ssl.create_default_context()
    if context.verify_mode is not ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError("the identity connection must verify the certificate and name")
    director = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPSHandler(
            host, approved, budget=budget, connector=connector, tls=context
        ),
    )

    def open_pinned(request, timeout=None):  # noqa: ARG001 - the budget bounds it
        return director.open(request, timeout=budget)

    return open_pinned


class EntraClient:
    """Token acquisition and renewal for one connection."""

    def __init__(
        self,
        token_endpoint: str,
        scope: str,
        *,
        opener=urllib.request.urlopen,
        clock=time.time,
    ) -> None:
        self.token_endpoint = token_endpoint
        self.scope = scope
        self._opener = opener
        self._clock = clock

    def redeem(self, exchange: PkceExchange, code: str) -> Tokens:
        """Turn the authorization code into tokens. Runs once, with a human."""
        return self._post(
            {
                "client_id": CLIENT_ID,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": exchange.verifier,
                "scope": self.scope,
            }
        )

    def refresh(self, tokens: Tokens) -> Tokens:
        """Renew without a browser. Runs every time after that, with nobody watching."""
        if not tokens.refresh_token:
            raise EntraAuthError(
                "this sign-in returned no refresh token, so the connection cannot be "
                "renewed without the operator"
            )
        renewed = self._post(
            {
                "client_id": CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": tokens.refresh_token,
                "scope": self.scope,
            }
        )
        if renewed.refresh_token:
            return renewed
        # Entra rotates the refresh token on every use and normally returns the new
        # one; carrying the previous one forward keeps renewal working if it does not.
        return Tokens(
            access_token=renewed.access_token,
            refresh_token=tokens.refresh_token,
            expires_at=renewed.expires_at,
            username=renewed.username,
        )

    def _post(self, form: dict[str, str]) -> Tokens:
        body = urllib.parse.urlencode(form).encode("ascii")
        request = urllib.request.Request(
            self.token_endpoint,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with self._opener(request, timeout=TOKEN_TIMEOUT) as response:
                payload = json.loads(response.read(MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as error:
            raise self._refusal(error) from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            if isinstance(error, ssl.SSLCertVerificationError) or isinstance(
                getattr(error, "reason", None), ssl.SSLCertVerificationError
            ):
                raise EntraCertificateError("Microsoft Entra ID TLS verification failed") from error
            raise EntraError(f"could not reach Microsoft Entra ID: {error}") from error
        except (ValueError, json.JSONDecodeError) as error:
            raise EntraError("Microsoft Entra ID returned an unreadable response") from error
        finally:
            form.clear()

        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise EntraError("Microsoft Entra ID returned no access token")
        expires_in = payload.get("expires_in")
        lifetime = float(expires_in) if isinstance(expires_in, (int, float)) else 3600.0
        refresh_token = payload.get("refresh_token")
        # Wall-clock time, so a host that slept does not keep a token it believes
        # is fresh; and the token's own `exp` wins when it is the earlier of the two.
        expires_at = self._clock() + lifetime
        expiry_claim = claims(access_token).get("exp")
        if isinstance(expiry_claim, (int, float)) and not isinstance(expiry_claim, bool):
            expires_at = min(expires_at, float(expiry_claim))
        return Tokens(
            access_token=access_token,
            refresh_token=refresh_token if isinstance(refresh_token, str) else None,
            expires_at=expires_at,
            username=username_from(access_token),
        )

    @staticmethod
    def _refusal(error: urllib.error.HTTPError) -> EntraError:
        """Turn Entra's error body into something an operator can act on."""
        try:
            payload = json.loads(error.read(MAX_RESPONSE_BYTES))
        except (ValueError, OSError):
            payload = {}
        code = str(payload.get("error", "")) or f"HTTP {error.code}"
        description = str(payload.get("error_description", ""))
        # Keep the AADSTS identifier and drop the rest: the description carries
        # correlation ids, timestamps and sometimes the account name.
        marker = ""
        for token in description.replace(":", " ").split():
            if token.startswith("AADSTS"):
                marker = f" ({token})"
                break
        message = f"Microsoft Entra ID refused the sign-in: {code}{marker}"
        if error.code in {400, 401, 403}:
            return EntraAuthError(message)
        return EntraError(message)
