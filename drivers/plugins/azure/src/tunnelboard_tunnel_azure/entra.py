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
import json
import os
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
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
