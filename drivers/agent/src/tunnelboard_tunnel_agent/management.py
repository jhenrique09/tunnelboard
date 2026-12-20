# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""A client for OpenVPN 2's management interface.

Every plugin that drives an OpenVPN 2 process speaks to it through this, because it
is the only typed surface that client offers: `>STATE:` and `>PASSWORD:` are
documented notifications, where log lines are prose that changes between releases.

It is also what makes a credential the driver holds workable at all. The vendor
client is started with `management-query-passwords` and no credential file, so it
asks here every time it needs one — including on every renegotiation, for as long as
the tunnel lives. What to answer with is the plugin's business and stays there: an
Entra token that expires hourly, a stored password, and a password combined with a
one-time code are all the same question to this module.

The interface is a **Unix socket** under the container's private runtime directory,
never a TCP port. OpenVPN itself calls an unauthenticated TCP management port
insecure, and it is right to: this same container publishes a SOCKS5 endpoint that
will dial whatever address it is asked for, including its own loopback, so a
management port would be one CONNECT away from anything that can reach the proxy.
A socket in a root-owned directory on tmpfs is reachable by nothing outside.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
from dataclasses import dataclass
from typing import Awaitable, Callable

from .redact import redact_line


CONNECT_TIMEOUT = 15.0
READY_POLL_INTERVAL = 0.2
MAX_LINE = 8192

# The credential prompt names its realm. `Auth` is the username/password one;
# `Private Key` is the passphrase of an encrypted key in the profile.
AUTH_REALM = "Auth"
PRIVATE_KEY_REALM = "Private Key"

PasswordHandler = Callable[[str], Awaitable[None]]

# The single-line `password` command limits a parameter to 256 bytes, which an Entra
# access token far exceeds. A client that declares management version 5 may instead
# send `password "<realm>"` alone, then the password in base64 over several lines,
# then `END` (OpenVPN 2.7.2 and newer). The lines stay well inside OpenVPN's
# 1024-byte command line.
MULTILINE_PASSWORD_VERSION = 5
BASE64_LINE_LENGTH = 768


def certificate_verification_failed(line: str) -> bool:
    """Recognize explicit certificate rejection, excluding transient TLS timeouts."""
    lowered = line.casefold()
    return any(marker in lowered for marker in (
        "verify error:", "verify x509name error:", "verify nscerttype error:",
        "verify ku error", "verify eku error",
    ))


class ManagementError(RuntimeError):
    """The management interface could not be reached or spoke unexpectedly."""


def quote(value: str) -> str:
    """Escape a value for the management protocol's quoted-string form.

    A token is opaque and a password is operator-controlled; neither may be allowed
    to end the quoted string early and have the remainder read as a command.
    """
    if any(character in value for character in ("\r", "\n", "\x00")):
        raise ValueError("management values must not contain CR, LF, or NUL")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


@dataclass(frozen=True)
class PasswordRequest:
    """One `>PASSWORD:Need …` notice, parsed.

    `static_challenge` is the prompt the gateway put in the profile's
    `static-challenge` option, which OpenVPN passes through on the same line. Its
    presence is the difference between "answer with the stored password" and "the
    operator has to read something and type a code".
    """

    realm: str
    needs_username: bool
    static_challenge: str | None = None
    echo: bool = False
    # OpenVPN 2.7 `static-challenge ... concat`: the code is appended to the password
    # as plain text instead of being encoded with it as `SCRV1`.
    concat: bool = False


@dataclass(frozen=True)
class DynamicChallenge:
    """A challenge the gateway raised by *rejecting* the credential.

    OpenVPN reports it inside the verification failure, and the answer is a second
    credential rather than a retry of the first. The state string identifies the
    exchange to the gateway and means nothing anywhere else.
    """

    state: str
    username: str
    prompt: str
    echo: bool = False


def parse_password_request(notice: str) -> PasswordRequest | None:
    """Read a `Need '<realm>' …` notice, including its static challenge if any."""
    if not notice.startswith("Need "):
        return None
    remainder = notice[len("Need ") :]
    if not remainder.startswith("'") or "'" not in remainder[1:]:
        return None
    realm, _, tail = remainder[1:].partition("'")
    tail = tail.strip()
    challenge: str | None = None
    echo = concat = False
    marker = tail.find("SC:")
    if marker != -1:
        flag, _, prompt = tail[marker + len("SC:") :].partition(",")
        # The flag is a bitmask: bit 0 asks for echo, bit 1 for the concatenated
        # format. A value OpenVPN does not document keeps the encoded format.
        bits = int(flag.strip()) if flag.strip() in {"0", "1", "2", "3"} else 0
        echo = bool(bits & 0x1)
        concat = bool(bits & 0x2)
        challenge = prompt.strip() or "The gateway is asking for a one-time code"
    return PasswordRequest(
        realm, tail.startswith("username/password"), challenge, echo, concat
    )


def parse_dynamic_challenge(notice: str) -> DynamicChallenge | None:
    """Read the `CRV1` challenge OpenVPN embeds in a verification failure.

    The format is `CRV1:<flags>:<state>:<base64 username>:<prompt>`, where the flags
    carry `E` when the answer may be shown as it is typed.
    """
    marker = notice.find("CRV1:")
    if marker == -1:
        return None
    parts = notice[marker:].strip().strip("]'\"").split(":", 4)
    if len(parts) < 5:
        return None
    _tag, flags, state, encoded, prompt = parts
    try:
        username = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not state or not username:
        return None
    return DynamicChallenge(state, username, prompt.strip(), "E" in flags.upper())


def static_challenge_password(password: str, response: str, concat: bool = False) -> str:
    """Combine a password and a one-time code the way OpenVPN expects them."""
    if concat:
        return f"{password}{response}"
    encoded = ":".join(
        base64.b64encode(value.encode("utf-8")).decode("ascii")
        for value in (password, response)
    )
    return f"SCRV1:{encoded}"


def dynamic_challenge_password(state: str, response: str) -> str:
    """The answer to a `CRV1` challenge, which replaces the password entirely."""
    return f"CRV1::{state}::{response}"


class ManagementClient:
    """Answers OpenVPN's questions through the plugin, and records what it reports."""

    def __init__(
        self,
        socket_path: str,
        *,
        on_password: PasswordHandler,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        self.socket_path = socket_path
        self._on_password = on_password
        self._log = logger or (lambda _message: None)
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._pump: asyncio.Task[None] | None = None
        self.state = "CONNECTING"
        self.fatal: str | None = None
        self.auth_failed = False
        # The verification failure exactly as it arrived. A dynamic challenge is
        # carried inside it, so it is kept unredacted — and it never leaves the
        # container: only the plugin reads it, and only to build a challenge.
        self.auth_failure: str | None = None
        self.released = False

    @property
    def connected(self) -> bool:
        return self.state == "CONNECTED"

    async def start(
        self,
        deadline: float = CONNECT_TIMEOUT,
        *,
        client_version: int | None = None,
    ) -> None:
        """Attach once the client is listening, which is not immediate.

        `client_version` declares the management protocol version this client
        speaks; `MULTILINE_PASSWORD_VERSION` enables `answer_multiline`.
        """
        loop = asyncio.get_running_loop()
        limit = loop.time() + deadline
        last: OSError | None = None
        while loop.time() < limit:
            try:
                self._reader, self._writer = await asyncio.open_unix_connection(
                    self.socket_path
                )
                break
            except OSError as error:
                last = error
                await asyncio.sleep(READY_POLL_INTERVAL)
        else:
            raise ManagementError(
                f"the tunnel client never opened its management interface: {last}"
            )
        self._pump = asyncio.create_task(self._read_loop())
        if client_version is not None:
            await self.send(f"version {int(client_version)}")
        # State notifications are opt-in, and they are the reason this exists.
        await self.send("state on")

    async def send(self, command: str) -> None:
        if self._writer is None:
            raise ManagementError("the management interface is not connected")
        self._writer.write(f"{command}\n".encode("utf-8"))
        await self._writer.drain()

    async def answer(self, realm: str, username: str | None, password: str) -> None:
        """Deliver one credential. Quoted, so no value can end the command early."""
        try:
            # Validate the complete answer before sending even its first command.
            quoted_realm = quote(realm)
            quoted_password = quote(password)
            quoted_username = quote(username) if username is not None else None
            if username is not None:
                await self.send(f"username {quoted_realm} {quoted_username}")
            await self.send(f"password {quoted_realm} {quoted_password}")
        finally:
            del username, password

    async def answer_multiline(
        self, realm: str, username: str | None, password: str
    ) -> None:
        """Deliver a credential too long for one management parameter.

        The username stays on one quoted line. The password goes in the multi-line
        base64 form, which needs no quoting and cannot end the command early. It
        requires `start(client_version=MULTILINE_PASSWORD_VERSION)`.
        """
        try:
            quoted_realm = quote(realm)
            quoted_username = quote(username) if username is not None else None
            encoded = base64.b64encode(password.encode("utf-8")).decode("ascii")
            if quoted_username is not None:
                await self.send(f"username {quoted_realm} {quoted_username}")
            await self.send(f"password {quoted_realm}")
            for offset in range(0, len(encoded), BASE64_LINE_LENGTH):
                await self.send(encoded[offset : offset + BASE64_LINE_LENGTH])
            await self.send("END")
        finally:
            del username, password

    async def release_hold(self) -> None:
        """Let the client start connecting.

        It is started with `management-hold` so that nothing is attempted before the
        driver is ready to answer for it; otherwise the first connection attempt
        races whatever the credential depends on.
        """
        # A release alone leaves the hold flag set across ping-restarts.
        # Disable future holds so native retries keep their own backoff.
        await self.send("hold off")
        await self.send("hold release")
        self.released = True

    async def stop(self) -> None:
        pump, self._pump = self._pump, None
        if pump is not None:
            pump.cancel()
            await asyncio.gather(pump, return_exceptions=True)
        writer, self._writer = self._writer, None
        self._reader = None
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _read_loop(self) -> None:
        reader = self._reader
        if reader is None:
            return
        while True:
            try:
                raw = await reader.readline()
            except ValueError:
                # `readline` reports a line over the stream limit as ValueError
                # and discards it. It is a log line, not state; keep reading.
                continue
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
                return
            if not raw:
                return
            try:
                await self._handle(raw.decode("utf-8", "replace").strip()[:MAX_LINE])
            except asyncio.CancelledError:
                raise
            except Exception as error:  # noqa: BLE001 - keep tracking state
                # A failed answer must not stop `>STATE:` and `>PASSWORD:` from
                # being read; the plugin sees the consequence on its next cycle.
                self._log(f"management notice handling failed: {redact_line(str(error))}")

    async def _handle(self, line: str) -> None:
        if not line:
            return
        if line.startswith(">STATE:"):
            # >STATE:<unix time>,<state>,<description>,<local ip>,<remote ip>,...
            parts = line[len(">STATE:") :].split(",")
            if len(parts) >= 2 and parts[1]:
                self.state = parts[1]
            return
        if line.startswith(">PASSWORD:"):
            notice = line[len(">PASSWORD:") :]
            if notice.startswith("Verification Failed"):
                # The gateway refused this credential. Whether that is a stale token,
                # a wrong password or a challenge it wants answered next is the
                # plugin's to decide; here it is only recorded.
                self.auth_failed = True
                self.auth_failure = notice
                return
            await self._on_password(notice)
            return
        if line.startswith(">FATAL:"):
            self.fatal = redact_line(line[len(">FATAL:") :])
            return
        if line.startswith(">HOLD:") and not self.released:
            # Held on purpose; the driver releases it when it is ready to answer.
            return
        if line.startswith(">LOG:") or line.startswith(">INFO:"):
            return
        if line.startswith("ERROR:"):
            self._log(f"management: {redact_line(line)}")
