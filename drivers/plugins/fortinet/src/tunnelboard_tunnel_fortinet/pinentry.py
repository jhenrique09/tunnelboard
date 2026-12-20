# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private pinentry bridge used by openfortivpn inside the driver container.

openfortivpn 1.24.2 has no password-on-stdin option. Its supported non-argv
credential interface is pinentry, so this tiny executable speaks the subset of the
Assuan protocol it uses and fetches one secret from the agent's owner-only Unix
socket. It never receives a credential in argv or the environment and never logs.
"""

from __future__ import annotations

import json
import re
import socket
import sys
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import TextIO

from tunnelboard_tunnel_contract import RUNTIME_DIRECTORY


PINENTRY_BINARY = "/usr/local/bin/tunnelboard-fortinet-pinentry"
SECRET_SOCKET = Path(RUNTIME_DIRECTORY) / "fortinet-secrets.sock"
MAX_MESSAGE_BYTES = 4096


class PinentryError(RuntimeError):
    """The private credential broker was unavailable or rejected the request."""


def request_secret(kind: str, *, path: Path = SECRET_SOCKET) -> str:
    request_kind, separator, digest = kind.partition(":")
    payload = {"kind": request_kind}
    if separator:
        payload["digest"] = digest
    request = (json.dumps(payload, separators=(",", ":")) + "\n").encode()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(300)
            connection.connect(str(path))
            connection.sendall(request)
            chunks = bytearray()
            while len(chunks) <= MAX_MESSAGE_BYTES:
                chunk = connection.recv(512)
                if not chunk:
                    break
                chunks.extend(chunk)
                if b"\n" in chunk:
                    break
    except OSError as error:
        raise PinentryError("the protected credential channel is unavailable") from error
    if len(chunks) > MAX_MESSAGE_BYTES:
        raise PinentryError("the protected credential response is too large")
    try:
        response = json.loads(bytes(chunks).split(b"\n", 1)[0])
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PinentryError("the protected credential response is invalid") from error
    secret = response.get("secret") if isinstance(response, dict) else None
    if not isinstance(secret, str) or not secret:
        raise PinentryError("the requested credential is unavailable")
    return secret


def _kind_from_hint(hint: str) -> str | None:
    decoded = urllib.parse.unquote(hint)
    certificate_prefix = "tunnelboard_certificate_"
    if decoded.startswith(certificate_prefix):
        digest = decoded.removeprefix(certificate_prefix).lower()
        return f"certificate:{digest}" if re.fullmatch(r"[0-9a-f]{64}", digest) else None
    if decoded.endswith("_password"):
        return "password"
    if decoded.endswith(("_2fa", "_otp")):
        return "otp"
    return None


def run(
    source: TextIO,
    sink: TextIO,
    *,
    requester: Callable[[str], str] = request_secret,
) -> int:
    """Serve the bounded pinentry exchange openfortivpn 1.24.2 performs."""
    kind: str | None = None

    def answer(value: str) -> None:
        sink.write(value + "\n")
        sink.flush()

    answer("OK TunnelBoard pinentry ready")
    for raw in source:
        if len(raw) > MAX_MESSAGE_BYTES:
            answer("ERR 1 request too large")
            return 1
        command, _, argument = raw.rstrip("\r\n").partition(" ")
        if command == "SETKEYINFO":
            kind = _kind_from_hint(argument)
            answer("OK")
        elif command == "GETPIN":
            if kind is None:
                answer("ERR 1 unsupported credential request")
                return 1
            try:
                secret = requester(kind)
            except PinentryError:
                answer("ERR 1 credential unavailable")
                return 1
            # openfortivpn URI-decodes the D line. An empty safe set ensures control
            # characters can never turn one response into multiple protocol lines.
            answer("D " + urllib.parse.quote(secret, safe=""))
            return 0
        elif command == "BYE":
            answer("OK")
            return 0
        else:
            # SETTITLE, SETDESC and SETPROMPT are informational. No value from them
            # is reflected into logs or the credential request.
            answer("OK")
    return 1


def main() -> int:
    return run(sys.stdin, sys.stdout)


if __name__ == "__main__":  # pragma: no cover - exercised through the entry point
    raise SystemExit(main())
