# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The in-container control plane: one root-owned Unix socket, never published.

`status`, `health`, and the authentication subcommands are separate processes that
the host starts with `exec`. They reach the long-lived `serve` process through this
socket. It is a socket rather than a port because nothing outside the container may
speak to it, and it is a typed request/response protocol rather than log parsing
because logs are diagnostics, not a control protocol.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
from pathlib import Path
from typing import Any, Awaitable, Callable

from tunnelboard_tunnel_contract import CONTROL_SOCKET

from .redact import redact_line


MAX_REQUEST_BYTES = 64 * 1024
REQUEST_TIMEOUT = 30.0
CONNECT_TIMEOUT = 5.0
SOCKET_MODE = 0o600

Handler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


class ControlError(RuntimeError):
    """The control socket was unreachable or answered with a protocol error."""


def _encode(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


class ControlServer:
    """Serves one bounded JSON request per connection."""

    def __init__(
        self, handler: Handler, *, path: str = CONTROL_SOCKET
    ) -> None:
        self.path = Path(path)
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        # A stale socket from a killed predecessor would otherwise make bind fail.
        self.path.unlink(missing_ok=True)
        self._server = await asyncio.start_unix_server(self._serve, str(self.path))
        os.chmod(self.path, SOCKET_MODE)

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
            # Shutdown can be initiated by the request currently being served.
            # Waiting here for every server connection to close would then wait for
            # this handler, while the handler cannot finish until stop returns.
            # Closing immediately rejects new clients; the active response is still
            # written before its stream is closed by ``_serve``.
        self.path.unlink(missing_ok=True)

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw = await asyncio.wait_for(
                reader.readline(), REQUEST_TIMEOUT
            )
            if len(raw) > MAX_REQUEST_BYTES:
                response = {"ok": False, "error": "request is too large"}
            elif not raw.strip():
                response = {"ok": False, "error": "empty request"}
            else:
                try:
                    request = json.loads(raw)
                except json.JSONDecodeError:
                    response = {"ok": False, "error": "request is not valid JSON"}
                else:
                    if not isinstance(request, dict):
                        response = {"ok": False, "error": "request must be an object"}
                    else:
                        response = await self._handler(request)
        except asyncio.TimeoutError:
            response = {"ok": False, "error": "request timed out"}
        except Exception as error:  # noqa: BLE001 - the socket must never take the agent down
            response = {"ok": False, "error": redact_line(str(error)) or "internal error"}
        try:
            writer.write(_encode(response))
            await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def request(
    payload: dict[str, Any],
    *,
    path: str = CONTROL_SOCKET,
    timeout: float = REQUEST_TIMEOUT,
) -> dict[str, Any]:
    """Send one request from a short-lived subcommand process.

    Synchronous on purpose: the callers are `status`, `health`, and `auth-submit`,
    each of which does exactly this and then exits.
    """
    encoded = _encode(payload)
    if len(encoded) > MAX_REQUEST_BYTES:
        raise ControlError("request is too large")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(CONNECT_TIMEOUT)
            stream.connect(path)
            stream.settimeout(timeout)
            stream.sendall(encoded)
            stream.shutdown(socket.SHUT_WR)
            chunks = bytearray()
            while len(chunks) <= MAX_REQUEST_BYTES:
                chunk = stream.recv(4096)
                if not chunk:
                    break
                chunks.extend(chunk)
    except FileNotFoundError as error:
        raise ControlError("the driver is not running in this container") from error
    except OSError as error:
        raise ControlError(f"control socket error: {error}") from error
    if not chunks:
        raise ControlError("the driver closed the control connection without answering")
    try:
        response = json.loads(bytes(chunks))
    except json.JSONDecodeError as error:
        raise ControlError("the driver returned an invalid control response") from error
    if not isinstance(response, dict):
        raise ControlError("the driver returned an invalid control response")
    return response
