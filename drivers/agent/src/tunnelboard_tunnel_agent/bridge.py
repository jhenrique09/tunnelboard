# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""A loopback bridge for vendor clients that bind their own callback to 127.0.0.1.

Some clients run a short-lived HTTP listener for an interactive sign-in and bind it
to loopback with no way to change the address. A published container port lands on
the container's `eth0`, not on its loopback, so the operator's browser redirect
would never reach such a listener.

This forwards `eth0:<port>` to `127.0.0.1:<port>` for exactly as long as the
sign-in needs it. It binds the container's own address rather than `0.0.0.0`, so it
cannot collide with the vendor's loopback bind, and the firewall's inbound rule is
what decides that the port may be reached at all.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Callable

from .redact import redact_line
from .streams import abort_connection, abort_server_clients, cancel_sessions


RELAY_CHUNK = 32 * 1024
CONNECT_TIMEOUT = 10.0
CONNECT_RETRY_INTERVAL = 0.05
STOP_TIMEOUT = 2.0
MAX_TRANSFORM_RESPONSE = 256 * 1024
ResponseTransform = Callable[[bytes], bytes]


class BridgeError(RuntimeError):
    """The bridge could not bind the container-facing address."""


def container_address() -> str:
    """The container's own routable address, never `0.0.0.0`.

    Binding the wildcard would take the port on loopback too and shadow the vendor
    listener this exists to reach.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            # No packet is sent; this only asks the kernel which source address it
            # would choose, which is the container's bridge address.
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError as error:  # pragma: no cover - a container always has one
            raise BridgeError(f"could not determine the container address: {error}") from error


class LoopbackBridge:
    """Forwards one inbound port to the same port on loopback."""

    def __init__(
        self,
        port: int,
        *,
        address: str | None = None,
        logger: Callable[[str], None] | None = None,
        response_transform: ResponseTransform | None = None,
    ) -> None:
        self.port = port
        self._address = address
        self._log = logger or (lambda _message: None)
        self._response_transform = response_transform
        self._server: asyncio.AbstractServer | None = None
        self._sessions: set[asyncio.Task[None]] = set()
        self._relayed = False
        self._generation = 0

    @property
    def listening(self) -> bool:
        return self._server is not None and self._server.is_serving()

    async def start(self) -> None:
        if self._server is not None:
            return
        address = self._address or container_address()
        self._generation += 1
        generation = self._generation

        async def forward(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            await self._forward(reader, writer, generation)

        try:
            self._server = await asyncio.start_server(
                forward, address, self.port, reuse_address=True
            )
        except OSError as error:
            raise BridgeError(
                f"could not bridge {address}:{self.port} to loopback: {error}"
            ) from error
        self._log(f"sign-in callback bridged from {address}:{self.port} to loopback")

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        # As in the SOCKS5 endpoint: a connection accepted just before this point
        # is dropped by its handler, and no wait here depends on a client.
        self._generation += 1
        server.close()
        abort_server_clients(server)
        await cancel_sessions(self._sessions)
        try:
            await asyncio.wait_for(server.wait_closed(), STOP_TIMEOUT)
        except asyncio.TimeoutError:
            await cancel_sessions(self._sessions)
        self._log("sign-in callback bridge closed")

    async def _forward(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        generation: int,
    ) -> None:
        if generation != self._generation or self._server is None:
            abort_connection(writer)
            return
        session = asyncio.current_task()
        if session is not None:
            self._sessions.add(session)
        target_writer: asyncio.StreamWriter | None = None
        try:
            target = await self._connect_target()
            if target is None:
                return
            target_reader, target_writer = target
            self._relayed = True
            if self._response_transform is None:
                await asyncio.gather(
                    _pump(reader, target_writer), _pump(target_reader, writer)
                )
            else:
                await self._forward_with_response_transform(
                    reader, writer, target_reader, target_writer
                )
        except asyncio.CancelledError:
            raise
        except (BridgeError, OSError, asyncio.TimeoutError) as error:
            self._log(f"callback bridge session ended: {redact_line(str(error))}")
        finally:
            if session is not None:
                self._sessions.discard(session)
            for stream in (target_writer, writer):
                if stream is None:
                    continue
                stream.close()
                try:
                    await stream.wait_closed()
                except OSError:
                    pass

    async def _connect_target(
        self,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        """Wait for a late vendor listener and ignore one-shot browser extras.

        The bridge has to bind before the vendor starts so its firewall hole exists
        from the first packet. The vendor listener can therefore appear a moment
        later. Conversely, SAML listeners commonly accept exactly one callback and
        close while the browser is still requesting an icon or another auxiliary
        resource. Retry the former; silently drop the latter after one relay worked.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + CONNECT_TIMEOUT
        last_error: OSError | asyncio.TimeoutError | None = None
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                if last_error is not None:
                    raise last_error
                raise asyncio.TimeoutError
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", self.port), remaining
                )
            except (OSError, asyncio.TimeoutError) as error:
                if self._relayed:
                    return None
                last_error = error
                await asyncio.sleep(min(CONNECT_RETRY_INTERVAL, remaining))

    async def _forward_with_response_transform(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target_reader: asyncio.StreamReader,
        target_writer: asyncio.StreamWriter,
    ) -> None:
        """Relay the request, then replace only a recognized vendor response."""
        request = asyncio.create_task(_pump(reader, target_writer))
        response = bytearray()
        try:
            while chunk := await asyncio.wait_for(
                target_reader.read(RELAY_CHUNK), CONNECT_TIMEOUT
            ):
                response.extend(chunk)
                if len(response) > MAX_TRANSFORM_RESPONSE:
                    raise BridgeError(
                        "callback response exceeded the safe transform limit"
                    )
        finally:
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)
        transformed = self._response_transform(bytes(response))
        writer.write(transformed)
        await writer.drain()


async def _pump(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
    try:
        while chunk := await source.read(RELAY_CHUNK):
            sink.write(chunk)
            await sink.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if sink.can_write_eof():
                sink.write_eof()
        except OSError:
            pass
