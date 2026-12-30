# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The SOCKS5 endpoint every driver publishes, owned by the agent itself.

This is the other half of the kill-switch invariant. Closing the listener the
moment tunnel state changes is faster than any reconciliation loop, and unlike the
firewall it also drops connections that were *already* established, which the
firewall alone would leave hanging.

The server is deliberately small and dependency-free: TCP CONNECT with UDP-over-TCP v2, no
authentication, bound inside the container where the policy in `firewall.py`
already decides who may reach it.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
import struct
from typing import Callable

from tunnelboard_tunnel_contract import (
    CONTAINER_SOCKS_PORT,
    TUNNEL_DNS_ADDRESS,
    TUNNEL_DNS_PORT,
)

from .redact import redact_line
from .streams import abort_connection, abort_server_clients, cancel_sessions
from .tunnel_dns import TunnelResolver
from . import uot


SOCKS_VERSION = 5
NO_AUTHENTICATION = 0x00
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REPLY_SUCCEEDED = 0x00
REPLY_GENERAL_FAILURE = 0x01
REPLY_NETWORK_UNREACHABLE = 0x03
REPLY_HOST_UNREACHABLE = 0x04
REPLY_CONNECTION_REFUSED = 0x05
REPLY_TTL_EXPIRED = 0x06
REPLY_COMMAND_NOT_SUPPORTED = 0x07

HANDSHAKE_TIMEOUT = 15.0
CONNECT_TIMEOUT = 20.0
RELAY_CHUNK = 64 * 1024
MAX_DOMAIN_LENGTH = 255
STOP_TIMEOUT = 2.0
# Bounds that keep a misbehaving or abandoned client from exhausting descriptors:
# the agent spawns `nft` every cycle, and a spawn that fails is a kill-switch
# failure. Each session holds two descriptors.
MAX_SESSIONS = 1024
# Once one direction of a relay has ended, the other may stay open only while it
# still carries data.
HALF_CLOSE_IDLE = 300.0


class ProxyError(RuntimeError):
    """The proxy could not be started or bound."""


def _reply(code: int) -> bytes:
    """A minimal, well-formed reply. Clients only need the code and a bind stub."""
    return struct.pack("!BBBB", SOCKS_VERSION, code, 0x00, ATYP_IPV4) + b"\x00" * 6


def _enable_keepalive(writer: asyncio.StreamWriter) -> None:
    """Let the kernel notice a peer that disappeared without closing."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass


def _reply_for(error: OSError) -> int:
    if isinstance(error, ConnectionRefusedError):
        return REPLY_CONNECTION_REFUSED
    if isinstance(error, asyncio.TimeoutError | TimeoutError):
        return REPLY_TTL_EXPIRED
    if isinstance(error, socket.gaierror) or error.errno == errno.EHOSTUNREACH:
        return REPLY_HOST_UNREACHABLE
    if error.errno == errno.ENETUNREACH:
        return REPLY_NETWORK_UNREACHABLE
    return REPLY_GENERAL_FAILURE


class Socks5Proxy:
    """A SOCKS5 CONNECT proxy whose lifetime is tied to tunnel state."""

    def __init__(
        self,
        *,
        port: int = CONTAINER_SOCKS_PORT,
        host: str = "0.0.0.0",
        logger: Callable[[str], None] | None = None,
        tunnel_dns: TunnelResolver | None = None,
    ) -> None:
        self._tunnel_dns = tunnel_dns
        self.port = port
        self.host = host
        self._log = logger or (lambda _message: None)
        self._server: asyncio.AbstractServer | None = None
        self._sessions: set[asyncio.Task[None]] = set()
        self._generation = 0
        self.max_sessions = MAX_SESSIONS

    @property
    def listening(self) -> bool:
        return self._server is not None and self._server.is_serving()

    async def start(self) -> None:
        """Bind and accept. The caller must have installed the policy already."""
        if self._server is not None:
            return
        self._generation += 1
        generation = self._generation

        async def serve(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            await self._serve_client(reader, writer, generation)

        try:
            self._server = await asyncio.start_server(
                serve, self.host, self.port, reuse_address=True
            )
        except OSError as error:
            raise ProxyError(
                f"could not bind the SOCKS5 endpoint on port {self.port}: {error}"
            ) from error
        self._log(f"SOCKS5 endpoint listening on port {self.port}")

    async def stop(self) -> None:
        """Close the listener and every session, including established ones.

        Dropping live connections is the point: a client that already negotiated a
        tunnelled connection must not keep using it after the tunnel is gone.
        """
        server, self._server = self._server, None
        if server is None:
            return
        # A connection accepted just before this point has a handler task that
        # has not run yet, so it is not in `_sessions`. Advancing the generation
        # makes such a handler drop its connection on its first step instead of
        # serving it after the endpoint is closed.
        self._generation += 1
        # Stop accepting, then tear down the live sessions, and only then wait for
        # the listener. From Python 3.12 `wait_closed()` also waits for the handler
        # tasks, so waiting before cancelling them would deadlock against the very
        # relays this method exists to sever.
        server.close()
        abort_server_clients(server)
        await cancel_sessions(self._sessions)
        # Bounded: the kill-switch-lost path calls this from the supervision loop,
        # which must never wait on a client.
        try:
            await asyncio.wait_for(server.wait_closed(), STOP_TIMEOUT)
        except asyncio.TimeoutError:
            await cancel_sessions(self._sessions)
            self._log("SOCKS5 endpoint closed without waiting for every session")
        self._log("SOCKS5 endpoint closed")

    async def _serve_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        generation: int,
    ) -> None:
        if generation != self._generation or self._server is None:
            abort_connection(writer)
            return
        if len(self._sessions) >= self.max_sessions:
            abort_connection(writer)
            self._log("SOCKS5 session refused: the session limit is reached")
            return
        _enable_keepalive(writer)
        session = asyncio.current_task()
        if session is not None:
            self._sessions.add(session)
        try:
            await self._negotiate(reader, writer)
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            self._log("SOCKS5 session timed out during negotiation")
        except asyncio.IncompleteReadError as error:
            # A readiness probe deliberately stops after the method-selection
            # response. EOF at a protocol boundary is therefore a normal session
            # close; partial fields remain useful evidence of a malformed client.
            if error.partial:
                self._log(f"SOCKS5 session ended: {redact_line(str(error))}")
        except (OSError, ValueError) as error:
            self._log(f"SOCKS5 session ended: {redact_line(str(error))}")
        finally:
            if session is not None:
                self._sessions.discard(session)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _negotiate(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # Only the negotiation is bounded. A relayed connection is a tunnelled
        # session that may legitimately stay idle for hours, so wrapping the whole
        # handler in a timeout would silently sever long-lived traffic.
        target = await asyncio.wait_for(
            self._handshake(reader, writer), HANDSHAKE_TIMEOUT
        )
        if target is None:
            return
        host, port = target
        if host == uot.MAGIC_ADDRESS:
            writer.write(_reply(REPLY_SUCCEEDED))
            await writer.drain()
            await uot.relay(reader, writer)
            return
        if (
            self._tunnel_dns is not None
            and host == TUNNEL_DNS_ADDRESS
            and port == TUNNEL_DNS_PORT
        ):
            # A tunnel without resolvers of its own refuses at once, so the host
            # never waits for a VPN that cannot know any name.
            if not self._tunnel_dns.nameservers():
                writer.write(_reply(REPLY_CONNECTION_REFUSED))
                await writer.drain()
                return
            writer.write(_reply(REPLY_SUCCEEDED))
            await writer.drain()
            await self._tunnel_dns.serve(reader, writer)
            return

        try:
            target_reader, target_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), CONNECT_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError) as error:
            writer.write(
                _reply(
                    _reply_for(error)
                    if isinstance(error, OSError)
                    else REPLY_TTL_EXPIRED
                )
            )
            await writer.drain()
            return

        _enable_keepalive(target_writer)
        writer.write(_reply(REPLY_SUCCEEDED))
        await writer.drain()
        try:
            await self._relay(reader, writer, target_reader, target_writer)
        finally:
            target_writer.close()
            try:
                await target_writer.wait_closed()
            except OSError:
                pass

    async def _handshake(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> tuple[str, int] | None:
        """Complete the SOCKS5 greeting and request. `None` means already answered."""
        greeting = await reader.readexactly(2)
        if greeting[0] != SOCKS_VERSION:
            raise ValueError("client is not speaking SOCKS5")
        await reader.readexactly(greeting[1])
        writer.write(bytes([SOCKS_VERSION, NO_AUTHENTICATION]))
        await writer.drain()

        version, command, _, address_type = await reader.readexactly(4)
        if version != SOCKS_VERSION:
            raise ValueError("client is not speaking SOCKS5")
        if command != CMD_CONNECT:
            writer.write(_reply(REPLY_COMMAND_NOT_SUPPORTED))
            await writer.drain()
            return None
        host = await self._read_address(reader, address_type)
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        return host, port

    async def _read_address(
        self, reader: asyncio.StreamReader, address_type: int
    ) -> str:
        if address_type == ATYP_IPV4:
            return str(ipaddress.IPv4Address(await reader.readexactly(4)))
        if address_type == ATYP_IPV6:
            return str(ipaddress.IPv6Address(await reader.readexactly(16)))
        if address_type == ATYP_DOMAIN:
            length = (await reader.readexactly(1))[0]
            if not 1 <= length <= MAX_DOMAIN_LENGTH:
                raise ValueError("invalid SOCKS5 domain length")
            return (await reader.readexactly(length)).decode("idna")
        raise ValueError(f"unsupported SOCKS5 address type {address_type}")

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        target_reader: asyncio.StreamReader,
        target_writer: asyncio.StreamWriter,
    ) -> None:
        loop = asyncio.get_running_loop()
        last_activity = loop.time()

        async def pump(
            source: asyncio.StreamReader, sink: asyncio.StreamWriter
        ) -> None:
            nonlocal last_activity
            try:
                while chunk := await source.read(RELAY_CHUNK):
                    last_activity = loop.time()
                    sink.write(chunk)
                    await sink.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                # Half-close so the peer sees EOF instead of waiting for a timeout.
                try:
                    if sink.can_write_eof():
                        sink.write_eof()
                except OSError:
                    pass

        upstream = asyncio.create_task(pump(client_reader, target_writer))
        downstream = asyncio.create_task(pump(target_reader, client_writer))
        pumps = {upstream, downstream}
        try:
            _, pending = await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            # Half-closed: the remaining direction lives only while it is active.
            while pending:
                _, pending = await asyncio.wait(pending, timeout=HALF_CLOSE_IDLE)
                if pending and loop.time() - last_activity >= HALF_CLOSE_IDLE:
                    break
        finally:
            for task in pumps:
                task.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
