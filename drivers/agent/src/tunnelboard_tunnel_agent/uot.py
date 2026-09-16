# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""SagerNet UDP-over-TCP v2 behind the agent's existing SOCKS5 listener.

No UDP port is published. Every connected datagram socket belongs to the TCP
session and closes with it, including when the agent withdraws the endpoint.
Protocol: https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct


MAGIC_ADDRESS = "sp.v2.udp-over-tcp.arpa"
MAX_DESTINATIONS = 64
MAX_DATAGRAM = 65507
NEGOTIATION_TIMEOUT = 15.0
CONNECT_TIMEOUT = 20.0
IDLE_TIMEOUT = 300.0


async def read_destination(reader: asyncio.StreamReader, *, socks: bool = False) -> tuple[str, int]:
    kind = (await reader.readexactly(1))[0]
    ipv4, ipv6, domain = (1, 4, 3) if socks else (0, 1, 2)
    if kind == ipv4:
        host = str(ipaddress.IPv4Address(await reader.readexactly(4)))
    elif kind == ipv6:
        host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
    elif kind == domain:
        length = (await reader.readexactly(1))[0]
        if not length:
            raise ValueError("empty UoT destination")
        host = (await reader.readexactly(length)).decode("idna")
    else:
        raise ValueError("invalid UoT address type")
    return host, struct.unpack("!H", await reader.readexactly(2))[0]


def encode_destination(host: str, port: int) -> bytes:
    address = ipaddress.ip_address(host)
    return bytes([0 if address.version == 4 else 1]) + address.packed + struct.pack("!H", port)


async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    loop = asyncio.get_running_loop()

    async def request() -> tuple[bool, tuple[str, int]]:
        flag = (await reader.readexactly(1))[0]
        if flag not in (0, 1):
            raise ValueError("invalid UoT connect flag")
        return bool(flag), await read_destination(reader, socks=True)

    connected, destination = await asyncio.wait_for(request(), NEGOTIATION_TIMEOUT)
    sockets: dict[tuple[str, int], socket.socket] = {}
    receivers: list[asyncio.Task[None]] = []
    failure: asyncio.Future[None] = loop.create_future()
    last_activity = loop.time()

    async def receive(datagram: socket.socket) -> None:
        nonlocal last_activity
        try:
            peer = datagram.getpeername()
            header = b"" if connected else encode_destination(peer[0], peer[1])
            while True:
                data = await loop.sock_recv(datagram, MAX_DATAGRAM)
                last_activity = loop.time()
                writer.write(header + struct.pack("!H", len(data)) + data)
                await writer.drain()
        except OSError as error:
            if not failure.done():
                failure.set_exception(error)

    async def open_destination(target: tuple[str, int]) -> socket.socket:
        host, port = target
        if not port:
            raise ValueError("invalid UoT destination port")
        addresses = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        family, kind, protocol, _, address = addresses[0]
        datagram = socket.socket(family, kind, protocol)
        try:
            datagram.setblocking(False)
            await loop.sock_connect(datagram, address)
        except BaseException:
            datagram.close()
            raise
        return datagram

    async def send() -> None:
        nonlocal last_activity
        while True:
            target = destination if connected else await read_destination(reader)
            length = struct.unpack("!H", await reader.readexactly(2))[0]
            if length > MAX_DATAGRAM:
                raise ValueError("UoT datagram exceeds the supported size")
            data = await reader.readexactly(length)
            datagram = sockets.get(target)
            if datagram is None:
                if len(sockets) >= MAX_DESTINATIONS:
                    raise ValueError("too many destinations in one UoT session")
                datagram = await asyncio.wait_for(open_destination(target), CONNECT_TIMEOUT)
                sockets[target] = datagram
                receivers.append(asyncio.create_task(receive(datagram)))
            # Connected sockets accept replies only from the requested peer.
            await loop.sock_sendall(datagram, data)
            last_activity = loop.time()

    async def expire_idle() -> None:
        while True:
            remaining = IDLE_TIMEOUT - (loop.time() - last_activity)
            if remaining <= 0:
                return
            await asyncio.sleep(remaining)

    sender = asyncio.create_task(send())
    expiry = asyncio.create_task(expire_idle())
    try:
        done, _ = await asyncio.wait((sender, expiry, failure), return_when=asyncio.FIRST_COMPLETED)
        for completed in done:
            completed.result()
    finally:
        tasks = [sender, expiry, *receivers, failure]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for datagram in sockets.values():
            datagram.close()
