# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""DNS answered with the resolvers the tunnel supplied, behind the SOCKS5 endpoint.

The host asks at one fixed address, `TUNNEL_DNS_ADDRESS`, and never learns or stores
the tunnel's own DNS servers, which a gateway may change on every connection. The
host uses the answers to find which VPN knows a name public DNS does not, so an
answer must mean that the name exists:

- only the resolvers of the tunnel are asked, never the container runtime's, whose
  queries come back to the host and would loop;
- a resolver that invents an address for every name is detected with random names,
  and its invented answers are turned back into "no such name".

Query names are never logged: they are customer topology.
"""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
import struct
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

from .dns_hook import EMBEDDED_RESOLVER, RESOLV_CONF


DNS_PORT = 53
HEADER_LENGTH = 12
MAX_MESSAGE_LENGTH = 4096
MAX_NAMESERVERS = 3
MAX_RESOLV_CONF_BYTES = 64 * 1024

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1
RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
FLAG_RESPONSE = 0x8000
FLAG_TRUNCATED = 0x0200
FLAG_RECURSION = 0x0100

# The whole exchange stays below the time sing-box waits for this resolver. A second
# server is asked while the first is still thinking, as a stub resolver would.
EXCHANGE_TIMEOUT = 2.5
HEDGE_DELAY = 0.6
SESSION_IDLE_TIMEOUT = 30.0
# How long the verdict about invented answers holds for one set of resolvers.
INVENTED_TTL = 600.0
# A resolver that did not answer the random names in time gave no verdict.
INVENTED_RETRY = 30.0

Exchange = Callable[[str, bytes, float], Awaitable[bytes]]


class DnsMessageError(ValueError):
    """A DNS message was malformed."""


def tunnel_nameservers(
    runtime_resolver: str = EMBEDDED_RESOLVER, resolv_conf: Path = RESOLV_CONF
) -> tuple[str, ...]:
    """The nameservers the tunnel installed, in order, without the runtime's own."""
    try:
        with resolv_conf.open("rb") as stream:
            text = stream.read(MAX_RESOLV_CONF_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return ()
    found: list[str] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != "nameserver":
            continue
        try:
            address = ipaddress.ip_address(fields[1])
        except ValueError:
            continue
        if address.is_loopback or address.is_unspecified or str(address) == runtime_resolver:
            continue
        if str(address) not in found:
            found.append(str(address))
    return tuple(found[:MAX_NAMESERVERS])


# --------------------------------------------------------------------- messages


def _skip_name(message: bytes, offset: int) -> int:
    while True:
        if offset >= len(message):
            raise DnsMessageError("truncated name")
        length = message[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length & 0xC0:
            raise DnsMessageError("unsupported label")
        offset += 1 + length


def _question_end(message: bytes) -> int:
    if len(message) < HEADER_LENGTH or struct.unpack("!H", message[4:6])[0] != 1:
        raise DnsMessageError("exactly one question is expected")
    end = _skip_name(message, HEADER_LENGTH) + 4
    if end > len(message):
        raise DnsMessageError("truncated question")
    return end


def build_query(name: str, query_type: int) -> bytes:
    labels = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".")
    )
    header = struct.pack("!HHHHHH", secrets.randbits(16), FLAG_RECURSION, 1, 0, 0, 0)
    return header + labels + b"\x00" + struct.pack("!HH", query_type, CLASS_IN)


def build_reply(query: bytes, rcode: int) -> bytes:
    """An answer without records to `query`."""
    end = _question_end(query)
    flags = struct.unpack("!H", query[2:4])[0]
    flags = FLAG_RESPONSE | (flags & 0x7900) | 0x0080 | rcode
    return query[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + query[HEADER_LENGTH:end]


def response_code(message: bytes) -> int:
    return message[3] & 0x0F


def answers_query(query: bytes, message: bytes) -> bool:
    """Whether `message` is a response to exactly this query."""
    if len(message) < HEADER_LENGTH or message[:2] != query[:2] or not message[2] & 0x80:
        return False
    try:
        asked = query[HEADER_LENGTH : _question_end(query)]
        repeated = message[HEADER_LENGTH : _question_end(message)]
    except DnsMessageError:
        return False
    # Letter case may legitimately differ; the type and class do not.
    return asked.lower() == repeated.lower()


def answer_addresses(message: bytes) -> frozenset[str]:
    """Every A and AAAA address in the answer section."""
    offset = _question_end(message)
    found: set[str] = set()
    for _record in range(struct.unpack("!H", message[6:8])[0]):
        offset = _skip_name(message, offset)
        if offset + 10 > len(message):
            raise DnsMessageError("truncated record")
        kind, _class, _ttl, length = struct.unpack("!HHIH", message[offset : offset + 10])
        offset += 10
        data = message[offset : offset + length]
        if len(data) != length:
            raise DnsMessageError("truncated record data")
        offset += length
        if (kind == TYPE_A and length == 4) or (kind == TYPE_AAAA and length == 16):
            found.add(str(ipaddress.ip_address(data)))
    return frozenset(found)


# --------------------------------------------------------------------- exchange


class _Datagram(asyncio.DatagramProtocol):
    def __init__(self, query: bytes, answer: asyncio.Future[bytes]) -> None:
        self._query = query
        self._answer = answer

    def datagram_received(self, data: bytes, _address) -> None:
        if not self._answer.done() and answers_query(self._query, data):
            self._answer.set_result(data)

    def error_received(self, error: Exception) -> None:
        if not self._answer.done():
            self._answer.set_exception(error)


async def _exchange_tcp(server: str, query: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(server, DNS_PORT)
    try:
        writer.write(struct.pack("!H", len(query)) + query)
        await writer.drain()
        length = struct.unpack("!H", await reader.readexactly(2))[0]
        message = await reader.readexactly(length)
    finally:
        writer.close()
    if not answers_query(query, message):
        raise DnsMessageError("the resolver answered another question")
    return message


async def exchange(server: str, query: bytes, timeout: float) -> bytes:
    """Ask one resolver over UDP, and over TCP when the answer was truncated."""
    async with asyncio.timeout(timeout):
        loop = asyncio.get_running_loop()
        answer: asyncio.Future[bytes] = loop.create_future()
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: _Datagram(query, answer), remote_addr=(server, DNS_PORT)
        )
        try:
            transport.sendto(query)
            message = await answer
        finally:
            transport.close()
        if struct.unpack("!H", message[2:4])[0] & FLAG_TRUNCATED:
            message = await _exchange_tcp(server, query)
        return message


class TunnelResolver:
    """Answers the host's DNS queries with the tunnel's resolvers."""

    def __init__(
        self,
        *,
        runtime_resolver: str = EMBEDDED_RESOLVER,
        resolv_conf: Path = RESOLV_CONF,
        exchange: Exchange = exchange,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._runtime_resolver = runtime_resolver
        self._resolv_conf = resolv_conf
        self._exchange = exchange
        self._clock = clock
        self._invented: frozenset[str] = frozenset()
        self._invented_for: tuple[str, ...] = ()
        self._invented_until = 0.0
        self._invented_lock = asyncio.Lock()

    def nameservers(self) -> tuple[str, ...]:
        return tunnel_nameservers(self._runtime_resolver, self._resolv_conf)

    async def _ask(self, servers: tuple[str, ...], query: bytes) -> bytes:
        """The first conclusive answer; a slow server does not hold the next one."""
        deadline = self._clock() + EXCHANGE_TIMEOUT
        waiting = list(servers)
        pending: set[asyncio.Task[bytes]] = set()
        fallback: bytes | None = None
        try:
            while waiting or pending:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    break
                if waiting:
                    pending.add(
                        asyncio.create_task(
                            self._exchange(waiting.pop(0), query, remaining)
                        )
                    )
                done, pending = await asyncio.wait(
                    pending,
                    timeout=min(HEDGE_DELAY, remaining) if waiting else remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in done:
                    if task.exception() is not None:
                        continue
                    message = task.result()
                    if response_code(message) in {RCODE_NOERROR, RCODE_NXDOMAIN}:
                        return message
                    fallback = message
        finally:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        if fallback is None:
            raise TimeoutError("no tunnel resolver answered")
        return fallback

    async def _invented_addresses(self, servers: tuple[str, ...]) -> frozenset[str]:
        """Addresses these resolvers return for names that cannot exist."""
        async with self._invented_lock:
            now = self._clock()
            if servers == self._invented_for and now < self._invented_until:
                return self._invented
            name = f"{secrets.token_hex(8)}.{secrets.token_hex(8)}.com"
            answers = await asyncio.gather(
                *(
                    self._ask((server,), build_query(name, kind))
                    for server in servers
                    for kind in (TYPE_A, TYPE_AAAA)
                ),
                return_exceptions=True,
            )
            invented: set[str] = set()
            for answer in answers:
                if isinstance(answer, bytes):
                    try:
                        invented |= answer_addresses(answer)
                    except DnsMessageError:
                        continue
            conclusive = any(isinstance(answer, bytes) for answer in answers)
            self._invented = frozenset(invented)
            self._invented_for = servers
            self._invented_until = self._clock() + (
                INVENTED_TTL if conclusive else INVENTED_RETRY
            )
            return self._invented

    async def resolve(self, query: bytes) -> bytes:
        """One answer to one query; a failure is an explicit SERVFAIL."""
        servers = self.nameservers()
        if not servers:
            return build_reply(query, RCODE_SERVFAIL)
        try:
            message, invented = await asyncio.gather(
                self._ask(servers, query), self._invented_addresses(servers)
            )
            addresses = answer_addresses(message)
        except (OSError, TimeoutError, DnsMessageError, asyncio.IncompleteReadError):
            return build_reply(query, RCODE_SERVFAIL)
        if addresses and addresses <= invented:
            return build_reply(query, RCODE_NXDOMAIN)
        return message

    async def serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """DNS over TCP: length-prefixed queries, answered in order."""
        while True:
            try:
                async with asyncio.timeout(SESSION_IDLE_TIMEOUT):
                    length = struct.unpack("!H", await reader.readexactly(2))[0]
                    if not HEADER_LENGTH < length <= MAX_MESSAGE_LENGTH:
                        return
                    query = await reader.readexactly(length)
            except (TimeoutError, asyncio.IncompleteReadError):
                return
            try:
                _question_end(query)
            except DnsMessageError:
                return
            answer = await self.resolve(query)
            writer.write(struct.pack("!H", len(answer)) + answer)
            await writer.drain()
