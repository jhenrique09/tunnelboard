# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Bounded standard-library network primitives shared by CLI and application services."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct

from .errors import TunnelBoardError


MAX_DNS_MESSAGE_BYTES = 65_535
MAX_DNS_RESULTS = 32


def recv_exact(stream: socket.socket, length: int) -> bytes:
    if length < 0 or length > MAX_DNS_MESSAGE_BYTES:
        raise TunnelBoardError("network response length is invalid")
    chunks = bytearray()
    while len(chunks) < length:
        chunk = stream.recv(length - len(chunks))
        if not chunk:
            raise TunnelBoardError("connection closed before the expected response arrived")
        chunks.extend(chunk)
    return bytes(chunks)


def socks5_connect(
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float = 5.0,
    *,
    proxy_host: str = "127.0.0.1",
) -> socket.socket:
    if not 1 <= proxy_port <= 65_535 or not 1 <= target_port <= 65_535:
        raise TunnelBoardError("SOCKS5 port is invalid")
    stream: socket.socket | None = None
    try:
        stream = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
        stream.settimeout(timeout)
        stream.sendall(b"\x05\x01\x00")
        if recv_exact(stream, 2) != b"\x05\x00":
            raise TunnelBoardError("SOCKS5 proxy rejected unauthenticated access")
        try:
            address = ipaddress.ip_address(target_host)
        except ValueError:
            try:
                encoded = target_host.encode("idna")
            except UnicodeError as error:
                raise TunnelBoardError("SOCKS5 target hostname is invalid") from error
            if not encoded or len(encoded) > 255:
                raise TunnelBoardError("SOCKS5 target hostname is invalid")
            destination = b"\x03" + bytes([len(encoded)]) + encoded
        else:
            destination = (b"\x01" if address.version == 4 else b"\x04") + address.packed
        stream.sendall(b"\x05\x01\x00" + destination + struct.pack("!H", target_port))
        header = recv_exact(stream, 4)
        if header[0] != 5 or header[1] != 0:
            raise TunnelBoardError(f"SOCKS5 connection failed with reply code {header[1]}")
        address_type = header[3]
        if address_type == 1:
            recv_exact(stream, 4)
        elif address_type == 4:
            recv_exact(stream, 16)
        elif address_type == 3:
            recv_exact(stream, recv_exact(stream, 1)[0])
        else:
            raise TunnelBoardError(f"SOCKS5 proxy returned invalid address type {address_type}")
        recv_exact(stream, 2)
        return stream
    except Exception:
        if stream is not None:
            stream.close()
        raise


def socks5_reachable(host: str, port: int, timeout: float = 1.0) -> bool:
    """Return whether an endpoint accepts the SOCKS5 unauthenticated greeting."""
    stream: socket.socket | None = None
    try:
        stream = socket.create_connection((host, port), timeout=timeout)
        stream.settimeout(timeout)
        stream.sendall(b"\x05\x01\x00")
        return recv_exact(stream, 2) == b"\x05\x00"
    except (OSError, TunnelBoardError):
        return False
    finally:
        if stream is not None:
            stream.close()


def encode_dns_query(name: str, query_type: int) -> tuple[int, bytes]:
    transaction_id = secrets.randbelow(65_536)
    try:
        labels = name.rstrip(".").encode("idna").split(b".")
    except UnicodeError as error:
        raise TunnelBoardError("DNS name is invalid") from error
    if not labels or any(not label or len(label) > 63 for label in labels):
        raise TunnelBoardError("DNS name is invalid")
    question = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    message = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    message += question + struct.pack("!HH", query_type, 1)
    return transaction_id, message


def decode_dns_name(message: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 20:
        raise TunnelBoardError("DNS compression pointer loop")
    labels: list[str] = []
    original_end: int | None = None
    while True:
        if offset >= len(message):
            raise TunnelBoardError("truncated DNS name")
        length = message[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message):
                raise TunnelBoardError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            if original_end is None:
                original_end = offset + 2
            suffix, _ = decode_dns_name(message, pointer, depth + 1)
            labels.append(suffix)
            offset += 2
            break
        offset += 1
        if offset + length > len(message):
            raise TunnelBoardError("truncated DNS label")
        try:
            # Wire names are ASCII; an internationalized name arrives as punycode.
            labels.append(message[offset : offset + length].decode("ascii"))
        except UnicodeDecodeError as error:
            raise TunnelBoardError("DNS name is invalid") from error
        offset += length
    return ".".join(part for part in labels if part), original_end or offset


def parse_dns_response(message: bytes, expected_id: int) -> tuple[list[str], list[str]]:
    if len(message) < 12 or len(message) > MAX_DNS_MESSAGE_BYTES:
        raise TunnelBoardError("DNS response size is invalid")
    transaction_id, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", message[:12])
    if transaction_id != expected_id:
        raise TunnelBoardError("DNS response transaction ID mismatch")
    response_code = flags & 0xF
    if response_code == 3:
        # NXDOMAIN answers the question: the name does not exist.
        return [], []
    if response_code != 0:
        raise TunnelBoardError(f"DNS server returned response code {response_code}")
    if questions > 8 or answers > 256:
        raise TunnelBoardError("DNS response contains too many records")
    offset = 12
    for _ in range(questions):
        _, offset = decode_dns_name(message, offset)
        if offset + 4 > len(message):
            raise TunnelBoardError("truncated DNS question")
        offset += 4
    addresses: list[str] = []
    aliases: list[str] = []
    for _ in range(answers):
        _, offset = decode_dns_name(message, offset)
        if offset + 10 > len(message):
            raise TunnelBoardError("truncated DNS answer")
        record_type, record_class, _, data_length = struct.unpack("!HHIH", message[offset : offset + 10])
        offset += 10
        data_offset = offset
        if offset + data_length > len(message):
            raise TunnelBoardError("truncated DNS answer data")
        data = message[offset : offset + data_length]
        offset += data_length
        if record_class != 1:
            continue
        if record_type == 1 and len(data) == 4:
            addresses.append(str(ipaddress.IPv4Address(data)))
        elif record_type == 28 and len(data) == 16:
            addresses.append(str(ipaddress.IPv6Address(data)))
        elif record_type == 5:
            alias, _ = decode_dns_name(message, data_offset)
            aliases.append(alias.lower().rstrip("."))
    return (
        list(dict.fromkeys(addresses))[:MAX_DNS_RESULTS],
        list(dict.fromkeys(aliases))[:MAX_DNS_RESULTS],
    )


def dns_query_via_socks_endpoint(
    proxy_port: int,
    dns_server: str,
    hostname: str,
    query_type: int,
    *,
    timeout: float = 5.0,
) -> tuple[list[str], list[str]]:
    transaction_id, query = encode_dns_query(hostname, query_type)
    with socks5_connect(proxy_port, dns_server, 53, timeout=timeout) as stream:
        stream.sendall(struct.pack("!H", len(query)) + query)
        response_length = struct.unpack("!H", recv_exact(stream, 2))[0]
        response = recv_exact(stream, response_length)
    return parse_dns_response(response, transaction_id)
