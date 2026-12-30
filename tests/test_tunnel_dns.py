# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The tunnel's DNS behind the SOCKS5 endpoint, and the suffixes a gateway announces."""

from __future__ import annotations

import asyncio
import ipaddress
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for source in ("drivers/contract/src", "drivers/agent/src", "drivers/plugins/azure/src"):
    sys.path.insert(0, str(ROOT / source))

from tunnelboard_tunnel_agent import dns_hook, tunnel_dns  # noqa: E402
from tunnelboard_tunnel_agent.offered_routes import (  # noqa: E402
    build_document,
    classify_routes,
)
from tunnelboard_tunnel_agent.socks import Socks5Proxy  # noqa: E402
from tunnelboard_tunnel_contract import (  # noqa: E402
    TUNNEL_DNS_ADDRESS,
    ContractError,
    OfferedRoutesDocument,
    OfferedRoutesState,
    normalize_offered_domain,
)


def reply(query: bytes, *addresses: str, rcode: int = 0) -> bytes:
    # sing-box appends an EDNS record to the questions of a reused connection.
    end = tunnel_dns._question_end(query)
    kind = struct.unpack("!H", query[end - 4 : end - 2])[0]
    records = b""
    count = 0
    for value in addresses:
        address = ipaddress.ip_address(value)
        if kind != (tunnel_dns.TYPE_A if address.version == 4 else tunnel_dns.TYPE_AAAA):
            continue
        count += 1
        records += (
            b"\xc0\x0c"
            + struct.pack("!HHIH", kind, 1, 60, len(address.packed))
            + address.packed
        )
    return (
        query[:2]
        + struct.pack("!HHHHH", 0x8180 | rcode, 1, count, 0, 0)
        + query[12:end]
        + records
    )


def asked_name(query: bytes) -> str:
    labels, offset = [], 12
    while query[offset]:
        labels.append(query[offset + 1 : offset + 1 + query[offset]].decode())
        offset += 1 + query[offset]
    return ".".join(labels)


class FakeResolvers:
    """Resolvers by address: a zone, an answer for every other name, or silence."""

    def __init__(self, zones, everything=None, silent=(), refusing=()):
        self.zones = zones
        self.everything = everything or {}
        self.silent = set(silent)
        self.refusing = set(refusing)
        self.asked: list[tuple[str, str]] = []

    async def __call__(self, server: str, query: bytes, timeout: float) -> bytes:
        name = asked_name(query)
        self.asked.append((server, name))
        if server in self.silent:
            await asyncio.sleep(timeout)
            raise TimeoutError
        if server in self.refusing:
            return reply(query, rcode=5)
        address = self.zones.get(server, {}).get(name, self.everything.get(server))
        return reply(query, address) if address else reply(query, rcode=3)


class TunnelResolverTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.resolv_conf = Path(temporary.name) / "resolv.conf"
        self.resolv_conf.write_text("nameserver 10.20.0.10\n", encoding="utf-8")

    def resolver(self, exchange, **options):
        return tunnel_dns.TunnelResolver(
            resolv_conf=self.resolv_conf, exchange=exchange, **options
        )

    def ask(self, exchange, name="intranet.corp.example.com", kind=tunnel_dns.TYPE_A):
        return asyncio.run(
            self.resolver(exchange).resolve(tunnel_dns.build_query(name, kind))
        )

    def test_only_the_tunnel_resolvers_are_used(self):
        self.resolv_conf.write_text(
            "nameserver 10.20.0.10\nnameserver 127.0.0.11\nnameserver 10.89.0.1\n"
            "nameserver 10.20.0.10\nnameserver bad\nsearch corp.example.com\n",
            encoding="utf-8",
        )
        self.assertEqual(
            tunnel_dns.tunnel_nameservers("10.89.0.1", self.resolv_conf), ("10.20.0.10",)
        )

    def test_the_runtime_resolver_alone_means_no_tunnel_dns(self):
        self.resolv_conf.write_text(dns_hook.DEFAULT_RESOLV_CONF, encoding="utf-8")
        self.assertEqual(tunnel_dns.tunnel_nameservers(resolv_conf=self.resolv_conf), ())

    def test_an_internal_name_is_answered(self):
        exchange = FakeResolvers({"10.20.0.10": {"intranet.corp.example.com": "10.20.0.5"}})
        answer = self.ask(exchange)
        self.assertEqual(tunnel_dns.answer_addresses(answer), {"10.20.0.5"})

    def test_an_address_invented_for_every_name_is_no_such_name(self):
        exchange = FakeResolvers(
            {"10.20.0.10": {"intranet.corp.example.com": "10.20.0.5"}},
            everything={"10.20.0.10": "10.20.0.99"},
        )
        invented = self.ask(exchange, "missing.example.net")
        self.assertEqual(tunnel_dns.response_code(invented), tunnel_dns.RCODE_NXDOMAIN)
        self.assertEqual(tunnel_dns.answer_addresses(invented), frozenset())
        # A name the same resolver really knows is still answered.
        self.assertEqual(tunnel_dns.answer_addresses(self.ask(exchange)), {"10.20.0.5"})

    def test_the_invented_answer_check_is_not_repeated_for_every_query(self):
        exchange = FakeResolvers({"10.20.0.10": {"intranet.corp.example.com": "10.20.0.5"}})
        resolver = self.resolver(exchange)

        async def ask_three_times():
            for _attempt in range(3):
                await resolver.resolve(
                    tunnel_dns.build_query("intranet.corp.example.com", tunnel_dns.TYPE_A)
                )

        asyncio.run(ask_three_times())
        random_names = [name for _server, name in exchange.asked if name.endswith(".com")
                        and not name.endswith("example.com")]
        self.assertEqual(len(random_names), 2)

    def test_a_refusing_server_does_not_end_the_search(self):
        self.resolv_conf.write_text(
            "nameserver 10.20.0.10\nnameserver 10.20.0.11\n", encoding="utf-8"
        )
        exchange = FakeResolvers(
            {"10.20.0.11": {"intranet.corp.example.com": "10.20.0.5"}},
            refusing={"10.20.0.10"},
        )
        self.assertEqual(tunnel_dns.answer_addresses(self.ask(exchange)), {"10.20.0.5"})

    def test_silent_resolvers_are_a_failure_and_never_a_missing_name(self):
        original = tunnel_dns.EXCHANGE_TIMEOUT
        tunnel_dns.EXCHANGE_TIMEOUT = 0.05
        self.addCleanup(setattr, tunnel_dns, "EXCHANGE_TIMEOUT", original)
        answer = self.ask(FakeResolvers({}, silent={"10.20.0.10"}))
        self.assertEqual(tunnel_dns.response_code(answer), tunnel_dns.RCODE_SERVFAIL)

    def test_a_malformed_answer_is_a_failure(self):
        async def exchange(_server, query, _timeout):
            return reply(query, "10.20.0.5")[:-2]

        self.assertEqual(
            tunnel_dns.response_code(self.ask(exchange)), tunnel_dns.RCODE_SERVFAIL
        )

    def test_a_response_must_answer_the_same_question(self):
        query = tunnel_dns.build_query("intranet.corp.example.com", tunnel_dns.TYPE_A)
        other = tunnel_dns.build_query("other.corp.example.com", tunnel_dns.TYPE_A)
        self.assertTrue(tunnel_dns.answers_query(query, reply(query, "10.20.0.5")))
        self.assertFalse(
            tunnel_dns.answers_query(query, query[:2] + reply(other, "10.20.0.5")[2:])
        )
        self.assertFalse(tunnel_dns.answers_query(query, query))


class SocksTunnelDnsTests(unittest.TestCase):
    def request(self, resolver):
        """One CONNECT to the reserved address; the reply code and the DNS answer."""

        async def run():
            proxy = Socks5Proxy(port=0, host="127.0.0.1", tunnel_dns=resolver)
            await proxy.start()
            port = proxy._server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                writer.write(
                    b"\x05\x01\x00\x05\x01\x00\x01"
                    + ipaddress.ip_address(TUNNEL_DNS_ADDRESS).packed
                    + struct.pack("!H", 53)
                )
                await reader.readexactly(2)
                code = (await reader.readexactly(10))[1]
                if code:
                    return code, None
                query = tunnel_dns.build_query("intranet.corp.example.com", 1)
                writer.write(struct.pack("!H", len(query)) + query)
                length = struct.unpack("!H", await reader.readexactly(2))[0]
                return code, await reader.readexactly(length)
            finally:
                writer.close()
                await proxy.stop()

        return asyncio.run(run())

    def test_the_reserved_address_answers_dns_inside_the_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "resolv.conf"
            path.write_text("nameserver 10.20.0.10\n", encoding="utf-8")
            code, answer = self.request(
                tunnel_dns.TunnelResolver(
                    resolv_conf=path,
                    exchange=FakeResolvers(
                        {"10.20.0.10": {"intranet.corp.example.com": "10.20.0.5"}}
                    ),
                )
            )
        self.assertEqual(code, 0)
        self.assertEqual(tunnel_dns.answer_addresses(answer), {"10.20.0.5"})

    def test_a_tunnel_without_dns_refuses_at_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "resolv.conf"
            path.write_text(dns_hook.DEFAULT_RESOLV_CONF, encoding="utf-8")
            code, _answer = self.request(tunnel_dns.TunnelResolver(resolv_conf=path))
        self.assertEqual(code, 5)


class OfferedDomainTests(unittest.TestCase):
    def test_every_spelling_of_a_suffix_is_normalized(self):
        for value in ("Corp.Example.com", ".corp.example.com", "*.corp.example.com",
                      "~corp.example.com", "corp.example.com."):
            with self.subTest(value=value):
                self.assertEqual(normalize_offered_domain(value), "corp.example.com")

    def test_a_suffix_that_names_no_organization_is_refused(self):
        for value in ("", "com", "com.br", "co.uk", "local", ".", "~.", "10.0.0.1",
                      "10.in-addr.arpa", "a..example.com", "-a.example.com", None, 5):
            with self.subTest(value=value):
                self.assertIsNone(normalize_offered_domain(value))

    def test_openvpn_options_are_collected(self):
        self.assertEqual(
            dns_hook.pushed_domains(
                {
                    "foreign_option_1": "dhcp-option DNS 10.20.0.10",
                    "foreign_option_2": "dhcp-option DOMAIN corp.example.com",
                    "foreign_option_3": "dhcp-option DOMAIN-SEARCH lab.example.net",
                    "foreign_option_4": "dhcp-option DOMAIN com",
                    "dns_search_domain_1": "dev.example.org",
                    "dns_server_1_resolve_domain_2": "db.example.org",
                    "dns_server_1_address_1": "10.20.0.10",
                }
            ),
            ("corp.example.com", "db.example.org", "dev.example.org", "lab.example.net"),
        )

    def test_the_hook_file_and_a_vendor_search_line_are_both_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tunnel-domains"
            resolv_conf = Path(directory) / "resolv.conf"
            resolv_conf.write_text(
                "nameserver 10.20.0.10\nsearch lab.example.net corp.example.com\n",
                encoding="utf-8",
            )
            dns_hook.record_domains(("corp.example.com",), path=path)
            self.assertEqual(
                dns_hook.tunnel_domains(resolv_conf=resolv_conf, path=path),
                ("corp.example.com", "lab.example.net"),
            )
            dns_hook.reset_resolver(
                resolv_conf=resolv_conf, backup=Path(directory) / "backup", domains=path
            )
            self.assertEqual(
                dns_hook.tunnel_domains(resolv_conf=resolv_conf, path=path), ()
            )

    def test_domains_travel_in_the_document_and_change_its_fingerprint(self):
        routes = [ipaddress.ip_network("10.20.0.0/16")]
        plain = build_document(OfferedRoutesState.READY, classify_routes(routes))
        self.assertNotIn("domains", plain.to_dict())
        offered = build_document(
            OfferedRoutesState.READY, classify_routes(routes, domains=["corp.example.com"])
        )
        self.assertNotEqual(plain.sha256, offered.sha256)
        document = offered.to_dict()
        self.assertEqual(document["domains"], ["corp.example.com"])
        self.assertEqual(OfferedRoutesDocument.from_dict(document), offered)
        for invalid in (["Corp.example.com"], ["com.br"], ["b.example.com", "a.example.com"]):
            with self.subTest(invalid=invalid), self.assertRaises(ContractError):
                OfferedRoutesDocument.from_dict({**document, "domains": invalid})

    def test_the_azure_profile_suffixes_reach_the_hook(self):
        from tunnelboard_tunnel_azure import profile

        raw = (
            "<fqdn>gateway.example.com</fqdn><serversecret>" + "ab" * 256
            + "</serversecret><tenant>https://login.example.com/t</tenant>"
            "<audience>app</audience><dnsserver>10.20.0.10</dnsserver>"
            "<dnssuffix>.corp.example.com</dnssuffix><dnssuffix>com</dnssuffix>"
        )
        self.assertEqual(profile.parse(raw).dns_suffixes, ("corp.example.com",))


if __name__ == "__main__":
    unittest.main()
