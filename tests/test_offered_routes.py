# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The agent's offered-route reader, against `/proc` fixtures and a fake clock.

The fixtures reproduce the route patterns each pinned client installs. They are
rendered the way the kernel prints them, so the parser is exercised on the real
format rather than on a convenient one. Nothing here touches a routing table.
"""

from __future__ import annotations

import ipaddress
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import tunnelboard  # noqa: F401  installs the contract source path in a bare checkout

AGENT_SOURCE = Path(__file__).resolve().parent.parent / "drivers/agent/src"
if str(AGENT_SOURCE) not in sys.path:
    sys.path.insert(0, str(AGENT_SOURCE))

from tunnelboard_tunnel_agent.offered_routes import (  # noqa: E402
    SETTLING_WINDOW_SECONDS,
    InterfaceAddresses,
    OfferedRouteMonitor,
    build_document,
    classify_routes,
    collapse,
    parse_if_inet6,
    parse_ipv4_routes,
    parse_ipv6_routes,
    read_interface_addresses,
    read_interface_routes,
)
from tunnelboard_tunnel_contract import (  # noqa: E402
    MAX_OFFERED_NETWORKS,
    OfferedRoutesDocument,
    OfferedRoutesState,
    offered_routes_fingerprint,
)


IPV4_HEADER = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
)


def _hex4(address: str) -> str:
    return "%08X" % struct.unpack("=L", ipaddress.IPv4Address(address).packed)[0]


def ipv4_line(interface: str, cidr: str, gateway: str = "0.0.0.0", metric: int = 0) -> str:
    network = ipaddress.IPv4Network(cidr)
    flags = 0x0003 if gateway != "0.0.0.0" else 0x0001
    return "\t".join(
        [
            interface,
            _hex4(str(network.network_address)),
            _hex4(gateway),
            "%04X" % flags,
            "0",
            "0",
            str(metric),
            _hex4(str(network.netmask)),
            "0",
            "0",
            "0",
        ]
    )


def ipv6_line(interface: str, cidr: str, flags: int = 0x00000001, metric: int = 256) -> str:
    network = ipaddress.IPv6Network(cidr)
    return " ".join(
        [
            network.network_address.packed.hex(),
            "%02x" % network.prefixlen,
            "0" * 32,
            "00",
            "0" * 32,
            "%08x" % metric,
            "00000001",
            "00000000",
            "%08x" % flags,
            f"{interface:>8}",
        ]
    )


def if_inet6_line(interface: str, address: str, prefix: int, scope: int = 0) -> str:
    return " ".join(
        [
            ipaddress.IPv6Address(address).packed.hex(),
            "02",
            "%02x" % prefix,
            "%02x" % scope,
            "80",
            f"{interface:>8}",
        ]
    )


def nets(*values: str):
    return tuple(ipaddress.ip_network(value) for value in values)


class ProcFixture:
    """A throwaway `/proc` holding only the three files the reader opens."""

    def __init__(self, ipv4=(), ipv6=(), inet6=()):
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        (self.root / "net").mkdir()
        self.write(ipv4, ipv6, inet6)

    def write(self, ipv4=(), ipv6=(), inet6=()):
        (self.root / "net/route").write_text(
            "\n".join([IPV4_HEADER, *ipv4]) + "\n", encoding="ascii"
        )
        (self.root / "net/ipv6_route").write_text(
            "".join(line + "\n" for line in ipv6), encoding="ascii"
        )
        (self.root / "net/if_inet6").write_text(
            "".join(line + "\n" for line in inet6), encoding="ascii"
        )

    def close(self):
        self._directory.cleanup()


def classify_fixture(fixture, interface, addresses=InterfaceAddresses(), infrastructure=()):
    routes = read_interface_routes(interface, fixture.root)
    return classify_routes(routes, addresses, infrastructure)


ENDPOINT_ROUTES = (
    ipv4_line("eth0", "0.0.0.0/0", gateway="172.18.0.1"),
    ipv4_line("eth0", "172.18.0.0/16"),
    ipv4_line("eth0", "203.0.113.10/32", gateway="172.18.0.1"),
)


class ParsingTest(unittest.TestCase):
    def test_malformed_lines_are_skipped(self):
        text = "\n".join(
            [
                IPV4_HEADER,
                "tun0\tZZZZZZZZ\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
                "tun0\t0000140A",
                "tun0\t0000140A\t00000000\t0001\t0\t0\t0\t00FF00FF\t0\t0\t0",
                "",
                ipv4_line("tun0", "10.20.0.0/16"),
            ]
        )
        self.assertEqual(parse_ipv4_routes(text, "tun0"), nets("10.20.0.0/16"))
        ipv6 = "\n".join(
            [
                "garbage",
                "20010db8 30 " + "0" * 32 + " 00 " + "0" * 32 + " 1 1 0 1 tun0",
                ipv6_line("tun0", "2001:db8:20::/48").replace(" 30 ", " zz ", 1),
                ipv6_line("tun0", "2001:db8:20::/48"),
            ]
        )
        self.assertEqual(parse_ipv6_routes(ipv6, "tun0"), nets("2001:db8:20::/48"))
        inet6 = "\n".join(
            ["nonsense", if_inet6_line("tun0", "2001:db8:8::6", 64)]
        )
        self.assertEqual(len(parse_if_inet6(inet6, "tun0")), 1)

    def test_host_bits_are_normalized_to_the_network_address(self):
        line = ipv4_line("tun0", "10.20.0.0/16").replace(
            _hex4("10.20.0.0"), _hex4("10.20.3.4"), 1
        )
        self.assertEqual(
            parse_ipv4_routes(IPV4_HEADER + "\n" + line, "tun0"), nets("10.20.0.0/16")
        )

    def test_kernel_bookkeeping_entries_in_the_ipv6_table_are_not_routes(self):
        lines = [
            ipv6_line("tun0", "2001:db8:8::6/128", flags=0x80200001),
            ipv6_line("tun0", "2001:db8:8::/128", flags=0x00100001),
            ipv6_line("tun0", "2001:db8:30::1/128", flags=0x01000001),
            ipv6_line("tun0", "2001:db8:20::/48"),
        ]
        self.assertEqual(
            parse_ipv6_routes("\n".join(lines), "tun0"), nets("2001:db8:20::/48")
        )

    def test_an_unreadable_table_is_an_error_and_a_missing_ipv6_table_is_not(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(OSError):
                read_interface_routes("tun0", root)
            (root / "net").mkdir()
            (root / "net/route").write_text(
                IPV4_HEADER + "\n" + ipv4_line("tun0", "10.20.0.0/16") + "\n"
            )
            self.assertEqual(read_interface_routes("tun0", root), nets("10.20.0.0/16"))

    def test_an_unsafe_interface_name_reads_nothing(self):
        fixture = ProcFixture(ipv4=[ipv4_line("tun0", "10.20.0.0/16")])
        self.addCleanup(fixture.close)
        for name in ("", "../tun0", "tun0 x", "a" * 16):
            self.assertEqual(read_interface_routes(name, fixture.root), ())

    def test_a_non_ascii_interface_name_is_refused_before_any_ioctl(self):
        fixture = ProcFixture()
        self.addCleanup(fixture.close)
        for name in ("t\u00fcn0", "tun\x000"):
            self.assertEqual(
                read_interface_addresses(name, fixture.root), InterfaceAddresses()
            )


class ClassificationTest(unittest.TestCase):
    def fixture(self, **files) -> ProcFixture:
        fixture = ProcFixture(**files)
        self.addCleanup(fixture.close)
        return fixture

    def test_openvpn_split_tunnel(self):
        fixture = self.fixture(
            ipv4=[
                *ENDPOINT_ROUTES,
                ipv4_line("tun0", "10.8.0.0/24"),
                ipv4_line("tun0", "10.20.0.0/16", gateway="10.8.0.1"),
                ipv4_line("tun0", "10.20.5.0/24", gateway="10.8.0.1", metric=5),
                ipv4_line("tun0", "192.0.2.0/24", gateway="10.8.0.1"),
                ipv4_line("tun0", "192.0.2.0/24", gateway="10.8.0.1", metric=9),
            ]
        )
        result = classify_fixture(
            fixture,
            "tun0",
            InterfaceAddresses(ipv4=ipaddress.IPv4Interface("10.8.0.6/24")),
        )
        self.assertFalse(result.full_tunnel)
        self.assertEqual(result.pool, nets("10.8.0.0/24"))
        self.assertEqual(
            result.offered, nets("10.20.0.0/16", "10.20.5.0/24", "192.0.2.0/24")
        )
        self.assertEqual(result.networks, nets("10.20.0.0/16", "192.0.2.0/24"))
        self.assertEqual(result.covered, nets("10.20.5.0/24"))

    def test_openvpn_redirect_gateway_def1(self):
        fixture = self.fixture(
            ipv4=[
                *ENDPOINT_ROUTES,
                ipv4_line("tun0", "0.0.0.0/1", gateway="10.8.0.1"),
                ipv4_line("tun0", "128.0.0.0/1", gateway="10.8.0.1"),
                ipv4_line("tun0", "10.8.0.0/24"),
            ]
        )
        result = classify_fixture(
            fixture, "tun0", InterfaceAddresses(ipv4=ipaddress.IPv4Interface("10.8.0.6/24"))
        )
        self.assertTrue(result.full_tunnel)
        self.assertEqual(result.offered, ())
        self.assertEqual(result.pool, nets("10.8.0.0/24"))

    def test_a_literal_default_route_and_the_ipv6_halves_are_full_tunnel(self):
        fixture = self.fixture(
            ipv4=[ipv4_line("tun0", "0.0.0.0/0")],
            ipv6=[ipv6_line("tun0", "::/1"), ipv6_line("tun0", "8000::/1")],
        )
        result = classify_fixture(fixture, "tun0")
        self.assertTrue(result.full_tunnel)
        self.assertEqual(result.offered, ())

    def test_openvpn_redirect_gateway_ipv6_is_a_full_tunnel(self):
        # `redirect-gateway ipv6` installs ::/3, 2000::/4, 3000::/4, and fc00::/7,
        # not the two /1 halves. Together they cover every global IPv6 address.
        fixture = self.fixture(
            ipv4=[ipv4_line("tun0", "10.8.0.0/24"), ipv4_line("tun0", "10.20.0.0/16")],
            ipv6=[
                ipv6_line("tun0", "::/3"),
                ipv6_line("tun0", "2000::/4"),
                ipv6_line("tun0", "3000::/4"),
                ipv6_line("tun0", "fc00::/7"),
                ipv6_line("tun0", "2001:db8:20::/48"),
            ],
        )
        result = classify_fixture(
            fixture, "tun0", InterfaceAddresses(ipv4=ipaddress.IPv4Interface("10.8.0.6/24"))
        )
        self.assertTrue(result.full_tunnel)
        self.assertEqual(result.offered, nets("10.20.0.0/16", "2001:db8:20::/48"))

    def test_routes_covering_the_global_ipv6_range_are_a_full_tunnel(self):
        result = classify_routes(nets("2000::/3", "10.20.0.0/16"))
        self.assertTrue(result.full_tunnel)
        self.assertEqual(result.offered, nets("10.20.0.0/16"))
        # One half of the global range is a network like any other.
        partial = classify_routes(nets("2000::/4", "fc00::/7"))
        self.assertFalse(partial.full_tunnel)
        self.assertEqual(partial.offered, nets("2000::/4", "fc00::/7"))

    def test_openvpn_net30_drops_the_server_address_and_reports_the_pool(self):
        # topology net30: a /32 address with a peer. The gateway pushes the server's
        # tunnel address and, for client-to-client traffic, the whole pool.
        fixture = self.fixture(
            ipv4=[
                *ENDPOINT_ROUTES,
                ipv4_line("tun0", "10.8.0.5/32"),
                ipv4_line("tun0", "10.8.0.1/32", gateway="10.8.0.5"),
                ipv4_line("tun0", "10.8.0.0/24", gateway="10.8.0.5"),
                ipv4_line("tun0", "10.20.0.0/16", gateway="10.8.0.5"),
                ipv4_line("tun0", "10.0.0.0/8", gateway="10.8.0.5"),
            ]
        )
        result = classify_fixture(
            fixture,
            "tun0",
            InterfaceAddresses(
                ipv4=ipaddress.IPv4Interface("10.8.0.6/32"),
                ipv4_peer=ipaddress.IPv4Address("10.8.0.5"),
            ),
        )
        self.assertEqual(result.pool, nets("10.8.0.0/24"))
        # A wide destination that happens to contain the pool stays offered.
        self.assertEqual(result.offered, nets("10.0.0.0/8", "10.20.0.0/16"))

    def test_a_point_to_point_pool_is_never_wider_than_a_slash_16(self):
        result = classify_routes(
            nets("10.0.0.0/8", "10.20.0.0/16"),
            InterfaceAddresses(
                ipv4=ipaddress.IPv4Interface("10.30.0.6/32"),
                ipv4_peer=ipaddress.IPv4Address("10.30.0.5"),
            ),
        )
        self.assertEqual(result.pool, ())
        self.assertEqual(result.offered, nets("10.0.0.0/8", "10.20.0.0/16"))

    def test_fortinet_ppp0_split_routes_drop_the_peer_host_route(self):
        fixture = self.fixture(
            ipv4=[
                *ENDPOINT_ROUTES,
                ipv4_line("ppp0", "192.0.2.1/32"),
                ipv4_line("ppp0", "10.30.0.0/16"),
                ipv4_line("ppp0", "198.51.100.0/24"),
            ]
        )
        result = classify_fixture(
            fixture,
            "ppp0",
            InterfaceAddresses(
                ipv4=ipaddress.IPv4Interface("10.212.134.200/32"),
                ipv4_peer=ipaddress.IPv4Address("192.0.2.1"),
            ),
        )
        self.assertEqual(result.offered, nets("10.30.0.0/16", "198.51.100.0/24"))
        self.assertEqual(result.pool, ())

    def test_pangolin_resources_utility_subnet_and_server_routes(self):
        fixture = self.fixture(
            ipv4=[
                *ENDPOINT_ROUTES,
                ipv4_line("pangolin", "100.90.128.0/24"),
                ipv4_line("pangolin", "100.96.128.0/24"),
                ipv4_line("pangolin", "100.89.128.1/32"),
                ipv4_line("pangolin", "100.89.129.1/32"),
                ipv4_line("pangolin", "10.40.0.0/16"),
                ipv4_line("pangolin", "192.168.50.0/24"),
            ]
        )
        result = classify_fixture(
            fixture,
            "pangolin",
            InterfaceAddresses(ipv4=ipaddress.IPv4Interface("100.90.128.5/24")),
            infrastructure=nets("100.96.128.0/24", "100.89.128.1/32", "100.89.129.1/32"),
        )
        self.assertEqual(result.offered, nets("10.40.0.0/16", "192.168.50.0/24"))
        self.assertEqual(result.pool, nets("100.90.128.0/24"))
        self.assertEqual(
            result.infrastructure,
            nets("100.89.128.1/32", "100.89.129.1/32", "100.96.128.0/24"),
        )

    def test_pangolin_gateway_mode_is_a_full_tunnel(self):
        fixture = self.fixture(
            ipv4=[
                ipv4_line("pangolin", "0.0.0.0/1"),
                ipv4_line("pangolin", "128.0.0.0/1"),
                ipv4_line("pangolin", "100.96.128.0/24"),
                ipv4_line("pangolin", "10.40.0.0/16"),
            ]
        )
        result = classify_fixture(
            fixture, "pangolin", infrastructure=nets("100.96.128.0/24")
        )
        self.assertTrue(result.full_tunnel)
        self.assertEqual(result.offered, nets("10.40.0.0/16"))

    def test_ipv6_offers_and_the_ipv6_pool(self):
        fixture = self.fixture(
            ipv6=[
                ipv6_line("tun0", "2001:db8:8::/64"),
                ipv6_line("tun0", "2001:db8:20::/48"),
                ipv6_line("tun0", "fe80::/64"),
                ipv6_line("tun0", "ff00::/8"),
                ipv6_line("tun0", "2001:db8:8::6/128", flags=0x80200001),
                ipv6_line("eth0", "2001:db8:99::/64"),
            ],
            inet6=[
                if_inet6_line("tun0", "2001:db8:8::6", 64),
                if_inet6_line("tun0", "fe80::1", 64, scope=0x20),
            ],
        )
        addresses = InterfaceAddresses(
            ipv6=parse_if_inet6(
                (fixture.root / "net/if_inet6").read_text(), "tun0"
            )
        )
        result = classify_fixture(fixture, "tun0", addresses)
        self.assertEqual(result.offered, nets("2001:db8:20::/48"))
        self.assertEqual(result.pool, nets("2001:db8:8::/64"))

    def test_endpoint_routes_on_another_link_never_qualify(self):
        fixture = self.fixture(ipv4=list(ENDPOINT_ROUTES))
        result = classify_fixture(fixture, "tun0")
        self.assertEqual(result.offered, ())
        self.assertFalse(result.full_tunnel)

    def test_excluded_routes_are_dropped(self):
        fixture = self.fixture(
            ipv4=[
                ipv4_line("tun0", "127.0.0.0/8"),
                ipv4_line("tun0", "169.254.0.0/16"),
                ipv4_line("tun0", "224.0.0.0/4"),
                ipv4_line("tun0", "0.0.0.0/8"),
                ipv4_line("tun0", "10.8.0.6/32"),
                ipv4_line("tun0", "10.20.0.0/16"),
            ]
        )
        result = classify_fixture(
            fixture, "tun0", InterfaceAddresses(ipv4=ipaddress.IPv4Interface("10.8.0.6/24"))
        )
        self.assertEqual(result.offered, nets("10.20.0.0/16"))

    def test_infrastructure_matches_only_exactly(self):
        routes = nets("100.96.128.0/24", "100.96.0.0/16", "100.96.128.7/32")
        result = classify_routes(
            routes, infrastructure=nets("100.96.128.0/24", "10.99.0.0/16")
        )
        # The declared network that is not routed is not reported, and a wider or a
        # narrower route than the declared one stays offered.
        self.assertEqual(result.infrastructure, nets("100.96.128.0/24"))
        self.assertEqual(result.offered, nets("100.96.0.0/16", "100.96.128.7/32"))

    def test_containment_collapse_is_by_version_and_complete(self):
        top, covered = collapse(
            nets(
                "10.0.0.0/8",
                "10.1.0.0/16",
                "10.1.2.0/24",
                "10.2.0.0/16",
                "11.0.0.0/8",
                "2001:db8::/32",
                "2001:db8:1::/48",
            )
        )
        self.assertEqual(top, nets("10.0.0.0/8", "11.0.0.0/8", "2001:db8::/32"))
        self.assertEqual(
            covered, nets("10.1.0.0/16", "10.1.2.0/24", "10.2.0.0/16", "2001:db8:1::/48")
        )

    def test_the_fingerprint_covers_the_offer_before_collapse(self):
        wide = classify_routes(nets("10.0.0.0/8"))
        with_inner = classify_routes(nets("10.0.0.0/8", "10.1.0.0/16"))
        self.assertEqual(wide.networks, with_inner.networks)
        self.assertNotEqual(wide.sha256, with_inner.sha256)
        self.assertEqual(
            with_inner.sha256,
            offered_routes_fingerprint(nets("10.1.0.0/16", "10.0.0.0/8"), (), False),
        )


class DocumentTest(unittest.TestCase):
    def test_the_document_round_trips_through_the_contract(self):
        classification = classify_routes(
            nets("10.0.0.0/8", "10.1.0.0/16", "192.0.2.0/24", "10.8.0.0/24"),
            InterfaceAddresses(ipv4=ipaddress.IPv4Interface("10.8.0.6/24")),
        )
        document = build_document(OfferedRoutesState.READY, classification)
        self.assertEqual(
            OfferedRoutesDocument.from_dict(document.to_dict()), document
        )
        self.assertEqual(
            document.to_dict()["networks"], ["10.0.0.0/8", "192.0.2.0/24"]
        )
        self.assertEqual(document.to_dict()["covered"], ["10.1.0.0/16"])
        # 10.8.0.0/24 is the pool: it is neither offered nor collapsed into 10/8.
        self.assertEqual(document.to_dict()["pool"], ["10.8.0.0/24"])

    def test_an_offer_above_the_limit_is_truncated_with_the_full_fingerprint(self):
        routes = tuple(
            ipaddress.ip_network(f"10.{n // 256}.{n % 256}.0/24")
            for n in range(MAX_OFFERED_NETWORKS + 88)
        )
        classification = classify_routes(routes)
        document = build_document(OfferedRoutesState.READY, classification)
        self.assertTrue(document.truncated)
        self.assertEqual(document.count, MAX_OFFERED_NETWORKS + 88)
        self.assertEqual(len(document.networks), MAX_OFFERED_NETWORKS)
        self.assertEqual(
            document.sha256, offered_routes_fingerprint(routes, (), False)
        )
        self.assertEqual(OfferedRoutesDocument.from_dict(document.to_dict()), document)


    def test_the_limit_boundary_and_covered_networks_after_a_cut(self):
        exact = tuple(
            ipaddress.ip_network(f"10.{n // 256}.{n % 256}.0/24")
            for n in range(MAX_OFFERED_NETWORKS)
        )
        document = build_document(OfferedRoutesState.READY, classify_routes(exact))
        self.assertFalse(document.truncated)
        self.assertEqual(OfferedRoutesDocument.from_dict(document.to_dict()), document)

        # One more network: the cut one takes its covered child with it, so what
        # remains still checks for containment.
        over = tuple(
            ipaddress.ip_network(f"10.{n // 256}.{n % 256}.0/24")
            for n in range(MAX_OFFERED_NETWORKS + 1)
        )
        kept_child = ipaddress.ip_network("10.0.0.128/25")
        cut_child = ipaddress.ip_network(f"{over[-1].network_address + 128}/25")
        document = build_document(
            OfferedRoutesState.READY, classify_routes(over + (kept_child, cut_child))
        )
        self.assertTrue(document.truncated)
        self.assertEqual(document.count, MAX_OFFERED_NETWORKS + 1)
        self.assertEqual(document.networks, over[:MAX_OFFERED_NETWORKS])
        self.assertEqual(document.covered, (kept_child,))
        self.assertEqual(OfferedRoutesDocument.from_dict(document.to_dict()), document)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class SettlingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.routes: tuple = ()
        self.monitor = OfferedRouteMonitor(
            clock=self.clock,
            read_routes=lambda _interface: self.routes,
            read_addresses=lambda _interface: InterfaceAddresses(),
        )

    def step(self, at: float, *, healthy=True, running=True, interface="tun0"):
        self.clock.now = 1000.0 + at
        return self.monitor.update(
            interface=interface, healthy=healthy, running=running
        )

    def test_a_partial_set_then_the_full_set_produces_one_ready_fingerprint(self):
        ready: set[str] = set()
        self.routes = nets("10.20.0.0/16")
        for at in range(0, 4):
            document = self.step(at)
            self.assertIs(document.state, OfferedRoutesState.SETTLING)
            self.assertIsNone(document.sha256)
        self.routes = nets("10.20.0.0/16", "192.0.2.0/24")
        for at in range(4, 30):
            document = self.step(at)
            if document.state is OfferedRoutesState.READY:
                ready.add(document.sha256)
                self.assertGreaterEqual(at, 4 + SETTLING_WINDOW_SECONDS)
        self.assertEqual(
            ready, {offered_routes_fingerprint(self.routes, (), False)}
        )

    def test_any_change_restarts_the_window(self):
        self.routes = nets("10.20.0.0/16")
        self.step(0)
        self.step(9)
        self.routes = nets("10.20.0.0/16", "192.0.2.0/24")
        self.assertIs(self.step(10).state, OfferedRoutesState.SETTLING)
        self.assertIs(self.step(19).state, OfferedRoutesState.SETTLING)
        self.assertIs(self.step(20).state, OfferedRoutesState.READY)

    def test_a_reconnect_gap_produces_no_change(self):
        self.routes = nets("10.20.0.0/16", "192.0.2.0/24")
        self.step(0)
        before = self.step(10)
        self.assertIs(before.state, OfferedRoutesState.READY)
        self.routes = ()
        self.assertIs(self.step(11, healthy=False).state, OfferedRoutesState.SETTLING)
        self.assertIs(self.step(14, healthy=False).state, OfferedRoutesState.SETTLING)
        self.routes = nets("10.20.0.0/16")
        self.step(15)
        self.routes = nets("10.20.0.0/16", "192.0.2.0/24")
        seen = {self.step(at).sha256 for at in range(16, 40)} - {None}
        self.assertEqual(seen, {before.sha256})

    def test_stopped_failed_or_unreadable_is_unavailable(self):
        self.routes = nets("10.20.0.0/16")
        self.step(0)
        self.step(10)
        self.assertIs(self.step(11, running=False).state, OfferedRoutesState.UNAVAILABLE)

        def unreadable(_interface):
            raise OSError("no proc")

        monitor = OfferedRouteMonitor(
            clock=self.clock,
            read_routes=unreadable,
            read_addresses=lambda _interface: InterfaceAddresses(),
        )
        self.assertIs(
            monitor.update(interface="tun0", healthy=True).state,
            OfferedRoutesState.UNAVAILABLE,
        )

    def test_an_unhealthy_tunnel_is_settling_and_resets_the_window(self):
        self.routes = nets("10.20.0.0/16")
        self.step(0)
        self.step(9, healthy=False)
        self.assertIs(self.step(10).state, OfferedRoutesState.SETTLING)
        self.assertIs(self.step(19).state, OfferedRoutesState.SETTLING)
        self.assertIs(self.step(20).state, OfferedRoutesState.READY)

    def test_the_summary_never_carries_a_network(self):
        self.routes = nets("10.20.0.0/16")
        self.step(0)
        self.step(10)
        summary = self.monitor.summary().to_dict()
        self.assertEqual(summary["count"], 1)
        self.assertNotIn("10.20", repr(summary))


if __name__ == "__main__":
    unittest.main()
