# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Names that only a VPN knows: the generated rules, and the operator's own search."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path

from tunnelboard.core import build_sing_box_config, load_settings
from tunnelboard.destination_diagnostics import HostDnsResult
from tunnelboard.errors import TunnelBoardError
from tunnelboard.name_lookup import NameLookupService, suggested_suffix
from tunnelboard.route_apply import client_config_slice
from tunnelboard.singbox import PINNED_SING_BOX_VERSION

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "drivers/agent/src"))

from tunnelboard_tunnel_agent import tunnel_dns  # noqa: E402
from tunnelboard_tunnel_agent.socks import Socks5Proxy  # noqa: E402

try:
    from tests.route_sync_support import client, configuration
    from tests.test_tunnel_dns import FakeResolvers, reply
except ImportError:  # discovered with tests/ as the top-level directory
    from route_sync_support import client, configuration
    from test_tunnel_dns import FakeResolvers, reply


def network(value):
    return {"type": "network", "value": value}


class LookupTestCase(unittest.TestCase):
    def settings(self, clients, **sing_box):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "clients.json"
        document = configuration(clients)
        document["sing_box"].update(sing_box)
        path.write_text(json.dumps(document), encoding="utf-8")
        return load_settings(path)


class GeneratedRulesTests(LookupTestCase):
    def dns(self, clients, **sing_box):
        return build_sing_box_config(self.settings(clients, **sing_box))["dns"]

    def test_each_connection_with_networks_gets_a_resolver_inside_its_tunnel(self):
        dns = self.dns(
            [
                client("customer-a", 1, [network("10.20.0.0/16")]),
                {**client("customer-b", 2, [network("10.30.0.0/16")]), "internal_dns": "10.30.0.53"},
                client("customer-c", 3, [{"type": "domain", "value": "app.example.com"}]),
            ]
        )
        lookups = [item for item in dns["servers"] if item["tag"].startswith("tunnel-dns-")]
        self.assertEqual(
            [(item["tag"], item["server"], item["detour"]) for item in lookups],
            [
                ("tunnel-dns-customer-a", "192.0.2.53", "socks-customer-a"),
                ("tunnel-dns-customer-b", "10.30.0.53", "socks-customer-b"),
            ],
        )

    def test_nothing_is_generated_when_disabled_or_without_a_network_as_evidence(self):
        with_networks = [client("customer-a", 1, [network("10.20.0.0/16")])]
        for clients, options in (
            (with_networks, {"vpn_name_lookup": False}),
            ([client("customer-a", 1)], {}),
            ([client("customer-a", 1, [network("8.0.0.0/6")])], {}),
        ):
            with self.subTest(options=options):
                self.assertEqual(
                    self.dns(clients, **options)["rules"],
                    [{"action": "route", "server": "dns-public"}],
                )

    def test_routed_domains_are_decided_before_the_lookup(self):
        rules = self.dns(
            [client("customer-a", 1, [network("10.20.0.0/16"),
                                      {"type": "domain", "value": "app.example.com"}])]
        )["rules"]
        self.assertEqual(rules[0]["domain"], ["app.example.com"])
        self.assertEqual(rules[1]["action"], "evaluate")
        self.assertEqual(rules[-1], {"action": "route", "server": "dns-public"})

    def test_an_edit_to_one_connection_does_not_mark_the_others_as_changed(self):
        first = client("customer-a", 1, [network("10.20.0.0/16")])
        before = self.settings([first, client("customer-b", 2, [network("10.30.0.0/16")])])
        after = self.settings([first, client("customer-b", 2, [network("10.40.0.0/16")])])
        slices = [
            [client_config_slice(build_sing_box_config(settings), item)
             for item in settings.clients]
            for settings in (before, after)
        ]
        self.assertEqual(slices[0][0], slices[1][0])
        self.assertNotEqual(slices[0][1], slices[1][1])

    def test_the_setting_must_be_a_boolean(self):
        with self.assertRaisesRegex(TunnelBoardError, "vpn_name_lookup"):
            self.settings([], vpn_name_lookup="yes")


class Host:
    def __init__(self, *known, address="192.0.2.80"):
        self.known = known
        self.address = address

    def dns(self, hostname, _timeout):
        return HostDnsResult(1, (self.address,)) if hostname in self.known else HostDnsResult(0)


class OperatorLookupTests(LookupTestCase):
    def lookup(
        self,
        answers,
        value="https://intranet.corp.example.com/login",
        host=Host(),
        other=(),
        **sing_box,
    ):
        settings = self.settings(
            [
                client("customer-a", 1, [network("10.20.0.0/16")]),
                client(
                    "customer-b", 2, [{"type": "domain", "value": "app.example.net"}, *other]
                ),
            ],
            **sing_box,
        )

        def query(selected, hostname):
            answer = answers[selected.name]
            if isinstance(answer, Exception):
                raise answer
            return answer.get(hostname, ())

        return NameLookupService(query=query, host=host).lookup(settings, value)

    def test_the_connection_that_knows_the_name_is_found(self):
        result = self.lookup(
            {"customer-a": {"intranet.corp.example.com": ("10.20.0.5",)},
             "customer-b": ConnectionRefusedError()}
        )
        self.assertEqual(result["host"], "intranet.corp.example.com")
        self.assertEqual(result["suffix"], "*.corp.example.com")
        self.assertIsNone(result["owner"])
        self.assertEqual(
            result["results"],
            [
                {"connection": "customer-a", "state": "found", "routed": True},
                {"connection": "customer-b", "state": "unavailable", "routed": False},
            ],
        )

    def test_an_address_outside_the_saved_networks_is_found_but_not_routed(self):
        result = self.lookup(
            {"customer-a": {"intranet.corp.example.com": ("192.168.50.5",)}, "customer-b": {}}
        )
        self.assertEqual(result["results"][0], {
            "connection": "customer-a", "state": "found", "routed": False})
        self.assertEqual(result["results"][1]["state"], "unknown")

    def test_nothing_is_called_working_when_automatic_lookup_would_not_use_it(self):
        name = "intranet.corp.example.com"
        both = {"customer-a": {name: ("10.20.0.5",)}, "customer-b": {name: ("10.30.0.5",)}}
        for options in ({"other": [network("10.30.0.0/16")]}, {"vpn_name_lookup": False}):
            with self.subTest(options=options):
                result = self.lookup(both, **options)
                self.assertEqual(
                    [(item["state"], item["routed"]) for item in result["results"]],
                    [("found", False), ("found", False)],
                )

    def test_a_public_address_that_wins_is_not_reported_as_the_vpn_answer(self):
        name = "intranet.corp.example.com"
        answers = {"customer-a": {name: ("10.20.0.5",)}, "customer-b": {}}
        for address, routed in (("192.0.2.80", False), ("10.20.0.5", True)):
            with self.subTest(address=address):
                result = self.lookup(answers, host=Host(name, address=address))
                self.assertTrue(result["resolves_here"])
                self.assertEqual(result["results"][0]["routed"], routed)

    def test_a_routed_name_reports_its_connection(self):
        result = self.lookup(
            {"customer-a": {}, "customer-b": {}}, "app.example.net", Host("app.example.net")
        )
        self.assertEqual((result["owner"], result["resolves_here"]), ("customer-b", True))

    def test_an_ip_address_is_refused(self):
        with self.assertRaises(TunnelBoardError):
            self.lookup({}, "10.20.0.5")

    def test_a_suffix_is_never_suggested_for_a_whole_registry(self):
        self.assertIsNone(suggested_suffix("customer-a.com.br"))
        self.assertIsNone(suggested_suffix("example.com"))
        self.assertEqual(suggested_suffix("app.customer-a.com.br"), "*.customer-a.com.br")


def sing_box_binary() -> str | None:
    """The pinned release, when this machine has it. Nothing is downloaded."""
    candidates = [
        os.environ.get("TUNNELBOARD_TEST_SING_BOX"),
        shutil.which("sing-box"),
        "/usr/local/libexec/tunnelboard/sing-box",
        str(ROOT / "native/routing-service/sing-box"),
    ]
    for candidate in candidates:
        if not candidate or not os.access(candidate, os.X_OK):
            continue
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            version = subprocess.run(
                [candidate, "version"], capture_output=True, text=True, timeout=10
            ).stdout
            if PINNED_SING_BOX_VERSION in version.split("\n", 1)[0]:
                return candidate
    return None


SING_BOX = sing_box_binary()


@unittest.skipUnless(SING_BOX, "the pinned sing-box is not on this machine")
class RealSingBoxTests(LookupTestCase):
    """The generated rules in the pinned sing-box, against the real driver agent.

    Everything listens on loopback: no TUN, no route, and no container.
    """

    PUBLIC = {"www.example.org": "192.0.2.80", "both-worlds.example.org": "192.0.2.81"}

    def setUp(self):
        self.loop = asyncio.new_event_loop()
        thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.loop.call_soon_threadsafe, self.loop.stop)

    def run_async(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(10)

    def agent(self, zone, everything=None):
        """The driver's SOCKS5 endpoint with its tunnel DNS; returns its port."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        resolv_conf = Path(directory.name) / "resolv.conf"
        resolv_conf.write_text("nameserver 10.0.0.53\n", encoding="utf-8")

        async def start():
            proxy = Socks5Proxy(
                host="127.0.0.1",
                port=0,
                tunnel_dns=tunnel_dns.TunnelResolver(
                    resolv_conf=resolv_conf,
                    exchange=FakeResolvers(
                        {"10.0.0.53": zone},
                        everything={"10.0.0.53": everything} if everything else None,
                    ),
                ),
            )
            await proxy.start()
            return proxy

        proxy = self.run_async(start())
        self.addCleanup(lambda: self.run_async(proxy.stop()))
        return proxy._server.sockets[0].getsockname()[1]

    def public_dns(self):
        async def serve(reader, writer):
            with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
                while True:
                    length = struct.unpack("!H", await reader.readexactly(2))[0]
                    query = await reader.readexactly(length)
                    exchange = FakeResolvers({"public": self.PUBLIC})
                    answer = await exchange("public", query, 1)
                    writer.write(struct.pack("!H", len(answer)) + answer)
            writer.close()

        server = self.run_async(self._listen(serve))
        self.addCleanup(self.loop.call_soon_threadsafe, server.close)
        return server.sockets[0].getsockname()[1]

    @staticmethod
    async def _listen(handler):
        return await asyncio.start_server(handler, "127.0.0.1", 0)

    def start(self, connections):
        clients = [
            client(name, index, [network(value)])
            for index, (name, (value, _port)) in enumerate(connections.items(), 1)
        ]
        generated = build_sing_box_config(self.settings(clients))
        # Only the edges are replaced: public DNS, the SOCKS ports, and the TUN.
        for server in generated["dns"]["servers"]:
            if server["tag"] == "dns-public":
                server.clear()
                server.update(type="tcp", tag="dns-public", server="127.0.0.1",
                              server_port=self.public_dns())
        for outbound in generated["outbounds"]:
            name = outbound["tag"].removeprefix("socks-")
            if outbound["tag"].startswith("socks-"):
                outbound["server_port"] = connections[name][1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        generated["inbounds"] = [
            {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": port}
        ]
        generated["route"].pop("auto_detect_interface")
        generated.pop("experimental")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "config.json"
        path.write_text(json.dumps(generated), encoding="utf-8")
        process = subprocess.Popen(
            [SING_BOX, "run", "-c", str(path), "-D", directory.name],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(process.wait, 10)
        self.addCleanup(process.terminate)
        self.port = port
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.ask("www.example.org", timeout=0.3) == (0, {"192.0.2.80"}):
                return
        self.fail("sing-box did not start answering")

    def ask(self, name, kind=tunnel_dns.TYPE_A, timeout=8.0):
        query = tunnel_dns.build_query(name, kind)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            stream.settimeout(timeout)
            stream.connect(("127.0.0.1", self.port))
            try:
                stream.send(query)
                answer = stream.recv(4096)
            except OSError:
                time.sleep(0.05)
                return None
        return tunnel_dns.response_code(answer), set(tunnel_dns.answer_addresses(answer))

    def test_a_name_is_used_only_when_exactly_one_connection_proves_it(self):
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            stopped = closed.getsockname()[1]
        self.start(
            {
                "customer-a": ("10.20.0.0/16", self.agent({
                    "intranet.corp.example.com": "10.20.0.5",
                    "same-name.example.net": "10.20.0.6",
                    "elsewhere.example.net": "203.0.113.9",
                    "both-worlds.example.org": "10.20.0.7",
                })),
                "customer-b": ("10.30.0.0/16", self.agent({
                    "same-name.example.net": "10.30.0.6",
                    "wiki.lab.example.net": "10.30.0.8",
                })),
                # Its resolver answers every name with one internal address.
                "customer-c": ("10.40.0.0/16", self.agent({}, everything="10.40.0.99")),
                "customer-d": ("10.50.0.0/16", stopped),
            }
        )
        expected = {
            # Only one connection knows it, whatever protocol it speaks.
            "intranet.corp.example.com": (0, {"10.20.0.5"}),
            "wiki.lab.example.net": (0, {"10.30.0.8"}),
            # A public name keeps its public address.
            "both-worlds.example.org": (0, {"192.0.2.81"}),
            # Two connections know it: choosing would be a guess.
            "same-name.example.net": (3, set()),
            # The answer is outside the networks of the connection that gave it.
            "elsewhere.example.net": (3, set()),
            # Nobody knows it, although one resolver invents an address.
            "missing.example.net": (3, set()),
        }
        for name, answer in expected.items():
            with self.subTest(name=name):
                self.assertEqual(self.ask(name), answer)
        # The other record types of a found name are empty, never "no such name".
        self.assertEqual(
            self.ask("intranet.corp.example.com", tunnel_dns.TYPE_AAAA), (0, set())
        )

    def test_a_missing_name_stays_missing_for_every_record_type(self):
        self.start({"customer-a": ("10.20.0.0/16", self.agent({}))})
        for kind in (tunnel_dns.TYPE_A, tunnel_dns.TYPE_AAAA):
            with self.subTest(kind=kind):
                self.assertEqual(self.ask("missing.example.net", kind), (3, set()))

    def test_a_name_with_only_an_ipv6_address_is_empty_for_ipv4(self):
        self.start({"customer-a": ("fd00:20::/48", self.agent({"v6.lab.example.net": "fd00:20::5"}))})
        self.assertEqual(
            self.ask("v6.lab.example.net", tunnel_dns.TYPE_AAAA), (0, {"fd00:20::5"})
        )
        self.assertEqual(self.ask("v6.lab.example.net"), (0, set()))


if __name__ == "__main__":
    unittest.main()
