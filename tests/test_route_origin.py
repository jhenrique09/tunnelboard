# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The optional network route ``origin`` field is accepted and preserved."""

import json
import tempfile
import unittest
from pathlib import Path

from tunnelboard.connection_archives import ConnectionArchiveService
from tunnelboard.core import build_sing_box_config, load_settings, parse_clients
from tunnelboard.credentials import MemoryCredentialStore
from tunnelboard.errors import TunnelBoardError
from tunnelboard.route_review import RouteChangeReviewService, diff_snapshots
from tunnelboard.routing_history import RoutingHistoryStore, canonical_snapshot
from tunnelboard.routes import RouteService
from tunnelboard.storage import ConfigRepository


def configuration(clients):
    return {
        "sing_box": {
            "version": "1.14.10",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
        },
        "container_runtime": "auto",
        "clients": clients,
    }


def client(name, index, routes):
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": list(routes),
        "internal_dns": None,
        "test_hosts": [],
        "databases": [],
    }


MIXED_ROUTES = (
    {"type": "network", "value": "10.20.0.0/16", "origin": "vpn"},
    {"type": "domain", "value": "internal.example.com"},
    {"type": "network", "value": "10.30.0.0/24"},
    {"type": "ip", "value": "10.40.0.5", "alias": "db.example.com"},
    {"type": "network", "value": "fd00:20::/64", "origin": "vpn"},
    {"type": "network", "value": "10.50.0.0/24", "origin": "vpn"},
)


def stored_routes(path, name):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    return next(item for item in document["clients"] if item["name"] == name)["routes"]


class RouteOriginParsingTestCase(unittest.TestCase):
    def parse(self, route):
        return parse_clients([client("alpha", 1, [route])])[0].routes[0]

    def test_vpn_origin_is_accepted_on_network_routes(self):
        route = self.parse({"type": "network", "value": "10.20.0.0/16", "origin": "vpn"})
        self.assertEqual(route.origin, "vpn")

    def test_missing_origin_means_manual(self):
        route = self.parse({"type": "network", "value": "10.20.0.0/16"})
        self.assertIsNone(route.origin)

    def test_origin_is_rejected_on_domain_and_ip_routes(self):
        for route in (
            {"type": "domain", "value": "internal.example.com", "origin": "vpn"},
            {"type": "ip", "value": "10.0.0.5", "origin": "vpn"},
        ):
            with self.subTest(route=route["type"]):
                with self.assertRaisesRegex(TunnelBoardError, "origin is supported only for network"):
                    self.parse(route)

    def test_vpn_origin_is_accepted_on_wildcard_domain_routes(self):
        route = self.parse({"type": "domain", "value": "*.corp.example.com", "origin": "vpn"})
        self.assertEqual((route.value, route.origin), ("*.corp.example.com", "vpn"))

    def test_only_the_vpn_origin_value_is_valid(self):
        for value in ("manual", "VPN", "", None, 1, ["vpn"]):
            with self.subTest(value=value):
                with self.assertRaisesRegex(TunnelBoardError, "origin must be vpn"):
                    self.parse({"type": "network", "value": "10.20.0.0/16", "origin": value})

    def test_other_unknown_route_fields_are_still_rejected(self):
        with self.assertRaisesRegex(TunnelBoardError, "unsupported fields: source"):
            self.parse({"type": "network", "value": "10.20.0.0/16", "origin": "vpn", "source": "x"})

    def test_generated_sing_box_configuration_ignores_origin(self):
        with tempfile.TemporaryDirectory() as root:
            with_origin = Path(root) / "with.json"
            without_origin = Path(root) / "without.json"
            with_origin.write_text(
                json.dumps(configuration([client("alpha", 1, MIXED_ROUTES)])), encoding="utf-8"
            )
            stripped = [
                {key: value for key, value in route.items() if key != "origin"}
                for route in MIXED_ROUTES
            ]
            without_origin.write_text(
                json.dumps(configuration([client("alpha", 1, stripped)])), encoding="utf-8"
            )
            first = build_sing_box_config(load_settings(with_origin))
            second = build_sing_box_config(load_settings(without_origin))
            self.assertEqual(first, second)
            self.assertNotIn("origin", json.dumps(first))


class RouteOriginDiffTestCase(unittest.TestCase):
    def test_origin_only_change_is_reported_as_an_origin_change(self):
        before = canonical_snapshot(configuration([client("alpha", 1, MIXED_ROUTES)]))
        changed = [dict(route) for route in MIXED_ROUTES]
        changed[0].pop("origin")
        changed[2]["origin"] = "vpn"
        after = canonical_snapshot(configuration([client("alpha", 1, changed)]))
        diff = diff_snapshots(before, after)
        self.assertEqual((diff["added"], diff["removed"], diff["transfers"]), ([], [], []))
        self.assertEqual(
            [(item["route"]["value"], item["before"], item["after"]) for item in diff["origin_changes"]],
            [("10.20.0.0/16", "vpn", "manual"), ("10.30.0.0/24", "manual", "vpn")],
        )
        self.assertEqual(diff_snapshots(None, after)["origin_changes"], [])


class RouteOriginPreservationTestCase(unittest.TestCase):
    def make(self, root, clients):
        path = Path(root) / "clients.json"
        path.write_text(json.dumps(configuration(clients)), encoding="utf-8")
        history = RoutingHistoryStore(Path(root) / "data/tunnelboard.sqlite3")
        repository = ConfigRepository(path, history)
        repository.initialize_history()
        return path, history, repository

    def test_add_and_remove_preserve_other_routes_and_order(self):
        with tempfile.TemporaryDirectory() as root:
            path, _history, repository = self.make(root, [client("alpha", 1, MIXED_ROUTES)])
            service = RouteService(repository)
            service.add("alpha", "network", "10.60.0.0/24")
            self.assertEqual(stored_routes(path, "alpha")[:-1], list(MIXED_ROUTES))
            service.remove("alpha", "network", "10.30.0.0/24")
            expected = [route for route in MIXED_ROUTES if route["value"] != "10.30.0.0/24"]
            self.assertEqual(stored_routes(path, "alpha")[:-1], expected)

    def test_adding_an_equal_route_makes_it_manual_without_duplicates(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make(root, [client("alpha", 1, MIXED_ROUTES)])
            RouteService(repository).add("alpha", "network", "10.20.0.0/16")
            expected = [dict(route) for route in MIXED_ROUTES]
            expected[0].pop("origin")
            # The operator's explicit add wins: same place, now a route added by you.
            self.assertEqual(stored_routes(path, "alpha"), expected)
            self.assertEqual(history.latest().action, "route_added")

    def test_editing_a_vpn_route_makes_it_manual_and_preserves_the_rest(self):
        with tempfile.TemporaryDirectory() as root:
            path, _history, repository = self.make(root, [client("alpha", 1, MIXED_ROUTES)])
            RouteService(repository).replace(
                "alpha", "network", "10.20.0.0/16", "network", "10.21.0.0/16"
            )
            routes = stored_routes(path, "alpha")
            self.assertEqual(routes[-1], {"type": "network", "value": "10.21.0.0/16"})
            self.assertEqual(routes[:-1], list(MIXED_ROUTES[1:]))

    def test_transfer_preserves_origin_of_remaining_routes(self):
        with tempfile.TemporaryDirectory() as root:
            path, _history, repository = self.make(
                root,
                [client("alpha", 1, MIXED_ROUTES), client("beta", 2, ())],
            )
            RouteService(repository).add("beta", "network", "10.20.1.0/24", transfer=True)
            alpha = stored_routes(path, "alpha")
            pieces = [route for route in alpha if route["value"].startswith("10.20.")]
            self.assertEqual([route for route in alpha if route not in pieces], list(MIXED_ROUTES[1:]))
            self.assertTrue(pieces)
            self.assertTrue(all(route.get("origin") == "vpn" for route in pieces))
            self.assertEqual(stored_routes(path, "beta"), [{"type": "network", "value": "10.20.1.0/24"}])

    def test_routing_history_restore_brings_origins_back_in_order(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make(root, [client("alpha", 1, MIXED_ROUTES)])
            original = history.latest()
            self.assertIn("origin", json.dumps(original.snapshot))
            current = repository.read()
            current["clients"][0]["routes"] = [{"type": "network", "value": "10.99.0.0/24"}]
            repository.replace(current, action="route_edited")
            review = RouteChangeReviewService(
                repository,
                history,
                active_connections=lambda _clients: (),
                credential_store=MemoryCredentialStore(),
                provider_info=lambda: {"ready": True},
                route_status=lambda: {},
            )
            review.restore(original.id, history.latest().id)
            self.assertEqual(stored_routes(path, "alpha"), list(MIXED_ROUTES))
            self.assertEqual(
                canonical_snapshot(repository.read()), original.snapshot
            )

    def test_restore_leaves_untouched_connections_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as root:
            alpha = client("alpha", 1, MIXED_ROUTES)
            alpha["services"] = []
            beta = client("beta", 2, [{"type": "network", "value": "10.70.0.0/24"}])
            beta["services"] = []
            path, history, repository = self.make(root, [alpha, beta])
            original = history.latest()
            before = json.loads(path.read_text(encoding="utf-8"))
            current = repository.read()
            current["clients"][0]["routes"] = [{"type": "network", "value": "10.99.0.0/24"}]
            repository.replace(current, action="route_edited")
            review = RouteChangeReviewService(
                repository,
                history,
                active_connections=lambda _clients: (),
                credential_store=MemoryCredentialStore(),
                provider_info=lambda: {"ready": True},
                route_status=lambda: {},
            )
            review.restore(original.id, history.latest().id)
            after = json.loads(path.read_text(encoding="utf-8"))
            # The connection outside the change keeps every key, defaults included,
            # and the restored one keeps its default-valued keys too.
            self.assertEqual(after["clients"][1], before["clients"][1])
            self.assertEqual(after["clients"][0], before["clients"][0])

    def test_export_and_archive_parse_preserve_origin(self):
        with tempfile.TemporaryDirectory() as root:
            _path, _history, repository = self.make(root, [client("alpha", 1, MIXED_ROUTES)])
            (Path(root) / "clients").mkdir()
            service = ConnectionArchiveService(
                repository, Path(root) / "clients", MemoryCredentialStore()
            )
            exported = service.export(("alpha",), False)
            routes = json.loads(exported["content"])["connections"][0]["configuration"]["routes"]
            self.assertEqual(routes, list(MIXED_ROUTES))
            parsed = service.parse(exported["content"].encode("utf-8"))
            self.assertEqual(parsed.connections[0].configuration["routes"], list(MIXED_ROUTES))


if __name__ == "__main__":
    unittest.main()
