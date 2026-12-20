# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path

from tunnelboard.core import load_settings
from tunnelboard.errors import RouteConflictError, TunnelBoardError
from tunnelboard.routes import RouteService, client_routes, normalize_routes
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


def client(name, index, domains=None, subnets=None, aliases=None):
    alias_by_address = {
        item["address"]: item["name"] for item in (aliases or [])
    }
    routes = [
        {"type": "domain", "value": value} for value in (domains or [])
    ]
    routes.extend(
        {
            "type": "ip" if value.endswith(("/32", "/128")) else "network",
            "value": value.split("/", 1)[0]
            if value.endswith(("/32", "/128"))
            else value,
            **(
                {"alias": alias_by_address[value.split("/", 1)[0]]}
                if value.split("/", 1)[0] in alias_by_address
                else {}
            ),
        }
        for value in (subnets or [])
    )
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": routes,
        "internal_dns": "10.0.0.53" if domains else None,
        "test_hosts": [],
        "databases": [],
    }


class RouteServiceTestCase(unittest.TestCase):
    def make_service(self, temporary, clients):
        path = Path(temporary) / "clients.json"
        path.write_text(json.dumps(configuration(clients)), encoding="utf-8")
        return path, RouteService(ConfigRepository(path))

    def test_client_without_routes_is_valid_for_onboarding(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, _service = self.make_service(temporary, [client("new-vpn", 1)])
            settings = load_settings(path)
            self.assertEqual(settings.clients[0].domains, ())
            self.assertEqual(settings.clients[0].subnets, ())

    def test_legacy_route_arrays_are_rejected_instead_of_migrated(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "clients.json"
            legacy = client("alpha", 1)
            legacy.pop("routes")
            legacy["subnets"] = ["198.51.100.0/24"]
            path.write_text(json.dumps(configuration([legacy])), encoding="utf-8")

            with self.assertRaisesRegex(TunnelBoardError, "subnets is no longer supported"):
                load_settings(path)

    def test_ip_and_range_are_normalized(self):
        self.assertEqual(normalize_routes("ip", "10.0.0.7")[0].value, "10.0.0.7/32")
        self.assertEqual(
            normalize_routes("ip", "10.0.0.7/32")[0].value,
            "10.0.0.7/32",
        )
        summarized = normalize_routes("network", "10.0.0.1", "10.0.0.6")
        self.assertEqual(
            [route.value for route in summarized],
            ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"],
        )
        with self.assertRaisesRegex(TunnelBoardError, "host bits"):
            normalize_routes("network", "10.0.0.1/24")

        aliased = normalize_routes("ip", "10.0.0.7", alias="ServiceName.Internal")
        self.assertEqual(aliased[0].alias, "servicename.internal")
        with self.assertRaisesRegex(TunnelBoardError, "only for IP routes"):
            normalize_routes("network", "10.0.0.0/24", alias="service.internal")

    def test_ip_alias_is_persisted_listed_and_removed_with_its_route(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(temporary, [client("alpha", 1)])

            service.add("alpha", "ip", "10.0.0.7", alias="database.internal")
            settings = load_settings(path)
            route = service.preview("alpha", "ip", "10.0.0.7", alias="database.internal")

            self.assertEqual(route.routes[0].alias, "database.internal")
            self.assertEqual(settings.clients[0].aliases[0].name, "database.internal")
            self.assertEqual(
                json.loads(path.read_text(encoding="utf-8"))["clients"][0]["routes"],
                [
                    {
                        "type": "ip",
                        "value": "10.0.0.7",
                        "alias": "database.internal",
                    }
                ],
            )

            service.remove("alpha", "ip", "10.0.0.7")
            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(document["clients"][0]["routes"], [])

    def test_network_type_is_persisted_even_for_one_address(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(temporary, [client("alpha", 1)])

            service.add("alpha", "network", "198.51.100.0")

            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                document["clients"][0]["routes"],
                [{"type": "network", "value": "198.51.100.0/32"}],
            )
            parsed = load_settings(path).clients[0]
            self.assertEqual(client_routes(parsed)[0].kind, "network")

    def test_ip_alias_conflicts_with_another_clients_domain(self):
        with tempfile.TemporaryDirectory() as temporary:
            _path, service = self.make_service(
                temporary,
                [client("alpha", 1, domains=["*.corp.internal"]), client("beta", 2)],
            )

            preview = service.preview(
                "beta", "ip", "10.1.0.8", alias="database.corp.internal"
            )

            self.assertEqual(preview.conflicts[0]["requested"], "database.corp.internal")
            self.assertEqual(preview.conflicts[0]["owner"], "alpha")

    def test_preview_shows_domain_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            _path, service = self.make_service(
                temporary,
                [client("alpha", 1, domains=["*.corp.example"]), client("beta", 2)],
            )
            preview = service.preview("beta", "domain", "apps.corp.example")
            self.assertEqual(preview.routes[0].value, "apps.corp.example")
            self.assertEqual(preview.conflicts[0]["owner"], "alpha")

    def test_exact_and_wildcard_domains_remain_distinct(self):
        exact = normalize_routes("domain", "Apps.Corp.Example.")
        wildcard = normalize_routes("domain", "*.Apps.Corp.Example.")

        self.assertEqual(exact[0].value, "apps.corp.example")
        self.assertEqual(wildcard[0].value, "*.apps.corp.example")

        with tempfile.TemporaryDirectory() as temporary:
            _path, service = self.make_service(
                temporary,
                [client("alpha", 1, domains=["corp.example"]), client("beta", 2)],
            )
            preview = service.preview("beta", "domain", "api.corp.example")
            self.assertEqual(preview.conflicts, ())

    def test_exact_aliases_do_not_claim_each_others_subdomains(self):
        with tempfile.TemporaryDirectory() as temporary:
            _path, service = self.make_service(
                temporary,
                [
                    client(
                        "alpha",
                        1,
                        subnets=["10.0.0.1/32"],
                        aliases=[
                            {"name": "corp.example", "address": "10.0.0.1"}
                        ],
                    )
                ],
            )

            preview = service.preview(
                "alpha", "ip", "10.0.0.2", alias="api.corp.example"
            )

            self.assertEqual(preview.conflicts, ())

    def test_overlapping_ip_is_rejected_without_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary,
                [client("alpha", 1, subnets=["10.0.0.0/24"]), client("beta", 2)],
            )
            before = path.read_bytes()
            with self.assertRaises(RouteConflictError) as raised:
                service.add("beta", "ip", "10.0.0.8")
            self.assertEqual(raised.exception.owner, "alpha")
            self.assertEqual(path.read_bytes(), before)

    def test_explicit_transfer_splits_the_previous_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary,
                [client("alpha", 1, subnets=["10.0.0.0/24"]), client("beta", 2)],
            )
            service.add("beta", "network", "10.0.0.0/25", transfer=True)
            document = json.loads(path.read_text(encoding="utf-8"))
            alpha = document["clients"][0]
            beta = document["clients"][1]
            self.assertEqual(
                alpha["routes"], [{"type": "network", "value": "10.0.0.128/25"}]
            )
            self.assertEqual(
                beta["routes"], [{"type": "network", "value": "10.0.0.0/25"}]
            )

    def test_explicit_ip_transfer_removes_the_previous_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary,
                [
                    client(
                        "alpha",
                        1,
                        subnets=["10.0.0.8/32"],
                        aliases=[{"name": "old.internal", "address": "10.0.0.8"}],
                    ),
                    client("beta", 2),
                ],
            )

            service.add(
                "beta",
                "ip",
                "10.0.0.8",
                alias="new.internal",
                transfer=True,
            )
            document = json.loads(path.read_text(encoding="utf-8"))

            self.assertEqual(document["clients"][0]["routes"], [])
            self.assertEqual(
                document["clients"][1]["routes"],
                [{"type": "ip", "value": "10.0.0.8", "alias": "new.internal"}],
            )

    def test_alias_transfer_preserves_an_unrelated_ip_route(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary,
                [
                    client(
                        "alpha",
                        1,
                        subnets=["10.0.0.8/32"],
                        aliases=[{"name": "service.internal", "address": "10.0.0.8"}],
                    ),
                    client("beta", 2),
                ],
            )

            service.add("beta", "domain", "service.internal", transfer=True)

            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                document["clients"][0]["routes"],
                [{"type": "ip", "value": "10.0.0.8"}],
            )
            self.assertEqual(
                document["clients"][1]["routes"],
                [{"type": "domain", "value": "service.internal"}],
            )

    def service_client(self):
        owner = client("alpha", 1, subnets=["10.20.0.0/24"])
        owner["services"] = [
            {
                "id": "svc_0000000000000001",
                "name": "Console",
                "protocol": "https",
                "host": "10.20.0.5",
                "port": 443,
                "path": None,
                "action": "open",
                "probe_interval_seconds": None,
            }
        ]
        return owner

    def test_a_route_a_service_depends_on_can_be_edited_removed_and_transferred(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(temporary, [self.service_client()])
            service.replace("alpha", "network", "10.20.0.0/24", "network", "10.20.0.0/16")
            stored = json.loads(path.read_text())["clients"][0]["services"][0]
            self.assertNotEqual(stored.get("routing_pending"), True)

            service.replace("alpha", "network", "10.20.0.0/16", "network", "10.30.0.0/16")
            stored = json.loads(path.read_text())["clients"][0]["services"][0]
            self.assertTrue(stored["routing_pending"])

        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(temporary, [self.service_client()])
            service.remove("alpha", "network", "10.20.0.0/24")
            self.assertTrue(json.loads(path.read_text())["clients"][0]["services"][0]["routing_pending"])

        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary, [self.service_client(), client("bravo", 2)]
            )
            service.add("bravo", "network", "10.20.0.0/24", transfer=True)
            alpha = json.loads(path.read_text())["clients"][0]
            self.assertTrue(alpha["services"][0]["routing_pending"])

    def test_a_domain_another_client_routes_through_a_service_is_a_conflict(self):
        with tempfile.TemporaryDirectory() as temporary:
            owner = client("alpha", 1, domains=["*.example.com"])
            owner["test_hosts"] = ["app.example.org"]
            _path, service = self.make_service(temporary, [owner, client("bravo", 2)])
            preview = service.preview("bravo", "domain", "app.example.org")
            self.assertEqual(preview.conflicts[0]["owner"], "alpha")

    def test_remove_requires_exact_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary, [client("alpha", 1, subnets=["10.0.0.7/32"])]
            )
            service.remove("alpha", "ip", "10.0.0.7")
            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(document["clients"][0]["routes"], [])
            with self.assertRaisesRegex(TunnelBoardError, "not owned"):
                service.remove("alpha", "ip", "10.0.0.7")

    def test_route_edit_replaces_ip_and_alias_atomically(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary,
                [
                    client(
                        "alpha",
                        1,
                        subnets=["10.0.0.7/32"],
                        aliases=[{"name": "old.internal", "address": "10.0.0.7"}],
                    )
                ],
            )

            preview = service.preview_replace(
                "alpha",
                "ip",
                "10.0.0.7/32",
                "ip",
                "10.0.0.8",
                alias="new.internal",
            )
            self.assertEqual(preview.conflicts, ())

            service.replace(
                "alpha",
                "ip",
                "10.0.0.7/32",
                "ip",
                "10.0.0.8",
                alias="new.internal",
            )
            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                document["clients"][0]["routes"],
                [{"type": "ip", "value": "10.0.0.8", "alias": "new.internal"}],
            )

    def test_route_edit_persists_a_type_change_and_new_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary, [client("alpha", 1, subnets=["198.51.100.0/32"])]
            )

            service.replace(
                "alpha",
                "ip",
                "198.51.100.0",
                "network",
                "198.51.100.0/24",
            )

            document = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                document["clients"][0]["routes"],
                [{"type": "network", "value": "198.51.100.0/24"}],
            )
            self.assertEqual(client_routes(load_settings(path).clients[0])[0].kind, "network")

    def test_conflicting_route_edit_preserves_the_original(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, service = self.make_service(
                temporary,
                [
                    client("alpha", 1, subnets=["10.0.0.0/24"]),
                    client("beta", 2, subnets=["10.1.0.0/24"]),
                ],
            )
            before = path.read_bytes()

            with self.assertRaises(RouteConflictError):
                service.replace(
                    "beta",
                    "network",
                    "10.1.0.0/24",
                    "ip",
                    "10.0.0.8",
                )

            self.assertEqual(path.read_bytes(), before)

    def test_invalid_atomic_replacement_preserves_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, _service = self.make_service(temporary, [client("alpha", 1)])
            repository = ConfigRepository(path)
            before = path.read_bytes()
            invalid = configuration([client("alpha", 1), client("alpha", 2)])
            with self.assertRaisesRegex(TunnelBoardError, "duplicate client"):
                repository.replace(invalid)
            self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
