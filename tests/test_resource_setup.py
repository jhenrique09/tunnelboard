# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path

from tunnelboard.application_models import FavoriteServiceInput, FirstResourceSetupInput, RouteInput
from tunnelboard.core import parse_clients
from tunnelboard.errors import RouteConflictError, TunnelBoardError
from tunnelboard.resource_setup import FirstResourceSetupService, ResourceVerificationStore, derive_resource_setup_state
from tunnelboard.routing_history import RoutingHistoryStore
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


def client(name, index, routes=None):
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": routes or [],
        "test_hosts": [],
        "databases": [],
    }


class FirstResourceSetupServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.path = self.root / "clients.json"
        self.path.write_text(
            json.dumps(configuration([client("customer-a", 1), client("customer-b", 2)])),
            encoding="utf-8",
        )
        self.history = RoutingHistoryStore(self.root / "history.sqlite3")
        self.repository = ConfigRepository(self.path, self.history)
        self.repository.initialize_history()
        self.service = FirstResourceSetupService(
            self.repository,
            self.history,
            pending=lambda: True,
            local_networks=lambda: (),
        )

    def tearDown(self):
        self.temporary.cleanup()

    def request(self, kind, value, **kwargs):
        return FirstResourceSetupInput(RouteInput(kind, value, **kwargs))

    def test_preview_normalizes_every_route_shape_and_destination(self):
        exact = self.service.preview(
            "customer-a",
            FirstResourceSetupInput(
                RouteInput("domain", "App.Example.COM."),
                "https://app.example.com/status",
            ),
        )
        wildcard = self.service.preview(
            "customer-a", self.request("domain", "*.Apps.Example.com.")
        )
        address = self.service.preview(
            "customer-a",
            FirstResourceSetupInput(RouteInput("ip", "192.0.2.10"), "192.0.2.10", 443),
        )
        network = self.service.preview(
            "customer-a", self.request("network", "198.51.100.0/24")
        )
        address_range = self.service.preview(
            "customer-a", self.request("network", "203.0.113.1", end="203.0.113.6")
        )

        self.assertEqual(exact["routes"][0]["value"], "app.example.com")
        self.assertEqual(exact["destination"]["port"], 443)
        self.assertEqual(wildcard["routes"][0]["value"], "*.apps.example.com")
        self.assertEqual(address["routes"][0]["value"], "192.0.2.10/32")
        self.assertEqual(network["routes"][0]["value"], "198.51.100.0/24")
        self.assertEqual(
            [item["value"] for item in address_range["routes"]],
            ["203.0.113.1/32", "203.0.113.2/31", "203.0.113.4/31", "203.0.113.6/32"],
        )

    def test_dns_and_local_overlap_are_validated_in_preview(self):
        service = FirstResourceSetupService(
            self.repository,
            self.history,
            pending=lambda: True,
            local_networks=lambda: (__import__("ipaddress").ip_network("192.0.2.0/24"),),
        )
        preview = service.preview(
            "customer-a",
            FirstResourceSetupInput(
                RouteInput("network", "192.0.2.0/25"),
                internal_dns="2001:db8::53",
            ),
        )
        self.assertEqual(preview["internal_dns"], "2001:db8::53")
        self.assertEqual(preview["local_overlaps"][0]["local_network"], "192.0.2.0/24")
        with self.assertRaisesRegex(TunnelBoardError, "internal DNS"):
            service.preview(
                "customer-a",
                FirstResourceSetupInput(
                    RouteInput("domain", "app.example.com"), internal_dns="resolver.example.com"
                ),
            )

    def test_conflict_refusal_then_explicit_transfer_is_atomic_and_revisioned(self):
        document = configuration(
            [
                client(
                    "customer-a", 1,
                    [{"type": "domain", "value": "*.example.com"}],
                ),
                client("customer-b", 2),
            ]
        )
        self.path.write_text(json.dumps(document), encoding="utf-8")
        self.history = RoutingHistoryStore(self.root / "transfer.sqlite3")
        self.repository = ConfigRepository(self.path, self.history)
        before = self.repository.initialize_history()
        service = FirstResourceSetupService(
            self.repository, self.history, pending=lambda: True, local_networks=lambda: ()
        )
        request = FirstResourceSetupInput(
            RouteInput("domain", "app.example.com"),
            "app.example.com",
            443,
            "10.0.0.53",
        )
        original = self.path.read_text(encoding="utf-8")
        with self.assertRaises(RouteConflictError):
            service.save("customer-b", request)
        self.assertEqual(self.path.read_text(encoding="utf-8"), original)

        saved = service.save(
            "customer-b",
            FirstResourceSetupInput(
                RouteInput("domain", "app.example.com", transfer=True),
                "app.example.com",
                443,
                "10.0.0.53",
            ),
        )
        current = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertNotEqual(saved["revision_id"], before.id)
        self.assertTrue(saved["activation_pending"])
        self.assertEqual(saved["transfers"][0]["from_connection"], "customer-a")
        self.assertEqual(current["clients"][0]["routes"], [])
        self.assertEqual(current["clients"][1]["internal_dns"], "10.0.0.53")
        self.assertEqual(
            current["clients"][1]["resource_setup"]["destination"]["host"],
            "app.example.com",
        )
        self.assertEqual(self.history.latest().action, "first_resource_configured")

    def test_failed_service_validation_rolls_back_all_fields(self):
        original = self.path.read_text(encoding="utf-8")
        with self.assertRaisesRegex(TunnelBoardError, r"services\[0\]\.name"):
            self.service.save(
                "customer-a",
                FirstResourceSetupInput(
                    RouteInput("domain", "app.example.com"),
                    "app.example.com",
                    443,
                    "10.0.0.53",
                    FavoriteServiceInput(
                        "", "https", "app.example.com", 443, "/status", "open"
                    ),
                ),
            )
        self.assertEqual(self.path.read_text(encoding="utf-8"), original)

    def test_route_dns_and_named_service_are_saved_in_one_transaction(self):
        request = FirstResourceSetupInput(
            RouteInput("domain", "app.example.com"),
            "https://app.example.com/status",
            None,
            "10.0.0.53",
            FavoriteServiceInput(
                "Operations portal",
                "https",
                "app.example.com",
                443,
                "/status",
                "open",
            ),
        )
        preview = self.service.preview("customer-a", request)
        saved = self.service.save("customer-a", request)
        owner = parse_clients(self.repository.read()["clients"])[0]

        self.assertIn("services", preview["changed_fields"])
        self.assertEqual(owner.domains, ("app.example.com",))
        self.assertEqual(owner.internal_dns, "10.0.0.53")
        self.assertEqual(owner.services[0].name, "Operations portal")
        self.assertEqual(saved["service"]["host"], "app.example.com")
        self.assertTrue(saved["service"]["routing_complete"])


    def test_omitted_internal_dns_keeps_the_saved_resolver(self):
        self.service.save(
            "customer-a",
            FirstResourceSetupInput(
                RouteInput("domain", "app.example.com"), internal_dns="10.0.0.53"
            ),
        )
        request = FirstResourceSetupInput(RouteInput("domain", "api.example.com"))

        preview = self.service.preview("customer-a", request)
        saved = self.service.save("customer-a", request)
        owner = parse_clients(self.repository.read()["clients"])[0]

        self.assertEqual(preview["internal_dns"], "10.0.0.53")
        self.assertNotIn("internal_dns", preview["changed_fields"])
        self.assertEqual(preview["removed_fields"], [])
        self.assertEqual(saved["internal_dns"], "10.0.0.53")
        self.assertEqual(owner.internal_dns, "10.0.0.53")

    def test_empty_internal_dns_clears_the_resolver_and_preview_reports_it(self):
        self.service.save(
            "customer-a",
            FirstResourceSetupInput(
                RouteInput("domain", "app.example.com"),
                "app.example.com",
                443,
                "10.0.0.53",
            ),
        )
        request = FirstResourceSetupInput(
            RouteInput("domain", "app.example.com"), internal_dns=""
        )

        preview = self.service.preview("customer-a", request)
        saved = self.service.save("customer-a", request)
        owner = parse_clients(self.repository.read()["clients"])[0]

        self.assertIsNone(preview["internal_dns"])
        self.assertIn("internal_dns", preview["changed_fields"])
        self.assertIn("setup_destination", preview["changed_fields"])
        self.assertEqual(
            preview["removed_fields"], ["internal_dns", "setup_destination"]
        )
        self.assertIsNone(saved["internal_dns"])
        self.assertIsNone(owner.internal_dns)


class ResourceVerificationStoreTestCase(unittest.TestCase):
    def test_latest_result_is_bound_to_a_route_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = ResourceVerificationStore(Path(temporary) / "data.sqlite3")
            recorded = store.record(
                "customer-a",
                "revision-a",
                {"input_kind": "domain", "host": "app.example.com", "port": 443},
                "reachable",
            )
            self.assertEqual(store.latest("customer-a"), recorded)
            self.assertNotEqual(recorded["revision_id"], "revision-b")

    def test_setup_states_are_derived_and_old_success_does_not_verify(self):
        destination = {"host": "app.example.com", "port": 443}
        success = {
            "revision_id": "revision-a",
            "outcome": "reachable",
            "destination": destination,
        }
        self.assertEqual(
            derive_resource_setup_state(
                route_count=0, has_services=False, routes_pending=False,
                destination=None, last_test=None, current_revision_id="revision-a",
            )[0],
            "needs_destination",
        )
        self.assertEqual(
            derive_resource_setup_state(
                route_count=1, has_services=False, routes_pending=True,
                destination=destination, last_test=None, current_revision_id="revision-a",
            )[0],
            "routes_pending",
        )
        self.assertEqual(
            derive_resource_setup_state(
                route_count=1, has_services=False, routes_pending=False,
                destination=destination, last_test=success, current_revision_id="revision-a",
            )[0],
            "verified",
        )
        state, current = derive_resource_setup_state(
            route_count=1, has_services=False, routes_pending=False,
            destination=destination, last_test=success, current_revision_id="revision-b",
        )
        self.assertEqual(state, "ready_to_test")
        self.assertFalse(current)
        changed_destination_state, changed_destination_current = derive_resource_setup_state(
            route_count=1, has_services=False, routes_pending=False,
            destination={"host": "other.example.com", "port": 443},
            last_test=success, current_revision_id="revision-a",
        )
        self.assertEqual(changed_destination_state, "ready_to_test")
        self.assertFalse(changed_destination_current)
        self.assertEqual(
            derive_resource_setup_state(
                route_count=1, has_services=False, routes_pending=False,
                destination=None, last_test=None, current_revision_id="revision-b",
            )[0],
            "configured_unverified",
        )

    def test_persisted_destination_metadata_is_strictly_allowlisted(self):
        configured = client("customer-a", 1)
        configured["resource_setup"] = {
            "destination": {
                "input_kind": "domain",
                "host": "app.example.com",
                "port": 443,
                "scheme": None,
                "display_target": "app.example.com",
            }
        }
        self.assertEqual(parse_clients([configured])[0].name, "customer-a")
        configured["resource_setup"]["destination"]["query"] = "secret"
        with self.assertRaisesRegex(TunnelBoardError, "fields are invalid"):
            parse_clients([configured])


if __name__ == "__main__":
    unittest.main()
