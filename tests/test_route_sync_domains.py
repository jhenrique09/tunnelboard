# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""DNS suffixes a VPN announces, reviewed and saved beside its networks."""

from __future__ import annotations

import tempfile
import unittest

from tunnelboard.errors import RouteSyncRejectedError, TunnelBoardError
from tunnelboard.route_sync import validate_routes_document

try:
    from tests.route_sync_support import client, make_service, routes_document, stored_routes, summary_of
except ImportError:  # discovered with tests/ as the top-level directory
    from route_sync_support import client, make_service, routes_document, stored_routes, summary_of


NETWORK = {"type": "network", "value": "10.20.0.0/16", "origin": "vpn"}


class DomainSyncTestCase(unittest.TestCase):
    def service(self, clients, document):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path, _history, _repository, service, offers = make_service(
            temporary.name, clients
        )
        self.offer(service, offers, document)
        self.offers = offers
        return service

    def offer(self, service, offers, document):
        offers.set("customer-a", document)
        service.check("customer-a", summary_of(document))

    def rows(self, service):
        return {row["network"]: row for row in service.review("customer-a")["rows"]}

    def save(self, service, **changes):
        review = service.review("customer-a")
        return service.save(
            "customer-a",
            expected_fingerprint=review["expected_fingerprint"],
            expected_revision=review["expected_revision"],
            **changes,
        )

    def test_an_announced_domain_is_proposed_and_saved_as_a_vpn_route(self):
        service = self.service(
            [client("customer-a", 1)],
            routes_document(["10.20.0.0/16"], domains=["corp.example.com"]),
        )
        row = self.rows(service)["*.corp.example.com"]
        self.assertEqual((row["type"], row["kind"], row["selected"]), ("new", "domain", True))
        self.save(service, add=["*.corp.example.com", "10.20.0.0/16"])
        self.assertEqual(
            stored_routes(self.path, "customer-a"),
            [
                {"type": "domain", "value": "*.corp.example.com", "origin": "vpn"},
                NETWORK,
            ],
        )
        self.assertEqual(self.rows(service)["*.corp.example.com"]["type"], "vpn_current")
        self.assertEqual(service.summary("customer-a")["status"], "in_sync")

    def test_a_domain_another_connection_routes_is_a_conflict(self):
        service = self.service(
            [
                client("customer-a", 1),
                client("customer-b", 2, [{"type": "domain", "value": "app.corp.example.com"}]),
            ],
            routes_document(["10.20.0.0/16"], domains=["corp.example.com"]),
        )
        row = self.rows(service)["*.corp.example.com"]
        self.assertEqual((row["type"], row["selected"]), ("new_conflict", False))
        self.assertEqual(row["conflict"]["owner"], "customer-b")
        with self.assertRaises(RouteSyncRejectedError):
            self.save(service, add=["*.corp.example.com"])

    def test_a_manual_domain_route_is_left_alone(self):
        manual = {"type": "domain", "value": "*.example.com"}
        service = self.service(
            [client("customer-a", 1, [manual])],
            routes_document(["10.20.0.0/16"], domains=["corp.example.com"]),
        )
        row = self.rows(service)["*.corp.example.com"]
        self.assertEqual(
            (row["type"], row["covered_by"]), ("covered_by_manual", "*.example.com")
        )
        self.assertEqual(stored_routes(self.path, "customer-a"), [manual])

    def test_a_withdrawn_domain_is_proposed_for_removal_only_while_the_vpn_offers_something(self):
        saved = {"type": "domain", "value": "*.corp.example.com", "origin": "vpn"}
        service = self.service(
            [client("customer-a", 1, [saved, NETWORK])], routes_document(["10.20.0.0/16"])
        )
        self.assertEqual(self.rows(service)["*.corp.example.com"]["type"], "withdrawn")
        self.offer(service, self.offers, routes_document([]))
        self.assertEqual(self.rows(service)["*.corp.example.com"]["type"], "vpn_current")
        self.offer(service, self.offers, routes_document(["10.20.0.0/16"]))
        self.save(service, remove=["*.corp.example.com"])
        self.assertEqual(stored_routes(self.path, "customer-a"), [NETWORK])

    def test_a_full_tunnel_still_proposes_its_domains(self):
        service = self.service(
            [client("customer-a", 1)],
            routes_document([], full_tunnel=True, domains=["corp.example.com"]),
        )
        summary = service.summary("customer-a")
        self.assertEqual((summary["status"], summary["domain_count"]), ("first_sync", 1))
        self.save(service, add=["*.corp.example.com"])
        self.assertEqual(service.summary("customer-a")["status"], "full_tunnel")

    def test_ignoring_keeping_and_managing_work_for_domains(self):
        service = self.service(
            [client("customer-a", 1)],
            routes_document(["10.20.0.0/16"], domains=["corp.example.com"]),
        )
        self.save(service, ignore=["*.corp.example.com"])
        self.assertEqual(self.rows(service)["*.corp.example.com"]["type"], "ignored")
        service.restore_ignored("customer-a", ["*.corp.example.com"])
        self.save(service, add=["*.corp.example.com"])

        def change(origin):
            revision = service.review("customer-a")["expected_revision"]
            service.origin_set(
                "customer-a", "*.corp.example.com", origin, expected_revision=revision
            )

        change("manual")
        self.assertEqual(
            stored_routes(self.path, "customer-a"),
            [{"type": "domain", "value": "*.corp.example.com"}],
        )
        self.assertTrue(self.rows(service)["*.corp.example.com"]["manageable"])
        change("vpn")
        self.assertEqual(self.rows(service)["*.corp.example.com"]["type"], "vpn_current")

    def test_a_domain_that_covers_a_registry_is_refused_by_the_host(self):
        document = routes_document(["10.20.0.0/16"], domains=["com.br"])
        with self.assertRaises(TunnelBoardError):
            validate_routes_document(document)


if __name__ == "__main__":
    unittest.main()
