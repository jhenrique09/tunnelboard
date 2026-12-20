# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Host-side route synchronization: validation, classification, saves, detection."""

import ipaddress
import json
import random
import tempfile
import threading
import unittest

try:
    from tests.route_sync_support import (
        FakeClock, Offers, client, make_service, routes_document, stored_routes, summary_of,
    )
except ImportError:  # discovered with tests/ as the top-level directory
    from route_sync_support import (  # type: ignore[no-redef]
        FakeClock, Offers, client, make_service, routes_document, stored_routes, summary_of,
    )

from tunnelboard.core import parse_clients
from tunnelboard.errors import RouteSyncRejectedError, RouteSyncStaleError, TunnelBoardError
from tunnelboard.route_sync import (
    ROW_IGNORED,
    ROW_COVERED_BY_MANUAL,
    ROW_MANUAL_UNOFFERED,
    ROW_NEW,
    ROW_NEW_CONFLICT,
    ROW_VPN_CURRENT,
    ROW_WITHDRAWN,
    OfferSnapshot,
    apply_sync_to_routes,
    classify,
    clear_origins,
    manual_subsequence,
    validate_routes_document,
)
from tunnelboard.route_sync_service import (
    AUTOMATIC_REMOVAL_DELAY_SECONDS,
    NOTIFICATION_MIN_INTERVAL_SECONDS,
)


VPN = "vpn"


def net(value):
    return ipaddress.ip_network(value)


def snapshot(networks, **options):
    return validate_routes_document(routes_document(networks, **options))


def parsed(*clients):
    return parse_clients([client(*item) for item in clients])


def rows_by_type(classification):
    result = {}
    for row in classification.rows:
        result.setdefault(row.type, []).append(row.network)
    return result


class RoutesDocumentValidationTestCase(unittest.TestCase):
    def test_valid_document_is_renormalized_and_collapsed(self):
        offer = snapshot(["10.20.0.0/16", "10.20.5.0/24", "10.30.0.0/24"])
        self.assertEqual([str(item) for item in offer.networks], ["10.20.0.0/16", "10.30.0.0/24"])
        self.assertEqual([str(item) for item in offer.covered], ["10.20.5.0/24"])
        self.assertEqual(offer.count, 2)

    def test_unsafe_networks_are_filtered_again_on_the_host(self):
        document = routes_document(["10.20.0.0/16"])
        unsafe = ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "fe80::/64", "ff00::/8"]
        document["networks"].extend(unsafe)
        offer = validate_routes_document(document, verify_fingerprint=False)
        self.assertEqual([str(item) for item in offer.offered], ["10.20.0.0/16"])

    def test_wide_networks_overlapping_reserved_ranges_are_refused(self):
        document = routes_document(["10.20.0.0/16"])
        # Each starts outside a reserved range but contains one: loopback,
        # link-local, multicast, and the IPv6 loopback.
        wide = ["96.0.0.0/3", "160.0.0.0/3", "192.0.0.0/2", "::/3"]
        document["networks"].extend(wide)
        offer = validate_routes_document(document, verify_fingerprint=False)
        self.assertEqual([str(item) for item in offer.offered], ["10.20.0.0/16"])

    def test_default_routes_mark_a_full_tunnel_and_are_never_offered(self):
        document = routes_document(["10.20.0.0/16"])
        document["networks"].extend(["0.0.0.0/1", "128.0.0.0/1"])
        offer = validate_routes_document(document, verify_fingerprint=False)
        self.assertTrue(offer.full_tunnel)
        self.assertEqual([str(item) for item in offer.offered], ["10.20.0.0/16"])

    def test_malformed_documents_are_rejected(self):
        base = routes_document(["10.20.0.0/16"])
        cases = {
            "extra field": {**base, "interface": "tun0"},
            "missing field": {key: value for key, value in base.items() if key != "pool"},
            "version": {**base, "contract_version": "2"},
            "state": {**base, "state": "connected"},
            "sha": {**base, "sha256": "XYZ"},
            "count": {**base, "count": -1},
            "boolean count": {**base, "count": True},
            "flags": {**base, "full_tunnel": "no"},
            "host bits": {**base, "networks": ["10.20.0.1/16"]},
            "not a list": {**base, "networks": "10.20.0.0/16"},
            "too long": {**base, "networks": ["10.20.0.0/16" + " " * 40]},
            "too many pool": {**base, "pool": ["10.8.0.0/24", "10.9.0.0/24", "fd00::/64"]},
            "fingerprint mismatch": {**base, "networks": ["10.21.0.0/16"]},
        }
        for label, document in cases.items():
            with self.subTest(label):
                with self.assertRaises(TunnelBoardError):
                    validate_routes_document(document)
        with self.assertRaises(TunnelBoardError):
            validate_routes_document(["10.20.0.0/16"])

    def test_bound_is_enforced(self):
        networks = [f"10.{index // 256}.{index % 256}.0/24" for index in range(513)]
        document = routes_document(networks[:512], truncated=True)
        document["networks"] = networks
        with self.assertRaises(TunnelBoardError):
            validate_routes_document(document, verify_fingerprint=False)


class ClassificationTestCase(unittest.TestCase):
    def test_every_row_type(self):
        clients = parsed(
            ("alpha", 1, [
                {"type": "network", "value": "10.1.0.0/16", "origin": VPN},
                {"type": "network", "value": "10.2.0.0/16", "origin": VPN},
                {"type": "network", "value": "10.3.0.0/16"},
                {"type": "network", "value": "10.9.0.0/16"},
                {"type": "domain", "value": "internal.example.com"},
                {"type": "ip", "value": "10.7.0.5", "alias": "db.example.com"},
            ]),
            ("beta", 2, [{"type": "network", "value": "10.50.0.0/16"}]),
        )
        offer = snapshot([
            "10.1.0.0/16", "10.3.0.0/16", "10.4.0.0/16", "10.50.1.0/24",
            "10.60.0.0/16", "10.70.0.0/16",
        ])
        result = classify(
            offer, clients[0], clients,
            ignored=[net("10.60.0.0/16")],
            host_networks=[net("10.70.1.0/24")],
        )
        rows = rows_by_type(result)
        self.assertEqual(rows[ROW_VPN_CURRENT], ["10.1.0.0/16"])
        self.assertEqual(rows[ROW_WITHDRAWN], ["10.2.0.0/16"])
        self.assertEqual(rows[ROW_COVERED_BY_MANUAL], ["10.3.0.0/16"])
        self.assertEqual(rows[ROW_NEW], ["10.4.0.0/16", "10.70.0.0/16"])
        self.assertEqual(rows[ROW_NEW_CONFLICT], ["10.50.1.0/24"])
        self.assertEqual(rows[ROW_IGNORED], ["10.60.0.0/16"])
        self.assertEqual(rows[ROW_MANUAL_UNOFFERED], ["10.9.0.0/16"])
        by_network = {row.network: row for row in result.rows}
        self.assertTrue(by_network["10.4.0.0/16"].selected)
        self.assertFalse(by_network["10.70.0.0/16"].selected)
        self.assertEqual(by_network["10.70.0.0/16"].host_overlap, "10.70.1.0/24")
        self.assertFalse(by_network["10.50.1.0/24"].selected)
        self.assertEqual(by_network["10.50.1.0/24"].conflict_owner, "beta")
        self.assertTrue(by_network["10.2.0.0/16"].selected)
        self.assertTrue(by_network["10.3.0.0/16"].manageable)
        self.assertEqual(result.severity, "warning")
        self.assertEqual(result.manual_count, 4)
        self.assertEqual(result.vpn_count, 2)
        # Domain routes and aliased routes are outside the comparison.
        self.assertNotIn("10.7.0.5/32", json.dumps([row.to_dict() for row in result.rows]))

    def test_impact_order_puts_withdrawn_first(self):
        clients = parsed(("alpha", 1, [{"type": "network", "value": "10.2.0.0/16", "origin": VPN}]))
        result = classify(snapshot(["10.4.0.0/16"]), clients[0], clients)
        self.assertEqual([row.type for row in result.rows], [ROW_WITHDRAWN, ROW_NEW])

    def test_containment_collapse_and_manual_inside_vpn(self):
        clients = parsed(("alpha", 1, [{"type": "network", "value": "10.20.5.0/24"}]))
        result = classify(snapshot(["10.20.0.0/16", "10.20.6.0/24"]), clients[0], clients)
        self.assertEqual(rows_by_type(result), {ROW_NEW: ["10.20.0.0/16"]})

    def test_vpn_inside_manual_is_covered_and_not_manageable(self):
        clients = parsed(("alpha", 1, [{"type": "network", "value": "10.20.0.0/16"}]))
        result = classify(snapshot(["10.20.5.0/24"]), clients[0], clients)
        row = result.rows[0]
        self.assertEqual((row.type, row.manageable, row.covered_by), (ROW_COVERED_BY_MANUAL, False, "10.20.0.0/16"))

    def test_full_tunnel_suggests_nothing_and_never_withdraws(self):
        clients = parsed(("alpha", 1, [{"type": "network", "value": "10.2.0.0/16", "origin": VPN}]))
        result = classify(snapshot([], full_tunnel=True), clients[0], clients)
        self.assertTrue(result.full_tunnel)
        self.assertEqual(rows_by_type(result), {ROW_VPN_CURRENT: ["10.2.0.0/16"]})

    def test_empty_offer_guard_and_partial_drop(self):
        routes = [
            {"type": "network", "value": "10.1.0.0/16", "origin": VPN},
            {"type": "network", "value": "10.2.0.0/16", "origin": VPN},
        ]
        clients = parsed(("alpha", 1, routes))
        empty = classify(snapshot([]), clients[0], clients)
        self.assertTrue(empty.empty_offer)
        self.assertNotIn(ROW_WITHDRAWN, rows_by_type(empty))
        partial = classify(snapshot(["10.1.0.0/16"]), clients[0], clients)
        self.assertEqual(rows_by_type(partial)[ROW_WITHDRAWN], ["10.2.0.0/16"])

    def test_declined_rows_are_unselected_and_not_actionable(self):
        clients = parsed(("alpha", 1, []))
        result = classify(snapshot(["10.4.0.0/16"]), clients[0], clients, declined=[net("10.4.0.0/16")])
        self.assertFalse(result.rows[0].selected)
        self.assertTrue(result.rows[0].declined)
        self.assertEqual(result.actionable_new, ())

    def test_a_truncated_offer_never_withdraws(self):
        clients = parsed(("alpha", 1, [
            {"type": "network", "value": "10.1.0.0/16", "origin": VPN},
            {"type": "network", "value": "172.31.0.0/16", "origin": VPN},
        ]))
        networks = [f"10.{index // 256}.{index % 256}.0/24" for index in range(256, 768)]
        offer = OfferSnapshot(
            state="ready",
            sha256="a" * 64,
            full_tunnel=False,
            truncated=True,
            networks=tuple(net(item) for item in networks),
            covered=(),
            pool=(),
            infrastructure=(),
        )
        result = classify(offer, clients[0], clients)
        self.assertNotIn(ROW_WITHDRAWN, rows_by_type(result))
        self.assertIn("172.31.0.0/16", rows_by_type(result)[ROW_VPN_CURRENT])

    def test_ipv6_offers_are_classified(self):
        clients = parsed(("alpha", 1, [{"type": "network", "value": "fd00:10::/64", "origin": VPN}]))
        result = classify(snapshot(["fd00:10::/64", "fd00:20::/48"]), clients[0], clients)
        self.assertEqual(rows_by_type(result), {ROW_NEW: ["fd00:20::/48"], ROW_VPN_CURRENT: ["fd00:10::/64"]})


def ready(service, name, document, clients=None, **options):
    """Observe one ready poll for a connected connection."""
    service.fetch_routes.set(name, document)
    clients = clients or parse_clients(service.repository.read()["clients"])
    selected = next(item for item in clients if item.name == name)
    return service.observe(
        selected,
        clients,
        connection_status=options.pop("status", "connected"),
        driver_answered=True,
        summary=summary_of(document),
        **options,
    )


class SaveTestCase(unittest.TestCase):
    MANUAL = [
        {"type": "domain", "value": "internal.example.com"},
        {"type": "network", "value": "10.3.0.0/16"},
        {"type": "ip", "value": "10.7.0.5", "alias": "db.example.com"},
    ]

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        routes = [
            self.MANUAL[0],
            {"type": "network", "value": "10.2.0.0/16", "origin": VPN},
            self.MANUAL[1],
            self.MANUAL[2],
        ]
        self.path, self.history, self.repository, self.service, self.offers = make_service(
            self.directory.name, [client("alpha", 1, routes), client("beta", 2, [{"type": "network", "value": "10.50.0.0/16"}])]
        )
        self.document = routes_document(["10.3.0.0/16", "10.4.0.0/16", "10.5.0.0/16", "10.50.1.0/24"])
        ready(self.service, "alpha", self.document)
        self.review = self.service.review("alpha")

    def tearDown(self):
        self.directory.cleanup()

    def manual(self):
        return [route for route in stored_routes(self.path, "alpha") if "origin" not in route]

    def save(self, **options):
        values = {
            "expected_fingerprint": self.review["expected_fingerprint"],
            "expected_revision": self.review["expected_revision"],
        }
        values.update(options)
        return self.service.save("alpha", **values)

    def test_review_summary_shows_manual_count_and_defaults(self):
        self.assertEqual(self.review["manual_count"], 3)
        self.assertEqual(self.review["proposed"], {"add": 2, "remove": 1})
        self.assertEqual(len(self.review["manual_routes"]), 3)

    def test_manual_routes_use_the_route_list_format(self):
        # An IP route is listed as its host network, exactly like the rows.
        self.assertIn(
            {"kind": "ip", "value": "10.7.0.5/32", "alias": "db.example.com", "origin": "manual"},
            self.review["manual_routes"],
        )

    def test_resynchronization_adds_and_removes_only_vpn_routes(self):
        result = self.save(add=["10.4.0.0/16"], remove=["10.2.0.0/16"], ignore=["10.5.0.0/16"])
        self.assertTrue(result["activation_needed"])
        self.assertEqual(self.manual(), self.MANUAL)
        self.assertEqual(
            [route for route in stored_routes(self.path, "alpha") if route.get("origin")],
            [{"type": "network", "value": "10.4.0.0/16", "origin": VPN}],
        )
        latest = self.history.latest()
        self.assertEqual(latest.action, "routes_synchronized_from_vpn")
        record = self.service.store.get("alpha")
        self.assertEqual(record.baseline_sha256, self.document["sha256"])
        self.assertEqual(record.ignored, ["10.5.0.0/16"])
        self.assertEqual(record.declined, ["10.50.1.0/24"])
        events = self.service.store.events("alpha")
        self.assertEqual(events[0]["kind"], "route_sync.reviewed")
        self.assertNotIn("10.", json.dumps(events))

    def test_removal_matches_the_network_not_its_spelling(self):
        routes = [
            {"type": "network", "value": "10.3.0.0/16"},
            {"type": "network", "value": "FD00::/64", "origin": VPN},
        ]
        result = apply_sync_to_routes(routes, add=(), remove=(net("fd00::/64"),))
        self.assertEqual(result, [{"type": "network", "value": "10.3.0.0/16"}])
        with self.assertRaises(RouteSyncRejectedError):
            apply_sync_to_routes(routes, add=(), remove=(net("10.3.0.0/16"),))

    def test_rejections_carry_no_network_value(self):
        from tunnelboard.route_sync import set_route_origin
        from tunnelboard.route_sync_service import _network

        with self.assertRaises(RouteSyncRejectedError) as raised:
            set_route_origin([], net("10.99.0.0/16"), None)
        self.assertNotIn("10.99", str(raised.exception))
        with self.assertRaises(TunnelBoardError) as raised:
            _network("10.99.0.1/16", "route")
        self.assertNotIn("10.99", str(raised.exception))

    def test_stale_fingerprint_and_revision_are_rejected(self):
        with self.assertRaises(RouteSyncStaleError):
            self.save(expected_fingerprint="0" * 64, add=["10.4.0.0/16"])
        with self.assertRaises(RouteSyncStaleError):
            self.save(expected_revision="stale", add=["10.4.0.0/16"])
        self.assertEqual(RouteSyncStaleError().to_dict()["code"], "error.route_sync_stale")
        self.assertEqual(stored_routes(self.path, "alpha")[1]["value"], "10.2.0.0/16")

    def test_crafted_requests_targeting_manual_routes_are_rejected(self):
        before = self.path.read_bytes()
        crafted = [
            {"remove": ["10.3.0.0/16"]},
            {"add": ["10.3.0.0/16"]},
            {"add": ["10.99.0.0/16"]},
            {"add": ["10.50.1.0/24"]},
            {"remove": ["10.7.0.5/32"]},
            {"ignore": ["10.99.0.0/16"]},
            {"add": ["10.4.0.0/16", "10.4.0.0/16"]},
        ]
        for request in crafted:
            with self.subTest(request=request):
                with self.assertRaises(TunnelBoardError):
                    self.save(**request)
        self.assertEqual(self.path.read_bytes(), before)

    def test_concurrent_saves_with_the_same_revision_only_succeed_once(self):
        outcomes = []

        def attempt():
            try:
                self.save(add=["10.4.0.0/16"])
                outcomes.append("saved")
            except RouteSyncStaleError:
                outcomes.append("stale")
            except RouteSyncRejectedError:
                outcomes.append("rejected")

        threads = [threading.Thread(target=attempt) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(outcomes.count("saved"), 1)
        self.assertEqual(self.manual(), self.MANUAL)

    def test_mark_reviewed_is_blocked_while_withdrawn_routes_remain(self):
        with self.assertRaises(RouteSyncRejectedError):
            self.service.mark_reviewed("alpha", expected_fingerprint=self.review["expected_fingerprint"])
        self.save(remove=["10.2.0.0/16"])
        review = self.service.review("alpha")
        self.assertEqual(review["summary"]["status"], "in_sync")

    def test_keep_and_manage_change_origin_only_and_need_no_activation(self):
        from tunnelboard.route_apply import RouteApplyService

        apply = RouteApplyService()
        before_pending = apply.pending_clients(self.path)
        self.service.origin_set("alpha", "10.2.0.0/16", "manual", expected_revision=self.review["expected_revision"])
        self.assertNotIn("origin", stored_routes(self.path, "alpha")[1])
        self.assertEqual(self.history.latest().action, "route_origin_kept")
        revision = self.repository.initialize_history().id
        self.service.origin_set("alpha", "10.3.0.0/16", "vpn", expected_revision=revision)
        self.assertEqual(stored_routes(self.path, "alpha")[2]["origin"], VPN)
        self.assertEqual(self.history.latest().action, "route_origin_managed")
        self.assertEqual(apply.pending_clients(self.path), before_pending)
        revision = self.repository.initialize_history().id
        with self.assertRaises(RouteSyncRejectedError):
            self.service.origin_set("alpha", "10.9.0.0/16", "vpn", expected_revision=revision)

    def test_manage_requires_an_exact_offered_network(self):
        with self.assertRaises(RouteSyncRejectedError):
            self.service.origin_set("alpha", "10.4.0.0/16", "vpn", expected_revision=self.review["expected_revision"])

    def test_clear_all_is_one_restorable_revision(self):
        from tunnelboard.credentials import MemoryCredentialStore
        from tunnelboard.route_review import RouteChangeReviewService

        original = self.repository.initialize_history()
        self.assertEqual(self.service.clear_all()["cleared"], 1)
        self.assertEqual(self.history.latest().action, "route_origins_cleared")
        self.assertNotIn("origin", self.path.read_text())
        review = RouteChangeReviewService(
            self.repository, self.history,
            active_connections=lambda _clients: (),
            credential_store=MemoryCredentialStore(),
            provider_info=lambda: {"ready": True},
            route_status=lambda: {},
        )
        diff = review.revision_diff(original.id)["changes"]
        self.assertEqual(diff["added"], [])
        self.assertEqual(diff["origin_changes"][0]["after"], VPN)
        review.restore(original.id, self.history.latest().id)
        self.assertEqual(stored_routes(self.path, "alpha")[1]["origin"], VPN)

    def test_restore_ignored(self):
        self.save(ignore=["10.5.0.0/16"])
        self.assertEqual(self.service.store.get("alpha").ignored, ["10.5.0.0/16"])
        self.service.restore_ignored("alpha", ["10.5.0.0/16"])
        self.assertEqual(self.service.store.get("alpha").ignored, [])


class ManualRouteInvariantPropertyTestCase(unittest.TestCase):
    """Generated route mixes and offers never change the manual subsequence."""

    POOL = [f"10.{octet}.0.0/16" for octet in range(1, 25)] + [
        f"10.{octet}.{third}.0/24" for octet in range(1, 6) for third in range(0, 4)
    ]

    def random_routes(self, generator):
        routes = []
        used = set()
        for _ in range(generator.randint(0, 10)):
            value = generator.choice(self.POOL)
            if value in used:
                continue
            used.add(value)
            kind = generator.random()
            if kind < 0.15:
                routes.append({"type": "domain", "value": f"host{len(routes)}.example.com"})
            elif kind < 0.5:
                routes.append({"type": "network", "value": value})
            else:
                routes.append({"type": "network", "value": value, "origin": VPN})
        return routes

    def test_pure_save_auto_and_clear_all_keep_manual_routes(self):
        cases = 0
        for seed in range(3000):
            generator = random.Random(seed)
            routes = self.random_routes(generator)
            clients = parse_clients([client("alpha", 1, routes)])
            offer = snapshot(generator.sample(self.POOL, generator.randint(0, 8)))
            result = classify(offer, clients[0], clients)
            new = [net(row.network) for row in result.rows if row.type == ROW_NEW]
            withdrawn = [net(row.network) for row in result.rows if row.type == ROW_WITHDRAWN]
            selection_add = [item for item in new if generator.random() < 0.7]
            selection_remove = [item for item in withdrawn if generator.random() < 0.7]
            before = manual_subsequence(routes)
            for add, remove in ((selection_add, selection_remove), (new, withdrawn)):
                after = apply_sync_to_routes(list(routes), add=add, remove=remove)
                self.assertEqual(manual_subsequence(after), before, f"seed {seed}")
                parse_clients([client("alpha", 1, after)])
            document = {"clients": [client("alpha", 1, routes)]}
            clear_origins(document)
            cleared = manual_subsequence(document["clients"][0]["routes"])
            iterator = iter(cleared)
            self.assertTrue(all(item in iterator for item in before), f"seed {seed}")
            cases += 1
        self.assertGreaterEqual(cases, 3000)

    def test_service_saves_and_automatic_sync_keep_manual_routes(self):
        for seed in range(60):
            generator = random.Random(10_000 + seed)
            routes = self.random_routes(generator)
            with tempfile.TemporaryDirectory() as root:
                clock = FakeClock()
                path, _history, _repository, service, _offers = make_service(
                    root, [client("alpha", 1, routes)], clock=clock
                )
                before = manual_subsequence(stored_routes(path, "alpha"))
                service.set_mode("alpha", "sync_automatically" if seed % 2 else "notify")
                for _step in range(3):
                    document = routes_document(generator.sample(self.POOL, generator.randint(0, 6)))
                    ready(service, "alpha", document)
                    clock.advance(AUTOMATIC_REMOVAL_DELAY_SECONDS + 1)
                    ready(service, "alpha", document)
                    review = service.review("alpha")
                    add = [row["network"] for row in review["rows"] if row["type"] == ROW_NEW and generator.random() < 0.5]
                    remove = [row["network"] for row in review["rows"] if row["type"] == ROW_WITHDRAWN]
                    service.save(
                        "alpha",
                        expected_fingerprint=review["expected_fingerprint"],
                        expected_revision=review["expected_revision"],
                        add=add,
                        remove=remove,
                    )
                    self.assertEqual(manual_subsequence(stored_routes(path, "alpha")), before, f"seed {seed}")


class DetectionTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.clock = FakeClock()
        self.path, self.history, self.repository, self.service, self.offers = make_service(
            self.directory.name,
            [client("alpha", 1, [{"type": "network", "value": "10.2.0.0/16", "origin": VPN}]), client("fresh", 2)],
            clock=self.clock,
        )

    def tearDown(self):
        self.directory.cleanup()

    def test_first_sync_notifies_once_and_persists_across_restarts(self):
        document = routes_document(["10.10.0.0/16", "10.11.0.0/16"])
        first = ready(self.service, "fresh", document)
        self.assertEqual((first.kind, first.new), ("first_sync", 2))
        self.assertIsNone(ready(self.service, "fresh", document))
        self.assertEqual(self.offers.fetches.count("fresh"), 1)
        from tunnelboard.route_sync_service import RouteSyncService

        restarted = RouteSyncService(
            self.repository, self.service.store, fetch_routes=self.offers, clock=self.clock
        )
        self.assertIsNone(ready(restarted, "fresh", document))
        self.assertEqual(self.service.summary("fresh")["status"], "first_sync")

    def test_existing_connection_without_new_rows_only_updates_the_mark(self):
        document = routes_document(["10.2.0.0/16"])
        self.assertIsNone(ready(self.service, "alpha", document))
        self.assertEqual(self.service.summary("alpha")["status"], "in_sync")

    def test_withdrawal_is_a_warning_and_counts_only(self):
        ready(self.service, "alpha", routes_document(["10.2.0.0/16"]))
        decision = ready(self.service, "alpha", routes_document(["10.3.0.0/16"]))
        self.assertEqual((decision.kind, decision.withdrawn, decision.new), ("warning", 1, 1))
        summary = self.service.summary("alpha")
        self.assertEqual((summary["status"], summary["severity"]), ("changes_available", "warning"))
        self.assertNotIn("10.", json.dumps(summary))
        self.assertNotIn("10.", json.dumps(self.service.store.events()))

    def test_quiet_rules(self):
        document = routes_document(["10.10.0.0/16"])
        settling = routes_document(["10.10.0.0/16"], state="settling")
        self.assertIsNone(ready(self.service, "fresh", settling))
        self.assertEqual(self.service.summary("fresh")["status"], "settling")
        self.assertIsNone(ready(self.service, "fresh", document, status="connecting"))
        self.assertIsNone(ready(self.service, "fresh", document, expected_reconnection=True))
        self.service.set_mode("fresh", "off")
        self.assertIsNone(ready(self.service, "fresh", document))
        self.service.set_mode("fresh", "notify")
        self.assertIsNotNone(ready(self.service, "fresh", document))

    def test_reviewed_fingerprint_and_silent_return_to_baseline(self):
        baseline = routes_document(["10.2.0.0/16", "10.10.0.0/16"])
        ready(self.service, "alpha", baseline)
        review = self.service.review("alpha")
        self.service.save("alpha", expected_fingerprint=review["expected_fingerprint"], expected_revision=review["expected_revision"], add=["10.10.0.0/16"])
        self.assertIsNone(ready(self.service, "alpha", baseline))
        changed = routes_document(["10.2.0.0/16", "10.10.0.0/16", "10.12.0.0/16"])
        self.assertIsNotNone(ready(self.service, "alpha", changed))
        self.assertIsNone(ready(self.service, "alpha", baseline))
        self.assertEqual(self.service.summary("alpha")["status"], "in_sync")

    def test_alternating_offer_notifies_at_most_once_per_hour(self):
        first = routes_document(["10.2.0.0/16", "10.20.0.0/16"])
        second = routes_document(["10.2.0.0/16", "10.21.0.0/16"])
        self.assertIsNotNone(ready(self.service, "alpha", first))
        self.clock.advance(60)
        self.assertIsNotNone(ready(self.service, "alpha", second))
        self.clock.advance(60)
        self.assertIsNone(ready(self.service, "alpha", first))
        self.clock.advance(60)
        self.assertIsNone(ready(self.service, "alpha", second))
        self.assertTrue(self.service.summary("alpha")["changing"])
        self.clock.advance(NOTIFICATION_MIN_INTERVAL_SECONDS)
        # A fingerprint already notified is never notified again; a new one is.
        self.assertIsNone(ready(self.service, "alpha", first))
        third = routes_document(["10.2.0.0/16", "10.22.0.0/16"])
        self.assertIsNotNone(ready(self.service, "alpha", third))

    def test_a_fingerprint_is_notified_once_even_when_the_offer_returns_to_it(self):
        first = routes_document(["10.2.0.0/16", "10.20.0.0/16"])
        second = routes_document(["10.2.0.0/16", "10.21.0.0/16"])
        self.assertIsNotNone(ready(self.service, "alpha", first))
        self.clock.advance(2 * NOTIFICATION_MIN_INTERVAL_SECONDS)
        self.assertIsNotNone(ready(self.service, "alpha", second))
        self.clock.advance(2 * NOTIFICATION_MIN_INTERVAL_SECONDS)
        self.assertIsNone(ready(self.service, "alpha", first))
        from tunnelboard.route_sync_service import RouteSyncService

        restarted = RouteSyncService(
            self.repository, self.service.store, fetch_routes=self.offers, clock=self.clock
        )
        self.clock.advance(2 * NOTIFICATION_MIN_INTERVAL_SECONDS)
        self.assertIsNone(ready(restarted, "alpha", second))

    def test_a_change_after_a_review_is_notified_at_once(self):
        first = routes_document(["10.2.0.0/16", "10.20.0.0/16"])
        second = routes_document(["10.2.0.0/16", "10.21.0.0/16"])
        third = routes_document(["10.2.0.0/16", "10.21.0.0/16", "10.22.0.0/16"])
        self.assertIsNotNone(ready(self.service, "alpha", first))
        self.clock.advance(60)
        self.assertIsNotNone(ready(self.service, "alpha", second))
        review = self.service.review("alpha")
        self.service.save(
            "alpha",
            expected_fingerprint=review["expected_fingerprint"],
            expected_revision=review["expected_revision"],
            add=["10.21.0.0/16"],
        )
        self.clock.advance(60)
        self.assertIsNotNone(ready(self.service, "alpha", third))

    def test_a_failed_fetch_backs_off_for_the_same_fingerprint(self):
        document = routes_document(["10.10.0.0/16"])
        self.offers.set("fresh", routes_document(["10.11.0.0/16"]))
        selected = parse_clients(self.repository.read()["clients"])

        def poll():
            return self.service.observe(selected[1], selected, connection_status="connected",
                                        driver_answered=True, summary=summary_of(document))

        poll()
        self.clock.advance(3)
        poll()
        self.assertEqual(self.offers.fetches.count("fresh"), 1)
        self.clock.advance(15)
        poll()
        self.assertEqual(self.offers.fetches.count("fresh"), 2)
        self.clock.advance(15)
        poll()
        self.assertEqual(self.offers.fetches.count("fresh"), 2)
        self.offers.documents["fresh"] = document
        self.clock.advance(30)
        self.assertIsNotNone(poll())
        self.assertEqual(self.offers.fetches.count("fresh"), 3)

    def test_check_failures_and_invalid_values_carry_localized_codes(self):
        from tunnelboard.errors import operator_message_of
        from tunnelboard.localization import localize

        document = routes_document(["10.10.0.0/16"])
        self.offers.set("alpha", {**document, "networks": "invalid"})
        with self.assertRaises(TunnelBoardError) as raised:
            self.service.check("alpha", summary_of(document))
        message = operator_message_of(raised.exception)
        self.assertEqual(message.code, "error.route_sync_fetch_failed")
        for locale in ("en", "pt-BR"):
            self.assertNotEqual(localize(message, locale), message.code)

        def timeout(_name):
            raise TunnelBoardError("the driver did not return its offered routes")

        self.service.fetch_routes = timeout
        with self.assertRaises(TunnelBoardError) as raised:
            self.service.check("alpha", summary_of(document))
        self.assertEqual(operator_message_of(raised.exception).code, "error.route_sync_fetch_failed")
        for call in (
            lambda: self.service.origin_set("alpha", "10.2.0.0/16", "other", expected_revision="x"),
            lambda: self.service.set_mode("alpha", "always"),
            lambda: self.service.save("alpha", expected_fingerprint="a" * 64,
                                      expected_revision="x", add=["10.2.0.1/16"]),
        ):
            with self.assertRaises(TunnelBoardError) as raised:
                call()
            self.assertEqual(operator_message_of(raised.exception).code, "error.validation")

    def test_check_without_an_observation_never_flags_the_image(self):
        self.service.check("alpha", None)
        self.assertFalse(self.service.summary("alpha")["image_supported"] is False)
        self.assertFalse(self.service.store.get("alpha").unavailable_image)

    def test_host_networks_are_read_at_most_once_per_cache_window(self):
        calls = []

        def host_networks():
            calls.append(1)
            return [ipaddress.ip_network("192.168.1.0/24")]

        self.service.host_networks = host_networks
        ready(self.service, "alpha", routes_document(["10.2.0.0/16"]))
        for _ in range(5):
            self.service.summary("alpha")
        self.assertEqual(len(calls), 1)

    def test_store_updates_from_two_processes_never_lose_each_other(self):
        from tunnelboard.route_sync import RouteSyncStore

        other = RouteSyncStore(self.service.store.path)
        started = threading.Event()
        finished = threading.Event()

        def concurrent():
            started.set()
            other.update("alpha", lambda record: record.ignored.append("10.98.0.0/16"))
            finished.set()

        def change(record):
            record.ignored.append("10.99.0.0/16")
            if not started.is_set():
                worker = threading.Thread(target=concurrent)
                worker.start()
                started.wait(1)
                # The other writer must wait for this transaction.
                self.assertFalse(finished.wait(0.3))

        self.service.store.update("alpha", change)
        self.assertTrue(finished.wait(5))
        self.assertEqual(
            sorted(self.service.store.get("alpha").ignored), ["10.98.0.0/16", "10.99.0.0/16"]
        )

    def test_image_without_support_is_unavailable_not_an_error(self):
        selected = parse_clients(self.repository.read()["clients"])
        decision = self.service.observe(
            selected[0], selected, connection_status="connected", driver_answered=True, summary=None
        )
        self.assertIsNone(decision)
        summary = self.service.summary("alpha")
        self.assertEqual(summary["status"], "unavailable")
        self.assertFalse(summary["image_supported"])
        self.assertEqual(self.service.store.events("alpha")[0]["kind"], "route_sync.unavailable_image")

    def test_instrumentation_records_duration_and_size(self):
        selected = parse_clients(self.repository.read()["clients"])
        self.service.observe(selected[1], selected, connection_status="connected", driver_answered=True,
                             summary=summary_of(routes_document([], state="settling")))
        self.clock.advance(12.5)
        ready(self.service, "fresh", routes_document(["10.10.0.0/16", "10.11.0.0/16"]))
        summary = self.service.summary("fresh")
        self.assertEqual(summary["connected_to_ready_seconds"], 12.5)
        self.assertEqual(summary["largest_offer"], 2)

    def test_fingerprint_mismatch_between_summary_and_list_is_retried(self):
        document = routes_document(["10.10.0.0/16"])
        self.offers.set("fresh", routes_document(["10.11.0.0/16"]))
        selected = parse_clients(self.repository.read()["clients"])
        self.assertIsNone(self.service.observe(selected[1], selected, connection_status="connected",
                                               driver_answered=True, summary=summary_of(document)))
        self.assertIsNone(self.service.store.get("fresh").offer)


class AutomaticSynchronizationTestCase(unittest.TestCase):
    def make(self, root, clock):
        path, history, repository, service, offers = make_service(
            root,
            [client("alpha", 1, [{"type": "network", "value": "10.2.0.0/16", "origin": VPN}])],
            clock=clock,
        )
        service.set_mode("alpha", "sync_automatically")
        return path, service

    def test_the_removal_hold_restarts_when_the_connection_stops(self):
        with tempfile.TemporaryDirectory() as root:
            clock = FakeClock()
            path, service = self.make(root, clock)
            document = routes_document(["10.3.0.0/16"])
            ready(service, "alpha", document)
            clock.advance(AUTOMATIC_REMOVAL_DELAY_SECONDS - 10)
            ready(service, "alpha", document, status="stopped")
            clock.advance(20)
            decision = ready(service, "alpha", document)
            self.assertTrue(decision is None or decision.removed == 0)
            self.assertIn("10.2.0.0/16", json.dumps(stored_routes(path, "alpha")))
            settling = routes_document([], state="settling")
            clock.advance(AUTOMATIC_REMOVAL_DELAY_SECONDS - 10)
            ready(service, "alpha", settling)
            clock.advance(20)
            decision = ready(service, "alpha", document)
            self.assertTrue(decision is None or decision.removed == 0)
            clock.advance(AUTOMATIC_REMOVAL_DELAY_SECONDS)
            decision = ready(service, "alpha", document)
            self.assertEqual(decision.removed, 1)

    def test_a_pending_removal_sends_no_separate_warning(self):
        with tempfile.TemporaryDirectory() as root:
            clock = FakeClock()
            _path, service = self.make(root, clock)
            # Only a withdrawal: nothing to add, so nothing is saved yet.
            document = routes_document(["10.3.0.0/16", "10.4.0.0/16"])
            service.store.update("alpha", lambda record: record.ignored.extend(["10.3.0.0/16", "10.4.0.0/16"]))
            self.assertIsNone(ready(service, "alpha", document))
            clock.advance(60)
            self.assertIsNone(ready(service, "alpha", document))
            clock.advance(AUTOMATIC_REMOVAL_DELAY_SECONDS)
            decision = ready(service, "alpha", document)
            self.assertEqual((decision.kind, decision.removed), ("automatic", 1))

    def test_adds_immediately_and_removes_after_the_stability_delay(self):
        with tempfile.TemporaryDirectory() as root:
            clock = FakeClock()
            manual = {"type": "network", "value": "10.3.0.0/16"}
            path, history, _repository, service, _offers = make_service(
                root,
                [
                    client("alpha", 1, [manual, {"type": "network", "value": "10.2.0.0/16", "origin": VPN}]),
                    client("beta", 2, [{"type": "network", "value": "10.50.0.0/16"}]),
                ],
                clock=clock,
                host_networks=["10.70.1.0/24"],
            )
            service.set_mode("alpha", "sync_automatically")
            document = routes_document(["10.4.0.0/16", "10.3.0.0/16", "10.50.1.0/24", "10.70.0.0/16"])
            decision = ready(service, "alpha", document)
            self.assertEqual((decision.kind, decision.added, decision.removed), ("automatic", 1, 0))
            self.assertEqual(history.latest().action, "routes_synchronized_from_vpn_automatically")
            routes = stored_routes(path, "alpha")
            self.assertEqual(routes[0], manual)
            self.assertIn({"type": "network", "value": "10.4.0.0/16", "origin": VPN}, routes)
            self.assertIn({"type": "network", "value": "10.2.0.0/16", "origin": VPN}, routes)
            clock.advance(AUTOMATIC_REMOVAL_DELAY_SECONDS - 1)
            self.assertIsNone(ready(service, "alpha", document))
            clock.advance(2)
            decision = ready(service, "alpha", document)
            self.assertEqual((decision.added, decision.removed), (0, 1))
            routes = stored_routes(path, "alpha")
            self.assertEqual(routes[0], manual)
            self.assertNotIn("10.2.0.0/16", json.dumps(routes))
            self.assertEqual(service.store.events("alpha")[0]["kind"], "route_sync.auto_synchronized")


if __name__ == "__main__":
    unittest.main()
