# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import threading
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from tunnelboard.core import load_settings, parse_favorite_service
from tunnelboard.errors import TunnelBoardError
from tunnelboard.favorite_services import (
    FavoriteServiceService,
    regenerate_imported_service_ids,
    service_copy_value,
    service_url,
)
from tunnelboard.routing_history import RoutingHistoryStore
from tunnelboard.service_probes import (
    ServiceProbeResult,
    ServiceProbeScheduler,
    ServiceProbeService,
    ServiceProbeStateStore,
)
from tunnelboard.storage import ConfigRepository


SERVICE_ID = "svc_abcdefghijklmnop"


def configuration(*, route="*.example.com", services=None, databases=None, test_hosts=None):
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
        "clients": [
            {
                "name": "customer-a",
                "index": 1,
                "driver": "openvpn",
                "authentication": "password",
                "config": "customer-a.ovpn",
                "driver_config": {},
                "routes": [{"type": "domain", "value": route}],
                "internal_dns": "10.0.0.53",
                "test_hosts": test_hosts or [],
                "databases": databases or [],
                "services": services or [],
            }
        ],
    }


def service(**changes):
    value = {
        "id": SERVICE_ID,
        "name": "Admin portal",
        "protocol": "https",
        "host": "portal.example.com",
        "port": 443,
        "path": "/admin",
        "action": "open",
        "probe_interval_seconds": None,
        "routing_pending": False,
    }
    value.update(changes)
    return value


class FavoriteServiceSchemaTestCase(unittest.TestCase):
    def test_validates_typed_fields_and_constructs_safe_values(self):
        parsed = parse_favorite_service(service(), "service")
        self.assertEqual(service_url(parsed), "https://portal.example.com/admin")
        self.assertEqual(service_copy_value(parsed), "https://portal.example.com/admin")
        copy_web = parse_favorite_service(service(action="copy"), "service")
        self.assertEqual(service_url(copy_web), "https://portal.example.com/admin")
        ipv6 = parse_favorite_service(
            service(protocol="ssh", host="2001:db8::10", port=22, path=None, action="copy"),
            "service",
        )
        self.assertEqual(service_copy_value(ipv6), "[2001:db8::10]:22")

    def test_rejects_credentials_queries_fragments_commands_and_invalid_bounds(self):
        invalid = [
            service(host="user@portal.example.com"),
            service(path="/admin?token=value"),
            service(path="/admin#section"),
            service(protocol="ssh", path=None, action="open", port=22),
            service(name="x" * 81),
            service(port=0),
            service(probe_interval_seconds=10),
        ]
        for candidate in invalid:
            with self.subTest(candidate=candidate), self.assertRaises(TunnelBoardError):
                parse_favorite_service(candidate, "service")


class FavoriteServiceManagementTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.path = root / "clients.json"
        self.path.write_text(json.dumps(configuration()), encoding="utf-8")
        self.history = RoutingHistoryStore(root / "state.sqlite3")
        self.repository = ConfigRepository(self.path, self.history)
        self.repository.initialize_history()
        self.manager = FavoriteServiceService(self.repository)

    def tearDown(self):
        self.temporary.cleanup()

    def test_preview_requires_explicit_route_later_and_crud_preserves_id_and_order(self):
        candidate = service(id="ignored", host="outside.example.net", routing_pending=False)
        preview = self.manager.preview("customer-a", candidate)
        self.assertFalse(preview.routing_complete)
        with self.assertRaises(TunnelBoardError):
            self.manager.add("customer-a", candidate)
        candidate["routing_pending"] = True
        added = self.manager.add("customer-a", candidate)
        edited = self.manager.edit(
            "customer-a", added.id, {**candidate, "name": "Outside system"}
        )
        self.assertEqual(edited.id, added.id)
        self.assertEqual(self.manager.reorder("customer-a", (added.id,))[0].id, added.id)
        self.assertEqual(self.manager.remove("customer-a", added.id).id, added.id)

    def test_only_generated_domain_changes_create_routing_revisions(self):
        initial = self.history.latest()
        added = self.manager.add("customer-a", service(id="ignored"))
        routed = self.history.latest()
        self.assertNotEqual(routed.id, initial.id)
        self.manager.edit("customer-a", added.id, {**service(), "name": "Renamed portal"})
        self.assertEqual(self.history.latest().id, routed.id)

    def test_legacy_conversion_is_previewed_and_keeps_dns_only_checks(self):
        document = configuration(
            databases=[{"name": "primary-db", "type": "postgres", "host": "db.example.com", "port": 5432}],
            test_hosts=["db.example.com", "dns-only.example.com"],
        )
        self.path.write_text(json.dumps(document), encoding="utf-8")
        preview = self.manager.legacy_conversion_preview("customer-a")
        self.assertEqual(preview["legacy_dns_checks"], ["dns-only.example.com"])
        created = self.manager.convert_legacy("customer-a")
        self.assertEqual(created[0].protocol, "tcp")
        owner = load_settings(self.path).clients[0]
        self.assertEqual(owner.databases, ())
        self.assertEqual(owner.test_hosts, ("dns-only.example.com",))

    def test_archive_collision_regenerates_only_colliding_ids(self):
        existing = load_settings(self.path).clients
        first = regenerate_imported_service_ids(
            {"services": [service()]}, existing
        )
        self.path.write_text(json.dumps(configuration(services=[service()])), encoding="utf-8")
        existing = load_settings(self.path).clients
        collision = regenerate_imported_service_ids({"services": [service()]}, existing)
        self.assertEqual(first["services"][0]["id"], SERVICE_ID)
        self.assertNotEqual(collision["services"][0]["id"], SERVICE_ID)


class _Connection:
    def close(self):
        return None


class _Host:
    def dns(self, _host, _timeout):
        return SimpleNamespace(address_count=1)

    def tcp(self, _host, _port, _timeout):
        return _Connection()


class _Observed:
    def snapshot(self, _settings, _timeout):
        return frozenset()

    def correlate(self, *_args):
        return SimpleNamespace(state="matched")


class ServiceProbeTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.path = root / "clients.json"
        self.path.write_text(json.dumps(configuration(services=[service()])), encoding="utf-8")
        self.settings = load_settings(self.path)
        self.client = self.settings.clients[0]
        self.service = self.client.services[0]
        self.store = ServiceProbeStateStore(root / "state.sqlite3")

    def tearDown(self):
        self.temporary.cleanup()

    def test_probe_persists_only_bounded_structured_state(self):
        probe = ServiceProbeService(
            lambda _settings: SimpleNamespace(ready=True),
            SimpleNamespace(inspect=lambda *_args: SimpleNamespace(state="current")),
            SimpleNamespace(inspect=lambda *_args: SimpleNamespace(status="connected")),
            _Host(),
            _Observed(),
            self.store,
            lambda: "revision-1",
            socks=SimpleNamespace(tcp=lambda *_args: None),
        )
        result = probe.probe(self.settings, self.client, self.service)
        self.assertEqual(result.status, "available")
        self.assertTrue(result.expected_outbound_observed)
        self.assertEqual(self.store.get("customer-a", SERVICE_ID), result)
        self.store.rename_connection("customer-a", "customer-b")
        self.assertIsNotNone(self.store.get("customer-b", SERVICE_ID))
        self.store.delete_service("customer-b", SERVICE_ID)
        self.assertIsNone(self.store.get("customer-b", SERVICE_ID))

    def probe_service(self, *, socks_error=None, observed_states=("matched",)):
        states = list(observed_states)

        class Socks:
            calls = []

            def tcp(self, client, host, port, _timeout):
                self.calls.append((client.name, host, port))
                if socks_error is not None:
                    raise socks_error

        class Observed(_Observed):
            def correlate(self, *_args):
                return SimpleNamespace(state=states.pop(0) if len(states) > 1 else states[0])

        socks = Socks()
        probe = ServiceProbeService(
            lambda _settings: SimpleNamespace(ready=True),
            SimpleNamespace(inspect=lambda *_args: SimpleNamespace(state="current")),
            SimpleNamespace(inspect=lambda *_args: SimpleNamespace(status="connected")),
            _Host(),
            Observed(),
            self.store,
            lambda: "revision-1",
            socks=socks,
            sleep=lambda _seconds: None,
        )
        return probe, socks

    def test_a_service_the_tunnel_cannot_reach_is_unavailable(self):
        probe, socks = self.probe_service(
            socks_error=TunnelBoardError("SOCKS5 connect failed")
        )

        result = probe.probe(self.settings, self.client, self.service)

        self.assertEqual((result.status, result.category), ("unavailable", "tcp_failed"))
        self.assertEqual(socks.calls[0][0], "customer-a")

    def test_a_late_controller_record_is_still_correlated(self):
        probe, _socks = self.probe_service(observed_states=("missing", "missing", "matched"))

        result = probe.probe(self.settings, self.client, self.service)

        self.assertEqual(result.status, "available")

    def test_blocked_results_do_not_start_connections(self):
        starts = []
        probe = ServiceProbeService(
            lambda _settings: SimpleNamespace(ready=False),
            SimpleNamespace(inspect=lambda *_args: SimpleNamespace(state="current")),
            SimpleNamespace(inspect=lambda *_args: starts.append(True)),
            _Host(),
            _Observed(),
            self.store,
            lambda: "revision-1",
        )
        result = probe.probe(self.settings, self.client, self.service)
        self.assertEqual((result.status, result.category), ("blocked", "provider_unavailable"))
        self.assertEqual(starts, [])

    def test_scheduler_requires_opt_in_and_bounds_jitter_backoff_and_inflight(self):
        current = [()]
        now = [0.0]
        calls = []
        gate = threading.Event()

        def run(client, service_id, _cancelled):
            calls.append((client, service_id))
            gate.wait(1)
            return ServiceProbeResult(
                "blocked", "provider_unavailable", datetime.now(UTC).isoformat(),
                datetime.now(UTC).isoformat(), 1, "revision", None
            )

        scheduler = ServiceProbeScheduler(
            lambda: current[0], run, max_workers=1, clock=lambda: now[0],
            jitter=lambda low, high: high,
        )
        try:
            scheduler.run_due()
            self.assertEqual(calls, [])
            current[0] = (("customer-a", SERVICE_ID, 60),)
            scheduler.run_due()
            now[0] = 66.0
            scheduler.run_due()
            scheduler.run_due()
            self.assertEqual(len(calls), 1)
            gate.set()
        finally:
            scheduler.stop()


if __name__ == "__main__":
    unittest.main()
