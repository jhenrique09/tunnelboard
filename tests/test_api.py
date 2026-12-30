# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import asyncio
import io
import json
from contextlib import redirect_stderr
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tunnelboard.api import create_app
from tunnelboard.clients import ClientFileStore, ClientService
from tunnelboard.credentials import MemoryCredentialStore
from tunnelboard.errors import TunnelBoardError
from tunnelboard.containers import ContainerObservation
from tunnelboard.operations import OperationExecutor, OperationStore
from tunnelboard.prerequisites import CheckResult, PrerequisiteReport
from tunnelboard.preferences import ApplicationPreferences
from tunnelboard.storage import ConfigRepository
from tunnelboard.updates import update_check_error
from tunnelboard.route_apply import RouteApplyStatus
from tunnelboard.runtime import RuntimeAvailability
from tunnelboard.services import NativeServiceLogs
from tunnelboard_tunnel_contract import AuthMethod, Challenge


def configuration():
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
                "name": "alpha",
                "index": 1,
                "driver": "openvpn",
                "config": "alpha.ovpn",
                "routes": [{"type": "network", "value": "10.0.0.0/24"}],
                "internal_dns": None,
                "test_hosts": [],
                "databases": [],
            },
            {
                "name": "beta",
                "index": 2,
                "driver": "openvpn",
                "config": "beta.ovpn",
                "routes": [],
                "internal_dns": None,
                "test_hosts": [],
                "databases": [],
            },
        ],
    }


def prerequisite_report(*_args, **_kwargs):
    return PrerequisiteReport(
        "Darwin",
        "arm64",
        (CheckResult("platform", "ready", True, "Supported"),),
    )


class ApiTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.config = Path(self.temporary.name) / "clients.json"
        self.config.write_text(json.dumps(configuration()), encoding="utf-8")
        self.static_directory = Path(self.temporary.name) / "web-build"
        self.static_directory.mkdir()
        (self.static_directory / "index.html").write_text(
            '<meta http-equiv="content-security-policy" content="script-src '
            "'sha256-dGVzdA=='\">",
            encoding="utf-8",
        )
        self.executor = OperationExecutor(
            OperationStore(Path(self.temporary.name) / "data/tunnelboard.sqlite3"),
            max_workers=1,
        )
        self.notifications = []

        class Preferences:
            value = ApplicationPreferences()

            def read(self):
                return self.value

            def update(self, *, show_in_tray, start_at_login, locale):
                self.value = ApplicationPreferences(show_in_tray, start_at_login, locale)
                return self.value

        self.preferences = Preferences()

        class RouteApply:
            calls = []
            pending = ("alpha",)

            def status(self, _config_path):
                return RouteApplyStatus(True, False, "generated", "installed", True)

            def pending_clients(self, _config_path):
                return self.pending

            def apply(self, config_path, update):
                self.calls.append(config_path)
                update("reloading_sing_box", "operation.routes.activating")
                return RouteApplyStatus(False, True, "same", "same")

        self.route_apply = RouteApply()
        self.containers = FakeContainerService()

        class HostProvider:
            installed = False

            @staticmethod
            def inspect():
                return SimpleNamespace(state="missing")

            def install(self):
                self.installed = True

        self.host_provider = HostProvider()

        self.app = create_app(
            self.config,
            static_directory=self.static_directory,
            csrf_token="test-csrf-token",
            prerequisite_checker=prerequisite_report,
            operation_executor=self.executor,
            container_service=self.containers,
            route_apply_service=self.route_apply,
            image_builder=lambda *_args, **_kwargs: None,
            notification_sink=lambda title, message, action_url: self.notifications.append(
                (title, message, action_url)
            ),
            preference_service=self.preferences,
            host_tun_provider_factory=lambda _settings: self.host_provider,
        )
        self.client = AsyncClient(
            transport=ASGITransport(app=self.app),
            base_url="http://127.0.0.1:8844",
        )
        self.mutable_headers = {
            "Origin": "http://127.0.0.1:8844",
            "X-TunnelBoard-CSRF": "test-csrf-token",
        }

    async def asyncTearDown(self):
        await self.client.aclose()
        self.executor.shutdown()
        self.temporary.cleanup()

    async def reviewed_route_apply(self, *, force=False):
        review = (await self.client.get("/api/v1/routes/review")).json()
        self.containers.calls.clear()
        return await self.client.post(
            f"/api/v1/routes/apply{'?force=true' if force else ''}",
            headers=self.mutable_headers,
            json={
                "expected_revision_id": review["saved_revision_id"],
                "acknowledged_connections": review["interruption_names"],
            },
        )

    async def test_system_is_local_and_returns_security_headers(self):
        response = await self.client.get("/api/v1/system")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["csrf_token"], "test-csrf-token")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertEqual(response.headers["cache-control"], "no-store")

    async def test_update_check_requires_csrf_and_reports_failures_as_a_coded_error(self):
        released = {"status": "available", "latest_version": "1.0.0"}
        with patch("tunnelboard.application.check_for_updates", return_value=released) as check:
            refused = await self.client.post("/api/v1/updates/check")
            self.assertEqual(refused.status_code, 403)
            check.assert_not_called()
            response = await self.client.post(
                "/api/v1/updates/check", headers=self.mutable_headers
            )
        self.assertEqual(response.json(), released)

        with patch(
            "tunnelboard.application.check_for_updates",
            side_effect=update_check_error("offline"),
        ):
            failed = await self.client.post(
                "/api/v1/updates/check", headers=self.mutable_headers
            )
        self.assertGreaterEqual(failed.status_code, 400)
        self.assertEqual(failed.json()["code"], "error.update_check_failed")

    async def test_destination_diagnostic_runs_off_loop_and_enforces_strict_payload(self):
        calls = []

        class Result:
            def to_dict(self):
                return {
                    "destination": {
                        "input_kind": "domain", "host": "service.example.com",
                        "port": 443, "scheme": None,
                        "display_target": "service.example.com",
                    },
                    "selected_client": "alpha", "owner_client": "alpha",
                    "outcome": "reachable", "stages": [], "primary_action": None,
                }

        class Service:
            def diagnose(self, settings, selected, destination, port, *, cancelled):
                calls.append((selected.name, destination, port, cancelled.is_set()))
                return Result()

        self.app.state.application.destination_diagnostics = Service()
        response = await self.client.post(
            "/api/v1/vpns/alpha/destination-diagnostics",
            headers=self.mutable_headers,
            json={"destination": "service.example.com", "port": 443},
        )
        invalid = await self.client.post(
            "/api/v1/vpns/alpha/destination-diagnostics",
            headers=self.mutable_headers,
            json={"destination": "service.example.com", "port": 443, "runtime": "docker"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["outcome"], "reachable")
        self.assertEqual(calls, [("alpha", "service.example.com", 443, False)])
        self.assertEqual(invalid.status_code, 422)

    async def test_name_lookup_returns_the_service_result_and_refuses_addresses(self):
        from tunnelboard.name_lookup import NameLookupService

        class Host:
            def dns(self, _hostname, _timeout):
                raise TimeoutError

        self.app.state.application.name_lookup = NameLookupService(
            query=lambda _client, _hostname: ("10.99.0.5",), host=Host()
        )
        found = await self.client.post(
            "/api/v1/name-lookup",
            headers=self.mutable_headers,
            json={"address": "https://intranet.corp.example.com/start"},
        )
        refused = await self.client.post(
            "/api/v1/name-lookup",
            headers=self.mutable_headers,
            json={"address": "10.99.0.5"},
        )
        self.assertEqual(found.status_code, 200)
        self.assertEqual(found.json()["host"], "intranet.corp.example.com")
        self.assertEqual({item["state"] for item in found.json()["results"]}, {"found"})
        self.assertGreaterEqual(refused.status_code, 400)
        self.assertEqual(refused.json()["code"], "error.name_lookup_address")

    async def test_destination_diagnostic_can_be_cancelled_without_runtime_access(self):
        application = self.app.state.application
        cancellation = threading.Event()
        with application._destination_diagnostic_lock:
            application._destination_diagnostic_cancellations["alpha"] = cancellation
        response = await self.client.delete(
            "/api/v1/vpns/alpha/destination-diagnostics",
            headers=self.mutable_headers,
        )
        with application._destination_diagnostic_lock:
            application._destination_diagnostic_cancellations.pop("alpha", None)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"cancelled": True})
        self.assertTrue(cancellation.is_set())

    async def test_application_preferences_are_read_and_updated_explicitly(self):
        current = await self.client.get("/api/v1/preferences")
        updated = await self.client.put(
            "/api/v1/preferences",
            headers=self.mutable_headers,
            json={"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"},
        )
        invalid = await self.client.put(
            "/api/v1/preferences",
            headers=self.mutable_headers,
            json={"show_in_tray": False, "start_at_login": True, "locale": "en", "extra": True},
        )

        self.assertEqual(
            current.json(),
            {"show_in_tray": True, "start_at_login": False, "locale": "system"},
        )
        self.assertEqual(
            updated.json(),
            {"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"},
        )
        self.assertEqual(invalid.status_code, 422)

    async def test_transport_exclusion_report_is_read_only_and_disabled_by_default(self):
        self.containers.running = False

        response = await self.client.get("/api/v1/routes/transport-exclusion")

        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertFalse(report["enabled"])
        self.assertIsNone(report["configured"])
        self.assertFalse(report["platform_default"])
        self.assertEqual(report["limit"], 32)
        self.assertEqual(
            [(item["name"], item["running"], item["covered"]) for item in report["connections"]],
            [("alpha", False, False), ("beta", False, False)],
        )
        mutating = [call for call in self.containers.calls if call[0] != "is_running"]
        self.assertEqual(mutating, [])

    async def test_vpn_transitions_emit_deduplicated_named_notifications(self):
        self.preferences.value = ApplicationPreferences(locale="en")
        first = await self.client.get("/api/v1/vpns")
        self.assertEqual(first.status_code, 200)
        self.assertIn(("alpha · OpenVPN", "Connected", None), self.notifications)
        count = len(self.notifications)

        await self.client.get("/api/v1/vpns")
        self.assertEqual(len(self.notifications), count)

        self.containers.observation_status = "degraded"
        await self.client.get("/api/v1/vpns")
        self.assertIn(("alpha · OpenVPN", "Connection lost", None), self.notifications)

        self.containers.observation_status = "connected"
        await self.client.get("/api/v1/vpns")
        self.assertIn(
            ("alpha · OpenVPN", "Reconnected successfully", None),
            self.notifications,
        )

        self.containers.observation_status = "stopped"
        await self.client.get("/api/v1/vpns")
        self.assertIn(("alpha · OpenVPN", "Stopped", None), self.notifications)

        self.notifications.clear()
        self.containers.observation_status = "connected"
        await self.client.get("/api/v1/vpns")
        self.assertIn(("alpha · OpenVPN", "Connected", None), self.notifications)
        self.assertNotIn(
            ("alpha · OpenVPN", "Reconnected successfully", None),
            self.notifications,
        )

    async def test_vpn_status_events_follow_the_persisted_snapshot_revision(self):
        snapshot = await self.client.get("/api/v1/vpns")
        event = await self.client.get("/api/v1/vpns/events?after=0")

        self.assertEqual(snapshot.status_code, 200)
        self.assertEqual(event.status_code, 200)
        revision = event.json()["revision"]
        self.assertGreaterEqual(revision, 1)

        await self.client.get("/api/v1/vpns")

        self.assertEqual(
            self.app.state.application.wait_for_status_change(
                revision, timeout=0.001
            ),
            {"revision": revision},
        )

    async def test_authentication_notification_carries_the_direct_sign_in_action(self):
        self.preferences.value = ApplicationPreferences(locale="en")
        await self.client.get("/api/v1/vpns")
        self.containers.observation_status = "auth_required"
        self.containers.observation_challenge = Challenge(
            "a" * 22,
            AuthMethod.OIDC,
            prompt_code="driver.auth.browser_required",
            sign_in_url="https://login.example/authorize",
        ).to_dict()

        await self.client.get("/api/v1/vpns")

        self.assertIn(
            (
                "alpha · OpenVPN",
                "Authentication required",
                "https://login.example/authorize",
            ),
            self.notifications,
        )

    async def test_static_frontend_uses_hashed_csp_without_conflicting_header(self):
        response = await self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn('http-equiv="content-security-policy"', response.text.lower())
        self.assertIn("sha256-", response.text)
        self.assertNotIn("content-security-policy", response.headers)
        self.assertEqual(response.headers["x-frame-options"], "DENY")

    async def test_non_loopback_host_is_rejected(self):
        response = await self.client.get(
            "/api/v1/system", headers={"Host": "tunnelboard.attacker.example"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "error.invalid_host")
        self.assertEqual(response.json()["arguments"], {})
        self.assertEqual(response.headers["x-frame-options"], "DENY")

    async def test_mutation_requires_origin_and_csrf(self):
        payload = {"kind": "ip", "value": "10.1.0.1"}
        missing_origin = await self.client.post(
            "/api/v1/vpns/beta/routes", json=payload
        )
        self.assertEqual(missing_origin.status_code, 403)
        self.assertEqual(missing_origin.json()["code"], "error.invalid_origin")
        missing_csrf = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json=payload,
            headers={"Origin": "http://127.0.0.1:8844"},
        )
        self.assertEqual(missing_csrf.status_code, 403)
        self.assertEqual(missing_csrf.json()["code"], "error.invalid_csrf")

    async def test_route_conflict_is_structured(self):
        payload = {"kind": "ip", "value": "10.0.0.8"}
        add = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json=payload,
            headers=self.mutable_headers,
        )
        self.assertEqual(add.status_code, 409)
        self.assertEqual(add.json()["code"], "error.route_conflict")
        self.assertEqual(add.json()["existing"], "10.0.0.0/24")

    async def test_route_preview_endpoint_is_not_exposed(self):
        response = await self.client.post(
            "/api/v1/vpns/beta/routes/preview",
            json={"kind": "ip", "value": "10.1.0.8"},
            headers=self.mutable_headers,
        )
        self.assertEqual(response.status_code, 405)

    async def test_ip_route_accepts_a_local_dns_alias(self):
        payload = {
            "kind": "ip",
            "value": "10.1.0.8",
            "alias": "Database.Internal",
        }
        added = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json=payload,
            headers=self.mutable_headers,
        )
        self.assertEqual(
            added.json()["routes"],
            [
                {
                    "kind": "ip",
                    "value": "10.1.0.8/32",
                    "alias": "database.internal",
                }
            ],
        )
        self.assertEqual(added.status_code, 200)
        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(routes[0]["alias"], "database.internal")

    async def test_exact_and_wildcard_domain_routes_keep_their_identity(self):
        for value in ("portal.internal", "*.apps.internal"):
            response = await self.client.post(
                "/api/v1/vpns/beta/routes",
                json={"kind": "domain", "value": value},
                headers=self.mutable_headers,
            )
            self.assertEqual(response.status_code, 200)

        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(
            routes,
            [
                {"kind": "domain", "value": "portal.internal", "origin": "manual"},
                {"kind": "domain", "value": "*.apps.internal", "origin": "manual"},
            ],
        )

    async def test_route_can_be_edited_atomically(self):
        added = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json={
                "kind": "ip",
                "value": "10.1.0.8",
                "alias": "old.internal",
            },
            headers=self.mutable_headers,
        )
        self.assertEqual(added.status_code, 200)
        edit = {
            "original_kind": "ip",
            "original_value": "10.1.0.8/32",
            "kind": "ip",
            "value": "10.1.0.9",
            "alias": "new.internal",
        }

        updated = await self.client.put(
            "/api/v1/vpns/beta/routes",
            json=edit,
            headers=self.mutable_headers,
        )
        self.assertEqual(updated.status_code, 200)
        self.assertTrue(updated.json()["pending_apply"])
        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(
            routes,
            [
                {
                    "kind": "ip",
                    "value": "10.1.0.9/32",
                    "alias": "new.internal",
                    "origin": "manual",
                }
            ],
        )

    async def test_route_type_change_is_listed_and_persisted_explicitly(self):
        added = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json={"kind": "ip", "value": "198.51.100.0"},
            headers=self.mutable_headers,
        )
        self.assertEqual(added.status_code, 200)

        updated = await self.client.put(
            "/api/v1/vpns/beta/routes",
            json={
                "original_kind": "ip",
                "original_value": "198.51.100.0/32",
                "kind": "network",
                "value": "198.51.100.0/24",
            },
            headers=self.mutable_headers,
        )

        self.assertEqual(updated.status_code, 200)
        self.assertTrue(updated.json()["pending_apply"])
        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(
            routes, [{"kind": "network", "value": "198.51.100.0/24", "origin": "manual"}]
        )
        persisted = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertEqual(
            persisted["clients"][1]["routes"],
            [{"type": "network", "value": "198.51.100.0/24"}],
        )

    async def test_single_address_network_keeps_its_selected_type(self):
        response = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json={"kind": "network", "value": "198.51.100.0"},
            headers=self.mutable_headers,
        )

        self.assertEqual(response.status_code, 200)
        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(
            routes, [{"kind": "network", "value": "198.51.100.0/32", "origin": "manual"}]
        )

    async def test_resource_setup_preview_and_atomic_save_share_the_http_contract(self):
        payload = {
            "route": {"kind": "domain", "value": "App.Example.com"},
            "destination": "app.example.com",
            "destination_port": 443,
            "internal_dns": "192.0.2.53",
            "service": {
                "name": "Operations portal",
                "protocol": "https",
                "host": "app.example.com",
                "port": 443,
                "path": "/status",
                "action": "open",
                "probe_interval_seconds": None,
                "routing_pending": False,
            },
        }
        preview = await self.client.post(
            "/api/v1/vpns/beta/resource-setup/preview",
            json=payload,
            headers=self.mutable_headers,
        )
        saved = await self.client.post(
            "/api/v1/vpns/beta/resource-setup",
            json=payload,
            headers=self.mutable_headers,
        )
        invalid = await self.client.post(
            "/api/v1/vpns/beta/resource-setup/preview",
            json={**payload, "repository": True},
            headers=self.mutable_headers,
        )

        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.json()["routes"], [{"kind": "domain", "value": "app.example.com"}])
        self.assertEqual(saved.status_code, 200)
        self.assertTrue(saved.json()["activation_pending"])
        document = json.loads(self.config.read_text(encoding="utf-8"))
        beta = document["clients"][1]
        self.assertEqual(beta["internal_dns"], "192.0.2.53")
        listed = {
            item["id"]: item for item in (await self.client.get("/api/v1/vpns")).json()["items"]
        }
        self.assertEqual(listed["beta"]["internal_dns"], "192.0.2.53")
        self.assertIsNone(listed["alpha"]["internal_dns"])
        self.assertEqual(beta["routes"], [{"type": "domain", "value": "app.example.com"}])
        self.assertEqual(beta["resource_setup"]["destination"]["port"], 443)
        self.assertEqual(beta["services"][0]["name"], "Operations portal")
        self.assertTrue(saved.json()["service"]["routing_complete"])
        self.assertEqual(invalid.status_code, 422)

    async def test_explicit_transfer_and_remove_are_persisted(self):
        transfer = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json={"kind": "network", "value": "10.0.0.0/25", "transfer": True},
            headers=self.mutable_headers,
        )
        self.assertEqual(transfer.status_code, 200)
        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(
            routes, [{"kind": "network", "value": "10.0.0.0/25", "origin": "manual"}]
        )
        removed = await self.client.delete(
            "/api/v1/vpns/beta/routes",
            params={"kind": "network", "value": "10.0.0.0/25"},
            headers=self.mutable_headers,
        )
        self.assertEqual(removed.status_code, 200)
        self.assertTrue(removed.json()["pending_apply"])

    async def test_prerequisite_check_rejects_removed_deep_probe_fields(self):
        response = await self.client.post(
            "/api/v1/prerequisites/check",
            json={"deep": True},
            headers=self.mutable_headers,
        )
        self.assertEqual(response.status_code, 422)

    async def test_pending_routes_can_be_applied_asynchronously(self):
        listed = await self.client.get("/api/v1/vpns")
        self.assertTrue(listed.json()["items"][0]["routes_pending_apply"])

        response = await self.reviewed_route_apply()
        self.assertEqual(response.status_code, 202)
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertFalse(operation.json()["result"]["pending"])
        self.assertEqual(self.route_apply.calls, [self.config])

    async def test_route_review_history_and_stale_apply_are_transport_safe(self):
        review = await self.client.get("/api/v1/routes/review")
        history = await self.client.get("/api/v1/routes/history", params={"limit": 50, "offset": 0})
        invalid_page = await self.client.get("/api/v1/routes/history", params={"limit": 51})
        missing_review = await self.client.post(
            "/api/v1/routes/apply", headers=self.mutable_headers
        )

        self.assertEqual(review.status_code, 200)
        self.assertTrue(review.json()["saved_revision_id"])
        self.assertLessEqual(len(history.json()["items"]), 50)
        self.assertEqual(invalid_page.status_code, 422)
        self.assertEqual(missing_review.status_code, 422)

        self.containers.calls.clear()
        stale = await self.client.post(
            "/api/v1/routes/apply",
            headers=self.mutable_headers,
            json={
                "expected_revision_id": "stale-revision",
                "acknowledged_connections": [],
            },
        )
        operation_id = stale.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "failed")
        self.assertEqual(operation.json()["error_code"], "error.route_review_stale")
        self.assertNotIn("stop_many", [call[0] for call in self.containers.calls])

    async def test_all_routes_can_be_forced_through_the_same_apply_service(self):
        response = await self.reviewed_route_apply(force=True)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["operation"]["kind"], "reapply_all_routes")
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertEqual(self.route_apply.calls, [self.config])

    async def test_route_apply_recreates_only_containers_that_were_running(self):
        self.containers.running = True
        self.containers.calls.clear()

        response = await self.reviewed_route_apply()
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertEqual(operation.json()["result"]["restarted_connections"], 2)
        self.assertEqual(
            self.containers.calls,
            [
                ("is_running", "alpha"),
                ("is_running", "beta"),
                ("stop_many", ("alpha", "beta")),
                ("wait_stopped", ("alpha", "beta")),
                ("restart", "alpha"),
                ("restart", "beta"),
            ],
        )

    async def test_route_apply_reports_the_recreated_connection_as_reconnected(self):
        self.preferences.value = ApplicationPreferences(locale="en")
        self.containers.running = True
        await self.client.get("/api/v1/vpns")
        self.notifications.clear()

        response = await self.reviewed_route_apply()
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        await self.client.get("/api/v1/vpns")

        self.assertIn(
            ("alpha · OpenVPN", "Reconnected successfully", None),
            self.notifications,
        )

    async def test_route_apply_is_rejected_before_queueing_when_runtime_is_down(self):
        self.containers.runtime = RuntimeAvailability(
            "stopped", "docker", "test-runtime", "test runtime is stopped", "Start it"
        )

        response = await self.reviewed_route_apply()

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "prerequisite.runtime.unavailable")
        self.assertEqual(self.route_apply.calls, [])

    async def test_routing_service_setup_has_a_dedicated_operation(self):
        response = await self.client.post(
            "/api/v1/routing-service/setup", headers=self.mutable_headers
        )
        self.assertEqual(response.status_code, 202)
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertEqual(operation.json()["kind"], "setup_routing_service")
        self.assertEqual(operation.json()["result"]["restarted_connections"], 0)
        self.assertEqual(self.route_apply.calls, [self.config])
        self.assertEqual(
            self.containers.calls,
            [
                ("is_running", "alpha"),
                ("is_running", "beta"),
                ("stop_many", ()),
            ],
        )

    async def test_native_service_logs_are_read_locally_with_a_bounded_tail(self):
        self.enterContext(
            patch(
                "tunnelboard.application.native_service_logs",
                return_value=NativeServiceLogs(
                    20,
                    "started\nFATAL service failed",
                    "FATAL service failed",
                ),
            )
        )

        response = await self.client.get("/api/v1/routing-service/logs?tail=20")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["tail"], 20)
        self.assertEqual(response.json()["output"], "started\nFATAL service failed")
        self.assertEqual(response.json()["last_error"], "FATAL service failed")

        rejected = await self.client.get("/api/v1/routing-service/logs?tail=2001")
        self.assertEqual(rejected.status_code, 422)


class FakeTunnelAdapter:
    """A driver that is up and asking for nothing.

    Every connection now runs a contract driver, so a container service stand-in
    needs one too; without it the start operation waits out its grace period for a
    driver that never answers.
    """

    def status(self, _settings, client):
        from tunnelboard.tunnel import DriverStatus
        from tunnelboard_tunnel_contract import Observation, TunnelState

        return DriverStatus(
            Observation(
                state=TunnelState.CONNECTED,
                kind=client.driver,
                client=client.name,
                killswitch_active=True,
                proxy_listening=True,
                tunnel_interface="tun0",
            )
        )

    def sign_in_url(self, _client):
        return None


class FakeContainerService:
    def __init__(self):
        self.calls = []
        self.purged = []
        self.wait_error = None
        self.running = False
        self.tunnels = FakeTunnelAdapter()
        self.runtime = RuntimeAvailability(
            "ready", "docker", "test-runtime", "test runtime is ready", None
        )
        self.observation_status = "connected"
        self.observation_challenge = None

    def start(self, _settings, client):
        self.calls.append(("start", client.name))
        self.running = True

    def wait_ready(self, _settings, client, **_kwargs):
        self.calls.append(("wait_ready", client.name))
        if self.wait_error is not None:
            raise self.wait_error
        return {"Status": "running", "Health": {"Status": "healthy"}}

    def inspect_all(self, settings):
        return {
            client.name: ContainerObservation(
                self.observation_status,
                "healthy",
                True,
                "2026-08-13T12:00:00Z",
                0,
                challenge=self.observation_challenge,
            )
            for client in settings.clients
        }

    def runtime_availability(self, _settings):
        return self.runtime

    def inspect_all_with_runtime(self, settings):
        runtime = self.runtime_availability(settings)
        if not runtime.ready:
            return runtime, {
                client.name: ContainerObservation(
                    "stopped", None, False, None, 0, driver=client.driver
                )
                for client in settings.clients
            }
        return runtime, self.inspect_all(settings)

    def stop(self, _settings, client):
        self.calls.append(("stop", client.name))
        self.running = False

    def restart(self, _settings, client):
        self.calls.append(("restart", client.name))
        self.running = True

    def remove(self, _settings, client, *, purge_state=False):
        self.calls.append(("remove", client.name))
        if purge_state:
            self.purged.append(client.name)
        self.running = False

    def is_running(self, _settings, client):
        self.calls.append(("is_running", client.name))
        return self.running

    def stop_named_many(self, settings, clients):
        names = tuple(client.name for client in clients)
        self.calls.append(("stop_many", names))
        self.running = False

    def wait_stopped(self, _settings, clients):
        self.calls.append(("wait_stopped", tuple(client.name for client in clients)))

    def logs(self, _settings, client, tail=500):
        self.calls.append(("logs", client.name, tail))
        return "tunnel | OpenVPN stopped\nsocks | proxy stopped"


class OnboardingApiTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        (root / "clients").mkdir()
        self.config = root / "clients.json"
        empty = configuration()
        empty["clients"] = []
        self.config.write_text(json.dumps(empty), encoding="utf-8")
        self.containers = FakeContainerService()
        self.routing_state = "missing"
        self.executor = OperationExecutor(
            OperationStore(root / "data/tunnelboard.sqlite3"), max_workers=1
        )
        app = create_app(
            self.config,
            csrf_token="test-csrf-token",
            prerequisite_checker=prerequisite_report,
            client_service=ClientService(
                ConfigRepository(self.config), ClientFileStore(root), MemoryCredentialStore()
            ),
            container_service=self.containers,
            operation_executor=self.executor,
            # No real image is built in a test; the build path has its own.
            image_builder=lambda *_args, **_kwargs: None,
            # The routing service of the machine running the tests must not decide.
            host_tun_provider_factory=lambda _settings: SimpleNamespace(
                inspect=lambda: SimpleNamespace(state=self.routing_state)
            ),
        )
        self.client = AsyncClient(
            transport=ASGITransport(app=app), base_url="http://127.0.0.1:8844"
        )
        self.headers = {
            "Origin": "http://127.0.0.1:8844",
            "X-TunnelBoard-CSRF": "test-csrf-token",
        }

    async def asyncTearDown(self):
        await self.client.aclose()
        self.executor.shutdown()
        self.temporary.cleanup()

    async def test_create_openvpn_runs_as_an_operation_without_returning_secrets(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "alice", "password": "secret"},
            files={"profile": ("company.ovpn", b"client\nremote 203.0.113.10 1194\nauth-user-pass\n")},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 202)
        self.assertNotIn("secret", response.text)
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertEqual(operation.json()["result"]["client"], "alpha")
        self.assertNotIn("secret", operation.text)
        self.assertEqual(
            self.containers.calls, [("start", "alpha"), ("wait_ready", "alpha")]
        )
        vpns = await self.client.get("/api/v1/vpns")
        self.assertTrue(vpns.json()["items"][0]["credentials_configured"])
        self.assertEqual(vpns.json()["items"][0]["status"], "connected")

    async def test_json_archive_encrypts_credentials_and_overwrites_selected_connection(self):
        created = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "alice", "password": "private-password"},
            files={
                "profile": (
                    "alpha.ovpn",
                    b"client\nremote 203.0.113.10 1194\nauth-user-pass\n",
                )
            },
            headers=self.headers,
        )
        operation_id = created.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")

        exported = await self.client.post(
            "/api/v1/connections/export",
            json={"connections": ["alpha"], "include_credentials": True},
            headers=self.headers,
        )
        self.assertEqual(exported.status_code, 200)
        archive = exported.json()["content"]
        key = exported.json()["secret_key"]
        self.assertEqual(json.loads(archive)["connections"][0]["credential"]["username"], "alice")
        self.assertNotIn("private-password", archive)
        self.assertIsInstance(key, str)

        inspected = await self.client.post(
            "/api/v1/connections/import/inspect",
            files={"archive": ("connections.json", archive, "application/json")},
            headers=self.headers,
        )
        self.assertEqual(
            inspected.json(),
            {
                "connections": [
                    {"name": "alpha", "conflict": True, "credentials_encrypted": True}
                ],
                "requires_key": True,
            },
        )

        before_invalid_import = self.config.read_bytes()
        before_invalid_calls = list(self.containers.calls)
        invalid = await self.client.post(
            "/api/v1/connections/import",
            data={
                "connections": '["alpha"]',
                "secret_key": "abcDEF123",
                "restore_credentials": "true",
            },
            files={"archive": ("connections.json", archive, "application/json")},
            headers=self.headers,
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.json()["code"], "error.archive_key_invalid")
        self.assertEqual(self.config.read_bytes(), before_invalid_import)
        self.assertEqual(self.containers.calls, before_invalid_calls)

        imported = await self.client.post(
            "/api/v1/connections/import",
            data={
                "connections": '["alpha"]',
                "secret_key": key,
                "restore_credentials": "true",
            },
            files={"archive": ("connections.json", archive, "application/json")},
            headers=self.headers,
        )
        self.assertEqual(imported.status_code, 202)
        operation_id = imported.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertEqual(operation.json()["result"]["overwritten"], ["alpha"])
        self.assertIn(("remove", "alpha"), self.containers.calls)
        self.assertIn("alpha", self.containers.purged)

    async def test_archive_reimports_field_based_drivers_without_a_profile_config(self):
        async def completed(response):
            self.assertEqual(response.status_code, 202, response.text)
            operation_id = response.json()["operation"]["id"]
            for _ in range(100):
                operation = await self.client.get(f"/api/v1/operations/{operation_id}")
                if operation.json()["status"] in {"succeeded", "failed"}:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(operation.json()["status"], "succeeded", operation.text)
            return operation.json()["result"]

        cases = (
            ("fortinet", {"gateway": "vpn.example.com"}, "password"),
            ("pangolin", {"endpoint": "https://vpn.example.org"}, "device"),
        )
        for driver, options, authentication in cases:
            with self.subTest(driver=driver):
                name = f"customer-{driver}"
                await completed(await self.client.post(
                    "/api/v1/vpns", headers=self.headers,
                    data={
                        "name": name, "driver": driver, "authentication": authentication,
                        "driver_config": json.dumps(options),
                        "username": "example-user" if driver == "fortinet" else "",
                        "password": "example-password" if driver == "fortinet" else "",
                    },
                ))
                exported = await self.client.post(
                    "/api/v1/connections/export", headers=self.headers,
                    json={"connections": [name], "include_credentials": True},
                )
                self.assertEqual(exported.status_code, 200)
                archive = exported.json()["content"]
                self.assertNotIn("config", json.loads(archive)["connections"][0]["configuration"])
                key = exported.json()["secret_key"]
                self.assertEqual(len(key), 43)
                for restore in (True, False):
                    result = await completed(await self.client.post(
                        "/api/v1/connections/import", headers=self.headers,
                        data={
                            "connections": json.dumps([name]), "secret_key": key if restore else "",
                            "restore_credentials": str(restore).lower(),
                        },
                        files={"archive": ("connections.json", archive, "application/json")},
                    ))
                    self.assertEqual(result["overwritten"], [name])
                    entry = next(item for item in json.loads(self.config.read_text())["clients"] if item["name"] == name)
                    self.assertNotIn("config", entry)
                    self.assertEqual(entry["driver_config"], options)
                    self.assertEqual("credential_ref" in entry, restore and driver == "fortinet")
                self.assertIn(name, self.containers.purged)

    async def test_stopped_runtime_keeps_status_readable_and_rejects_onboarding(self):
        self.containers.runtime = RuntimeAvailability(
            "stopped",
            "docker",
            "orbstack",
            "OrbStack is installed but not running.",
            "Start OrbStack, then check again.",
        )

        listed = await self.client.get("/api/v1/vpns")
        rejected = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "", "password": ""},
            files={
                "profile": (
                    "alpha.ovpn",
                    b"client\nremote 203.0.113.10 1194\n",
                )
            },
            headers=self.headers,
        )

        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["runtime"]["state"], "stopped")
        self.assertEqual(rejected.status_code, 503)
        self.assertEqual(rejected.json()["code"], "prerequisite.runtime.unavailable")
        self.assertEqual(self.containers.calls, [])
        self.assertEqual(json.loads(self.config.read_text())["clients"], [])

    async def test_inactive_routing_refuses_to_start_a_connection_before_queueing(self):
        self.config.write_text(json.dumps(configuration()), encoding="utf-8")
        for state in ("stopped", "failed", "outdated"):
            self.routing_state = state
            for action in ("start", "restart"):
                with self.subTest(state=state, action=action):
                    response = await self.client.post(
                        f"/api/v1/vpns/alpha/{action}", headers=self.headers
                    )
                    self.assertEqual(response.status_code, 400)
                    self.assertEqual(
                        response.json()["code"], "error.host_routing_inactive"
                    )
        self.assertEqual(self.containers.calls, [])

        # Stopping is always possible, and a missing service only leaves SOCKS5.
        for state, action in (("stopped", "stop"), ("missing", "start")):
            self.routing_state = state
            with self.subTest(state=state, action=action):
                response = await self.client.post(
                    f"/api/v1/vpns/alpha/{action}", headers=self.headers
                )
                self.assertEqual(response.status_code, 202)
                # The operation writes below the directory that the teardown removes.
                operation_id = response.json()["operation"]["id"]
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    operation = await self.client.get(f"/api/v1/operations/{operation_id}")
                    if operation.json()["status"] in {"succeeded", "failed"}:
                        break
                    await asyncio.sleep(0.01)
                self.assertEqual(operation.json()["status"], "succeeded")

    async def test_stopped_runtime_rejects_container_mutations_before_queueing(self):
        self.config.write_text(json.dumps(configuration()), encoding="utf-8")
        self.containers.runtime = RuntimeAvailability(
            "stopped",
            "docker",
            "docker",
            "Docker is installed but not running.",
            "Start Docker, then check again.",
        )
        requests = [
            await self.client.post("/api/v1/vpns/alpha/start", headers=self.headers),
            await self.client.put(
                "/api/v1/vpns/alpha/configuration",
                data={
                    "name": "alpha",
                    "authentication": "password",
                    "driver_config": "{}",
                    "credentials": "keep",
                },
                headers=self.headers,
            ),
            await self.client.delete(
                "/api/v1/vpns/alpha/container", headers=self.headers
            ),
            await self.client.request(
                "DELETE",
                "/api/v1/vpns/alpha",
                json={"confirm_name": "alpha"},
                headers=self.headers,
            ),
        ]

        self.assertTrue(all(response.status_code == 503 for response in requests))
        self.assertTrue(
            all(
                response.json()["code"] == "prerequisite.runtime.unavailable"
                for response in requests
            )
        )
        self.assertEqual(self.containers.calls, [])

    async def test_create_openvpn_accepts_external_bundle_files(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={"name": "bundle", "username": "", "password": ""},
            files=[
                (
                    "profile",
                    (
                        "bundle.ovpn",
                        b"client\nremote 203.0.113.10 1194\nca corp-ca.pem\n",
                    ),
                ),
                ("support_files", ("corp-ca.pem", b"certificate authority")),
            ],
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 202)
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.assertEqual(
            (Path(self.temporary.name) / "clients/bundle/corp-ca.pem").read_bytes(),
            b"certificate authority",
        )

    async def test_a_stopped_openvpn_connection_can_replace_its_profile_bundle(self):
        created = await self.client.post(
            "/api/v1/vpns",
            data={"name": "bundle"},
            files=[
                (
                    "profile",
                    (
                        "old.ovpn",
                        b"client\nremote 203.0.113.10 1194\nca old.pem\n",
                    ),
                ),
                ("support_files", ("old.pem", b"old certificate")),
            ],
            headers=self.headers,
        )
        operation_id = created.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(operation.json()["status"], "succeeded")
        self.containers.running = False

        response = await self.client.put(
            "/api/v1/vpns/bundle/configuration",
            data={
                "name": "bundle",
                "authentication": "password",
                "driver_config": "{}",
                "credentials": "keep",
            },
            files=[
                (
                    "profile",
                    (
                        "replacement.ovpn",
                        b"client\nremote 198.51.100.10 1194\nca replacement.pem\n",
                    ),
                ),
                ("support_files", ("replacement.pem", b"new certificate")),
            ],
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 200, response.text)
        root = Path(self.temporary.name) / "clients/bundle"
        self.assertTrue((root / "bundle.ovpn").is_file())
        self.assertTrue((root / "replacement.pem").is_file())
        self.assertFalse((root / "old.pem").exists())

    async def test_failed_onboarding_stops_the_container(self):
        self.containers.wait_error = RuntimeError("OpenVPN failed")
        response = await self.client.post(
            "/api/v1/vpns",
            data={"name": "broken", "username": "", "password": ""},
            files={
                "profile": (
                    "broken.ovpn",
                    b"client\nremote 203.0.113.10 1194\n",
                )
            },
            headers=self.headers,
        )
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            operation = await self.client.get(f"/api/v1/operations/{operation_id}")
            if operation.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(operation.json()["status"], "failed")
        self.assertEqual(
            self.containers.calls,
            [("start", "broken"), ("wait_ready", "broken"), ("stop", "broken")],
        )

    async def test_container_lifecycle_action_is_asynchronous(self):
        create = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "", "password": ""},
            files={"profile": ("alpha.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        create_id = create.json()["operation"]["id"]
        for _ in range(100):
            created = await self.client.get(f"/api/v1/operations/{create_id}")
            if created.json()["status"] == "succeeded":
                break
            await asyncio.sleep(0.01)
        response = await self.client.post(
            "/api/v1/vpns/alpha/stop", headers=self.headers
        )
        self.assertEqual(response.status_code, 202)
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            stopped = await self.client.get(f"/api/v1/operations/{operation_id}")
            if stopped.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(stopped.json()["status"], "succeeded")
        self.assertIn(("stop", "alpha"), self.containers.calls)

    async def test_a_query_string_cannot_choose_the_lifecycle_action(self):
        lifecycle_routes = [
            route
            for route in self.client._transport.app.routes
            if getattr(route, "path", "") in {
                f"/api/v1/vpns/{{client}}/{action}"
                for action in ("start", "stop", "restart", "test", "container")
            }
            and getattr(route, "endpoint", None) is not None
            and getattr(route.endpoint, "__name__", "") == "endpoint"
        ]
        self.assertGreaterEqual(len(lifecycle_routes), 5)
        for route in lifecycle_routes:
            with self.subTest(path=route.path):
                self.assertEqual(
                    [parameter.name for parameter in route.dependant.query_params], []
                )

    async def test_compose_logs_include_all_services_after_the_container_stops(self):
        create = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "", "password": ""},
            files={"profile": ("alpha.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        operation_id = create.json()["operation"]["id"]
        for _ in range(100):
            created = await self.client.get(f"/api/v1/operations/{operation_id}")
            if created.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)

        response = await self.client.get("/api/v1/vpns/alpha/logs?tail=250")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["client"], "alpha")
        self.assertEqual(response.json()["tail"], 250)
        self.assertIn("tunnel | OpenVPN stopped", response.json()["output"])
        self.assertIn(("logs", "alpha", 250), self.containers.calls)

    async def test_connection_test_starts_a_stopped_container_first(self):
        create = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "", "password": ""},
            files={"profile": ("alpha.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        create_id = create.json()["operation"]["id"]
        for _ in range(100):
            created = await self.client.get(f"/api/v1/operations/{create_id}")
            if created.json()["status"] == "succeeded":
                break
            await asyncio.sleep(0.01)

        stopped = await self.client.post(
            "/api/v1/vpns/alpha/stop", headers=self.headers
        )
        stopped_id = stopped.json()["operation"]["id"]
        for _ in range(100):
            stop_operation = await self.client.get(
                f"/api/v1/operations/{stopped_id}"
            )
            if stop_operation.json()["status"] == "succeeded":
                break
            await asyncio.sleep(0.01)

        self.containers.calls.clear()
        response = await self.client.post(
            "/api/v1/vpns/alpha/test", headers=self.headers
        )
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            tested = await self.client.get(f"/api/v1/operations/{operation_id}")
            if tested.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(tested.json()["status"], "succeeded")
        self.assertEqual(
            self.containers.calls,
            [("is_running", "alpha"), ("start", "alpha"), ("wait_ready", "alpha")],
        )

    async def test_failed_connection_test_stops_a_container_started_for_the_test(self):
        create = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "", "password": ""},
            files={"profile": ("alpha.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        create_id = create.json()["operation"]["id"]
        for _ in range(100):
            created = await self.client.get(f"/api/v1/operations/{create_id}")
            if created.json()["status"] == "succeeded":
                break
            await asyncio.sleep(0.01)
        self.containers.running = False
        self.containers.wait_error = RuntimeError("SOCKS5 unavailable")
        self.containers.calls.clear()

        response = await self.client.post(
            "/api/v1/vpns/alpha/test", headers=self.headers
        )
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            tested = await self.client.get(f"/api/v1/operations/{operation_id}")
            if tested.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(tested.json()["status"], "failed")
        self.assertEqual(
            self.containers.calls,
            [
                ("is_running", "alpha"),
                ("start", "alpha"),
                ("wait_ready", "alpha"),
                ("stop", "alpha"),
            ],
        )

    async def test_remove_vpn_requires_name_confirmation_and_removes_local_state(self):
        create = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "username": "", "password": ""},
            files={"profile": ("alpha.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        create_id = create.json()["operation"]["id"]
        for _ in range(100):
            created = await self.client.get(f"/api/v1/operations/{create_id}")
            if created.json()["status"] == "succeeded":
                break
            await asyncio.sleep(0.01)

        rejected = await self.client.request(
            "DELETE",
            "/api/v1/vpns/alpha",
            json={"confirm_name": "not-alpha"},
            headers=self.headers,
        )
        self.assertEqual(rejected.status_code, 400)
        self.assertTrue((Path(self.temporary.name) / "clients/alpha").is_dir())

        response = await self.client.request(
            "DELETE",
            "/api/v1/vpns/alpha",
            json={"confirm_name": "alpha"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 202)
        operation_id = response.json()["operation"]["id"]
        for _ in range(100):
            removed = await self.client.get(f"/api/v1/operations/{operation_id}")
            if removed.json()["status"] in {"succeeded", "failed"}:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(removed.json()["status"], "succeeded")
        self.assertEqual(removed.json()["result"]["client"], "alpha")
        self.assertIn(("remove", "alpha"), self.containers.calls)
        self.assertIn("alpha", self.containers.purged)
        self.assertFalse((Path(self.temporary.name) / "clients/alpha").exists())
        self.assertEqual((await self.client.get("/api/v1/vpns")).json()["items"], [])

class FakeShellProcess:
    def __init__(self):
        self.output = io.BytesIO(b"shell ready\n")
        self.input = bytearray()
        self.sizes = []
        self.closed = False
        self.closed_event = threading.Event()

    def read(self, size=4096):
        output = self.output.read(size)
        if output:
            return output
        self.closed_event.wait(5)
        return b""

    def write(self, data):
        self.input.extend(data)

    def resize(self, rows, columns):
        self.sizes.append((rows, columns))

    def close(self):
        self.closed = True
        self.closed_event.set()


class FakeDiagnosticService:
    def __init__(self):
        self.process = None

    def open_shell(self, _settings, _client):
        self.process = FakeShellProcess()
        return self.process


class ErrorMappingTestCase(unittest.TestCase):
    def test_errors_keep_their_cause_and_unexpected_ones_answer_json(self):
        from tunnelboard.credentials import CredentialStoreError, CredentialStoreReadiness

        failures = {}

        class Domain:
            abandoned_operations = 0

            def start_background_services(self):
                pass

            def application_preferences(self):
                raise failures["next"]

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "clients.json"
            config.write_text(json.dumps(configuration()), encoding="utf-8")
            app = create_app(config, static_directory=None, csrf_token="t", application=Domain())
            with TestClient(
                app, base_url="http://127.0.0.1:8844", raise_server_exceptions=False
            ) as client, redirect_stderr(io.StringIO()):
                try:
                    raise CredentialStoreError(CredentialStoreReadiness.LOCKED_OR_DENIED, "get")
                except CredentialStoreError as cause:
                    try:
                        raise TunnelBoardError("could not read preferences") from cause
                    except TunnelBoardError as wrapped:
                        failures["next"] = wrapped
                response = client.get("/api/v1/preferences")
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()["code"], "error.credential_store.locked_or_denied")

                failures["next"] = CredentialStoreError(
                    CredentialStoreReadiness.SERVICE_UNAVAILABLE, "get"
                )
                response = client.get("/api/v1/preferences")
                self.assertEqual(response.status_code, 503)

                failures["next"] = KeyError("bug")
                response = client.get("/api/v1/preferences")
                self.assertEqual(response.status_code, 500)
                self.assertEqual(response.json(), {"code": "error.internal", "arguments": {}})


class ConnectionMonitorTestCase(unittest.TestCase):
    def test_the_browser_server_monitors_connections_without_sinks(self):
        monitored = threading.Event()

        class Domain:
            abandoned_operations = 0

            def start_background_services(self):
                pass

            async def monitor_connections(self):
                monitored.set()
                await asyncio.Event().wait()

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "clients.json"
            config.write_text(json.dumps(configuration()), encoding="utf-8")
            for enabled in (False, True):
                monitored.clear()
                app = create_app(
                    config,
                    static_directory=None,
                    csrf_token="t",
                    application=Domain(),
                    monitor_connections=enabled,
                )
                with TestClient(app, base_url="http://127.0.0.1:8844"):
                    time.sleep(0.05)
                self.assertEqual(monitored.is_set(), enabled)


class BlockingFacadeTestCase(unittest.IsolatedAsyncioTestCase):
    async def test_create_and_shell_never_run_the_facade_on_the_event_loop(self):
        on_loop = {}

        def running_on_loop():
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return False
            return True

        class Domain:
            abandoned_operations = 0

            def start_background_services(self):
                pass

            def create_vpn(self, _payload):
                on_loop["create"] = running_on_loop()
                return {"operation": {"id": "op"}}

            def open_shell(self, _client):
                on_loop["shell"] = running_on_loop()
                raise OSError("no shell here")

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "clients.json"
            config.write_text(json.dumps(configuration()), encoding="utf-8")
            app = create_app(
                config, static_directory=None, csrf_token="t", application=Domain()
            )
            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://127.0.0.1:8844"
            ) as client:
                response = await client.post(
                    "/api/v1/vpns",
                    data={"name": "alpha"},
                    files={"profile": ("alpha.ovpn", b"client\nremote 192.0.2.1\n")},
                    headers={"Origin": "http://127.0.0.1:8844", "X-TunnelBoard-CSRF": "t"},
                )
            self.assertEqual(response.status_code, 202, response.text)

        def shell():
            with TestClient(app, base_url="http://127.0.0.1:8844") as client:
                with client.websocket_connect(
                    "/api/v1/vpns/alpha/shell",
                    headers={"Host": "127.0.0.1:8844", "Origin": "http://127.0.0.1:8844"},
                    subprotocols=["tunnelboard", "t"],
                ) as websocket:
                    websocket.receive_text()

        await asyncio.to_thread(shell)
        self.assertEqual(on_loop, {"create": False, "shell": False})


class ShellWebSocketTestCase(unittest.TestCase):
    def test_shell_requires_loopback_origin_and_csrf_subprotocol(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "clients.json"
            config.write_text(json.dumps(configuration()), encoding="utf-8")
            diagnostics = FakeDiagnosticService()
            app = create_app(
                config,
                static_directory=None,
                csrf_token="shell-token",
                prerequisite_checker=prerequisite_report,
                container_service=FakeContainerService(),
                diagnostic_service=diagnostics,
            )
            with TestClient(app, base_url="http://127.0.0.1:8844") as client:
                with self.assertRaises(WebSocketDisconnect):
                    with client.websocket_connect(
                        "/api/v1/vpns/alpha/shell",
                        headers={
                            "Host": "127.0.0.1:8844",
                            "Origin": "http://127.0.0.1:8844",
                        },
                        subprotocols=["tunnelboard", "wrong-token"],
                    ):
                        pass

                with client.websocket_connect(
                    "/api/v1/vpns/alpha/shell",
                    headers={
                        "Host": "127.0.0.1:8844",
                        "Origin": "http://127.0.0.1:8844",
                    },
                    subprotocols=["tunnelboard", "shell-token"],
                ) as websocket:
                    self.assertEqual(websocket.accepted_subprotocol, "tunnelboard")
                    self.assertEqual(websocket.receive_bytes(), b"shell ready\n")
                    websocket.send_bytes(b"\x03")
                    websocket.send_text(
                        json.dumps({"type": "resize", "rows": 31, "columns": 97})
                    )
                    for _ in range(100):
                        if (
                            diagnostics.process.input
                            and diagnostics.process.sizes
                        ):
                            break
                        time.sleep(0.001)
                    self.assertEqual(diagnostics.process.input, b"\x03")
                    self.assertEqual(diagnostics.process.sizes, [(31, 97)])


    def test_a_shell_that_cannot_open_explains_itself_in_the_operators_language(self):
        from tunnelboard.errors import TunnelBoardError
        from tunnelboard.localization import Message

        class Unavailable:
            def open_shell(self, _settings, _client):
                raise TunnelBoardError(
                    "the diagnostics image is missing",
                    operator_message=Message("error.diagnostics_image_unavailable", {}),
                )

        class Preferences:
            def read(self):
                return ApplicationPreferences()

        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "clients.json"
            config.write_text(json.dumps(configuration()), encoding="utf-8")
            app = create_app(
                config,
                static_directory=None,
                csrf_token="shell-token",
                prerequisite_checker=prerequisite_report,
                container_service=FakeContainerService(),
                diagnostic_service=Unavailable(),
                preference_service=Preferences(),
            )
            with TestClient(app, base_url="http://127.0.0.1:8844") as client:
                with client.websocket_connect(
                    "/api/v1/vpns/alpha/shell",
                    headers={
                        "Host": "127.0.0.1:8844",
                        "Origin": "http://127.0.0.1:8844",
                        "Accept-Language": "pt-BR,pt;q=0.9",
                    },
                    subprotocols=["tunnelboard", "shell-token"],
                ) as websocket:
                    text = websocket.receive_text()
        self.assertIn("Reinicie a conexão", text)
        self.assertNotIn("diagnostics image is missing", text)

if __name__ == "__main__":
    unittest.main()
