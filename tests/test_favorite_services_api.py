# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from starlette.testclient import TestClient

from tunnelboard.api import create_app
from tunnelboard.desktop_bridge import DesktopBridge
from tunnelboard.desktop_security import DesktopSession, DesktopUploadStore


class FakeApplication:
    abandoned_operations = 0

    def __init__(self, root: Path):
        self.paths = SimpleNamespace(staging=root / "staging")
        self.calls = []

    def start_background_services(self):
        return None

    def shutdown(self):
        return None

    def open_shell(self, _client):
        raise AssertionError("service operations must not open a shell")

    def add_favorite_service(self, client, value):
        self.calls.append(("add", client, value))
        return {"id": "svc_abcdefghijklmnop", **value.to_dict()}

    def favorite_service_action(self, client, service_id, action=None):
        self.calls.append(("action", client, service_id, action))
        return {"action": action or "copy", "value": "portal.example.com:443"}


class FavoriteServicesTransportTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.application = FakeApplication(self.root)

    def tearDown(self):
        self.temporary.cleanup()

    def test_http_and_pywebview_use_the_same_typed_facade(self):
        app = create_app(
            application=self.application,
            static_directory=None,
            csrf_token="csrf-token",
        )
        payload = {
            "name": "Portal",
            "protocol": "https",
            "host": "portal.example.com",
            "port": 443,
            "path": "/",
            "action": "open",
            "probe_interval_seconds": None,
            "routing_pending": False,
        }
        with TestClient(app, base_url="http://127.0.0.1:8844") as client:
            response = client.post(
                "/api/v1/vpns/customer-a/services",
                json=payload,
                headers={
                    "X-TunnelBoard-CSRF": "csrf-token",
                    "Origin": "http://127.0.0.1:8844",
                },
            )
            action_response = client.get(
                "/api/v1/vpns/customer-a/services/svc_abcdefghijklmnop/action",
                params={"action": "open"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "Portal")
        self.assertEqual(action_response.status_code, 200)
        self.assertEqual(action_response.json()["action"], "open")

        session = DesktopSession(token="desktop-token")
        bridge = DesktopBridge(
            self.application,
            owner="owner",
            session=session,
            uploads=DesktopUploadStore(self.root / "uploads"),
        )
        result = bridge.invoke(
            "desktop-token",
            "request_12345678",
            "add_favorite_service",
            {"client": "customer-a", **payload},
        )
        self.assertTrue(result["ok"])
        self.assertEqual(
            [call[0] for call in self.application.calls], ["add", "action", "add"]
        )

    def test_service_action_exposes_only_typed_open_or_copy_actions(self):
        session = DesktopSession(token="desktop-token")
        bridge = DesktopBridge(
            self.application,
            owner="owner",
            session=session,
            uploads=DesktopUploadStore(self.root / "uploads"),
        )
        result = bridge.invoke(
            "desktop-token",
            "request_12345678",
            "favorite_service_action",
            {
                "client": "customer-a",
                "service_id": "svc_abcdefghijklmnop",
                "action": "copy",
            },
        )
        self.assertEqual(
            result["result"],
            {"action": "copy", "value": "portal.example.com:443"},
        )

        refused = bridge.invoke(
            "desktop-token",
            "request_12345679",
            "favorite_service_action",
            {
                "client": "customer-a",
                "service_id": "svc_abcdefghijklmnop",
                "action": "run",
            },
        )
        self.assertFalse(refused["ok"])


if __name__ == "__main__":
    unittest.main()
