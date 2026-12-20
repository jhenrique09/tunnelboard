# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from types import SimpleNamespace

from httpx import ASGITransport, AsyncClient

from tunnelboard.api import create_app
from tunnelboard.desktop_bridge import DesktopBridge
from tunnelboard.errors import OrganizationConflictError


class FakeApplication:
    abandoned_operations = 0
    paths = SimpleNamespace(staging=__import__("pathlib").Path("/tmp"))

    def __init__(self):
        self.calls = []

    def shutdown(self):
        pass

    def open_shell(self, _client):
        raise AssertionError("shell must not be opened by organization operations")

    async def monitor_connections(self):
        pass

    def organization_snapshot(self):
        return {"revision": "revision-one", "groups": []}

    def set_connection_favorite(self, client, favorite, revision=None):
        self.calls.append(("favorite", client, favorite, revision))
        return {"revision": "revision-two", "groups": [], "connection": {"name": client, "favorite": favorite, "group": None}}

    def assign_connection_group(self, client, group, revision=None):
        self.calls.append(("group", client, group, revision))
        return {"revision": "revision-three", "groups": [{"name": group, "count": 1}]}

    def rename_connection_group(self, group, replacement, revision):
        self.calls.append(("rename", group, replacement, revision))
        return {"revision": "revision-four", "groups": [{"name": replacement, "count": 1}]}

    def remove_connection_group(self, group, revision):
        if revision == "stale":
            raise OrganizationConflictError("revision-current")
        self.calls.append(("remove", group, revision))
        return {"revision": "revision-five", "groups": []}

    def group_lifecycle(self, group, action):
        self.calls.append(("lifecycle", group, action))
        return {"operation": {"id": "operation-one"}}


class OrganizationApiTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.domain = FakeApplication()
        app = create_app(
            application=self.domain,
            static_directory=None,
            csrf_token="csrf-token",
        )
        self.client = AsyncClient(
            transport=ASGITransport(app=app), base_url="http://127.0.0.1:8844"
        )
        self.headers = {
            "Origin": "http://127.0.0.1:8844",
            "X-TunnelBoard-CSRF": "csrf-token",
        }

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_http_exposes_metadata_and_group_lifecycle(self):
        response = await self.client.put(
            "/api/v1/vpns/customer-a/favorite",
            json={"favorite": True, "revision": "revision-one"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        response = await self.client.put(
            "/api/v1/vpns/customer-a/group",
            json={"group": "Development", "revision": "revision-two"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        response = await self.client.post(
            "/api/v1/connection-groups/Development/start", headers=self.headers
        )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(
            self.domain.calls,
            [
                ("favorite", "customer-a", True, "revision-one"),
                ("group", "customer-a", "Development", "revision-two"),
                ("lifecycle", "Development", "start"),
            ],
        )

    async def test_stale_group_write_is_a_conflict(self):
        response = await self.client.request(
            "DELETE",
            "/api/v1/connection-groups/Development",
            json={"revision": "stale"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["code"], "error.organization_conflict")
        self.assertEqual(response.json()["arguments"]["revision"], "revision-current")


class OrganizationDesktopBridgeTest(unittest.TestCase):
    def test_desktop_bridge_uses_the_same_allowlisted_operations(self):
        domain = FakeApplication()
        bridge = DesktopBridge(
            domain,
            owner="owner",
            origin_checker=lambda: True,
            uploads=SimpleNamespace(),
            shells=SimpleNamespace(),
        )
        token = bridge._session.token
        assigned = bridge.invoke(
            token,
            "request_12345678",
            "assign_connection_group",
            {"client": "customer-a", "group": "Development", "revision": "revision-one"},
        )
        operation = bridge.invoke(
            token,
            "request_12345679",
            "group_lifecycle",
            {"group": "Development", "action": "restart"},
        )
        self.assertTrue(assigned["ok"])
        self.assertTrue(operation["ok"])
        self.assertEqual(domain.calls[-2:], [
            ("group", "customer-a", "Development", "revision-one"),
            ("lifecycle", "Development", "restart"),
        ])
