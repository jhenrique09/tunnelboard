import json
import tempfile
import unittest
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from vpnhub.api import create_app
from vpnhub.prerequisites import CheckResult, PrerequisiteReport


def configuration():
    return {
        "sing_box": {
            "version": "1.13.12",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
        },
        "gluetun": {"image": "qmcgaw/gluetun:v3.41.3"},
        "container_runtime": "auto",
        "clients": [
            {
                "name": "alpha",
                "index": 1,
                "type": "openvpn",
                "config": "alpha.ovpn",
                "domains": [],
                "internal_dns": None,
                "subnets": ["10.0.0.0/24"],
                "test_hosts": [],
                "databases": [],
            },
            {
                "name": "beta",
                "index": 2,
                "type": "openvpn",
                "config": "beta.ovpn",
                "domains": [],
                "internal_dns": None,
                "subnets": [],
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
        self.app = create_app(
            self.config,
            csrf_token="test-csrf-token",
            prerequisite_checker=prerequisite_report,
        )
        self.client = AsyncClient(
            transport=ASGITransport(app=self.app),
            base_url="http://127.0.0.1:8844",
        )
        self.mutable_headers = {
            "Origin": "http://127.0.0.1:8844",
            "X-VPNHub-CSRF": "test-csrf-token",
        }

    async def asyncTearDown(self):
        await self.client.aclose()
        self.temporary.cleanup()

    async def test_system_is_local_and_returns_security_headers(self):
        response = await self.client.get("/api/v1/system")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["csrf_token"], "test-csrf-token")
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertEqual(response.headers["cache-control"], "no-store")

    async def test_non_loopback_host_is_rejected(self):
        response = await self.client.get(
            "/api/v1/system", headers={"Host": "vpnhub.attacker.example"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "invalid_host")
        self.assertEqual(response.headers["x-frame-options"], "DENY")

    async def test_mutation_requires_origin_and_csrf(self):
        payload = {"kind": "ip", "value": "10.1.0.1"}
        missing_origin = await self.client.post(
            "/api/v1/vpns/beta/routes", json=payload
        )
        self.assertEqual(missing_origin.status_code, 403)
        self.assertEqual(missing_origin.json()["code"], "invalid_origin")
        missing_csrf = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json=payload,
            headers={"Origin": "http://127.0.0.1:8844"},
        )
        self.assertEqual(missing_csrf.status_code, 403)
        self.assertEqual(missing_csrf.json()["code"], "invalid_csrf")

    async def test_route_preview_and_conflict_are_structured(self):
        payload = {"kind": "ip", "value": "10.0.0.8"}
        preview = await self.client.post(
            "/api/v1/vpns/beta/routes/preview",
            json=payload,
            headers=self.mutable_headers,
        )
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.json()["conflicts"][0]["owner"], "alpha")
        add = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json=payload,
            headers=self.mutable_headers,
        )
        self.assertEqual(add.status_code, 409)
        self.assertEqual(add.json()["code"], "route_conflict")
        self.assertEqual(add.json()["existing"], "10.0.0.0/24")

    async def test_explicit_transfer_and_remove_are_persisted(self):
        transfer = await self.client.post(
            "/api/v1/vpns/beta/routes",
            json={"kind": "network", "value": "10.0.0.0/25", "transfer": True},
            headers=self.mutable_headers,
        )
        self.assertEqual(transfer.status_code, 200)
        routes = (await self.client.get("/api/v1/vpns/beta/routes")).json()["items"]
        self.assertEqual(routes, [{"kind": "network", "value": "10.0.0.0/25"}])
        removed = await self.client.delete(
            "/api/v1/vpns/beta/routes",
            params={"kind": "network", "value": "10.0.0.0/25"},
            headers=self.mutable_headers,
        )
        self.assertEqual(removed.status_code, 200)
        self.assertTrue(removed.json()["pending_apply"])

    async def test_prerequisite_deep_probe_requires_explicit_confirmation(self):
        response = await self.client.post(
            "/api/v1/prerequisites/check",
            json={"deep": True},
            headers=self.mutable_headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("confirm_ephemeral_container", response.json()["message"])


if __name__ == "__main__":
    unittest.main()
