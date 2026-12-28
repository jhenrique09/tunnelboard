# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The driver-facing API surface: catalogue, provider, and interactive sign-in."""

from __future__ import annotations

import asyncio
import json
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient

from tunnelboard.api import create_app
from tunnelboard.auth import (
    DEFAULT_CHALLENGE_TIMEOUT,
    AuthCoordinator,
)
from tunnelboard.clients import ClientFileStore, ClientImport, ClientService
from tunnelboard.containers import ContainerObservation
from tunnelboard.credentials import (
    CredentialStoreError,
    CredentialStoreOutcome,
    CredentialStoreReadiness,
    MemoryCredentialStore,
    VpnCredential,
)
from tunnelboard.core import parse_clients
from tunnelboard.errors import TunnelBoardError
from tunnelboard.host_tun import host_tun_provider
from tunnelboard.localization import Message
from tunnelboard.operations import OperationExecutor, OperationStore
from tunnelboard.prerequisites import CheckResult, PrerequisiteReport
from tunnelboard.runtime import RuntimeAvailability
from tunnelboard.storage import ConfigRepository
from tunnelboard.tunnel import DriverStatus, interactive_sign_in_lock
from tunnelboard_tunnel_contract import (
    AuthMethod,
    Challenge,
    Observation,
    TunnelState,
)


def configuration() -> dict:
    return {
        "sing_box": {
            "version": "1.14.10",
            "tun_address": "172.19.0.1/30",
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
        },
        "clients": [],
    }


def prerequisite_report(*_args, **_kwargs) -> PrerequisiteReport:
    return PrerequisiteReport(
        platform="Darwin",
        architecture="arm64",
        checks=(CheckResult("platform", "ready", True, "ok"),),
    )


class FakeTunnelAdapter:
    """Answers as a driver would, without a container in sight."""

    def __init__(self) -> None:
        self.status_queue: list[Observation | None] = []
        self.submitted: list[tuple[str, dict]] = []
        self.cancelled: list[str] = []
        self.reject: str | None = None
        self.settle_after_submit = False
        self.stopped_queue: list[bool] = []
        self.settled = Observation(
            state=TunnelState.CONNECTED,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            proxy_listening=True,
            tunnel_interface="ppp0",
        )

    def status(self, _settings, _client) -> DriverStatus:
        # An exhausted queue means "nothing further to say", which for a running
        # driver is a healthy tunnel rather than silence.
        if not self.status_queue:
            return DriverStatus(self.settled)
        observation = self.status_queue.pop(0)
        return DriverStatus(observation) if observation else DriverStatus(None, "no driver")

    def stopped(self, _settings, _client) -> bool:
        return self.stopped_queue.pop(0) if self.stopped_queue else False

    def submit_auth(self, _settings, _client, challenge_id, fields):
        if isinstance(self.reject, BaseException):
            raise self.reject
        if self.reject:
            raise TunnelBoardError(self.reject)
        self.submitted.append((challenge_id, dict(fields)))
        if self.settle_after_submit:
            self.settled = Observation(
                state=TunnelState.CONNECTED,
                kind="fortinet",
                client="customer-a",
                killswitch_active=True,
                proxy_listening=True,
                tunnel_interface="ppp0",
            )

    def cancel_auth(self, _settings, _client, challenge_id):
        self.cancelled.append(challenge_id)

    def sign_in_url(self, _client):
        return "https://vpn.example:443/remote/saml/start?redirect=1"


class FakeContainerService:
    def __init__(self, tunnels: FakeTunnelAdapter) -> None:
        self.tunnels = tunnels
        self.running = True
        self.calls: list[tuple] = []
        self.wait_errors: list[Exception | None] = []
        self.observation = ContainerObservation(
            "connected", "healthy", True, None, 0, driver="fortinet"
        )

    def start(self, _settings, client):
        self.calls.append(("start", client.name))

    def stop(self, _settings, client):
        self.calls.append(("stop", client.name))

    def restart(self, _settings, client):
        self.calls.append(("restart", client.name))

    def remove(self, _settings, client, *, purge_state=False):
        self.calls.append(("remove", client.name))

    def wait_ready(self, _settings, client, timeout=90):
        self.calls.append(("wait_ready", client.name))
        if self.wait_errors:
            error = self.wait_errors.pop(0)
            if error is not None:
                raise error
        return {}

    def is_running(self, _settings, _client):
        return self.running

    def inspect_all(self, settings):
        return {client.name: self.observation for client in settings.clients}

    def runtime_availability(self, _settings):
        return RuntimeAvailability(
            "ready", "docker", "test-runtime", "test runtime is ready", None
        )

    def inspect_all_with_runtime(self, settings):
        return self.runtime_availability(settings), self.inspect_all(settings)

    def logs(self, _settings, _client, tail=500):
        return ""


class DriverApiTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "clients").mkdir()
        self.config = self.root / "clients.json"
        self.config.write_text(json.dumps(configuration()), encoding="utf-8")
        self.tunnels = FakeTunnelAdapter()
        self.containers = FakeContainerService(self.tunnels)
        self.executor = OperationExecutor(
            OperationStore(self.root / "data/tunnelboard.sqlite3"), max_workers=1
        )
        self.store = MemoryCredentialStore()
        self.client_service = ClientService(
            ConfigRepository(self.config), ClientFileStore(self.root), self.store
        )
        app = create_app(
            self.config,
            csrf_token="test-csrf-token",
            prerequisite_checker=prerequisite_report,
            client_service=self.client_service,
            container_service=self.containers,
            operation_executor=self.executor,
            # No real image is built in a test; the build path has its own.
            image_builder=lambda *_args, **_kwargs: None,
            # The routing service of the machine running the tests must not decide.
            host_tun_provider_factory=lambda settings: SimpleNamespace(
                inspect=lambda: replace(
                    host_tun_provider(settings).inspect(), state="missing"
                )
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

    async def wait_for(self, operation_id: str, statuses=("succeeded", "failed")):
        # The coordinator polls the driver once a second, so the budget here has to
        # outlast however many pending observations a test queues up.
        for _ in range(2000):
            response = await self.client.get(f"/api/v1/operations/{operation_id}")
            record = response.json()
            if record["status"] in statuses:
                return record
            await asyncio.sleep(0.01)
        raise AssertionError(f"operation did not settle: {record}")

    async def wait_for_step(self, operation_id: str, step: str):
        for _ in range(400):
            record = (await self.client.get(f"/api/v1/operations/{operation_id}")).json()
            if record["step"] == step:
                return record
            if record["status"] in {"succeeded", "failed"}:
                raise AssertionError(f"operation settled before {step}: {record}")
            await asyncio.sleep(0.01)
        raise AssertionError(f"operation never reached {step}")

    # ------------------------------------------------------------- catalogue

    async def test_the_catalogue_is_the_only_source_of_supported_kinds(self):
        drivers = (await self.client.get("/api/v1/drivers")).json()["items"]
        kinds = [driver["kind"] for driver in drivers]
        self.assertIn("openvpn", kinds)
        self.assertIn("fortinet", kinds)
        self.assertIn("pangolin", kinds)

        # There is no second list to drift from it.
        self.assertNotIn("supported_vpn_types", (await self.client.get("/api/v1/system")).json())

    async def test_a_driver_whose_image_is_missing_is_still_selectable(self):
        # Starting it builds the image, so reporting it as unavailable would be
        # wrong: what the operator needs to know is that a build comes first.
        #
        # The runtime is refused here rather than consulted. Without that, the
        # answer depends on which images happen to exist on the machine running
        # the suite, and a developer with a driver image built reads a different
        # reason than CI does.
        with patch(
            "tunnelboard.api.resolve_runtime", side_effect=TunnelBoardError("no runtime here")
        ):
            drivers = (await self.client.get("/api/v1/drivers")).json()["items"]
        fortinet = next(item for item in drivers if item["kind"] == "fortinet")
        self.assertTrue(fortinet["available"])
        self.assertTrue(fortinet["needs_build"])
        self.assertEqual(fortinet["reason_code"], "image.trust.unbuilt")
        self.assertIn("not been built", fortinet["fallback"])

    async def test_capabilities_are_available_per_driver(self):
        response = await self.client.get("/api/v1/drivers/openvpn/capabilities")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["auth_methods"], ["password", "certificate", "otp"]
        )

        pangolin = await self.client.get("/api/v1/drivers/pangolin/capabilities")
        self.assertEqual(pangolin.status_code, 200)
        self.assertEqual(pangolin.json()["auth_methods"], ["device"])

    async def test_an_unknown_driver_is_a_client_error(self):
        response = await self.client.get("/api/v1/drivers/wireguard/capabilities")
        self.assertEqual(response.status_code, 400)

    async def test_the_host_tun_provider_declares_its_capabilities(self):
        payload = (await self.client.get("/api/v1/host-tun-provider")).json()
        self.assertIn("intercepts_host_applications", payload)
        self.assertIn("manages_system_resolver", payload["capabilities"])
        self.assertIn("requires_elevation", payload["capabilities"])
        self.assertIn("can_install", payload["capabilities"])
        self.assertIn("can_update", payload["capabilities"])
        self.assertIn("can_uninstall", payload["capabilities"])

    # --------------------------------------------------------------- create

    async def test_a_gateway_driver_is_created_from_fields_without_a_profile(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "authentication": "saml",
                "driver_config": json.dumps(
                    {"gateway": "vpn.example", "port": 443, "sso_port": 8020}
                ),
            },
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 202)
        record = await self.wait_for(response.json()["operation"]["id"])
        self.assertEqual(record["status"], "succeeded", record)
        self.assertEqual(record["result"]["driver"], "fortinet")

        stored = json.loads(self.config.read_text())["clients"][0]
        self.assertEqual(stored["driver"], "fortinet")
        self.assertNotIn("config", stored)
        self.assertEqual(stored["driver_config"]["gateway"], "vpn.example")

    async def test_the_first_fortinet_certificate_is_saved_without_another_sign_in(self):
        digest = "37eececd8dd48d28e1077cf8c84cf05636e75febf0bef9b7c1c1fa25c359d4e9"
        self.tunnels.settled = Observation(
            state=TunnelState.CONNECTED,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            proxy_listening=True,
            tunnel_interface="ppp0",
            gateway_certificate_sha256=digest,
        )

        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "authentication": "saml",
                "driver_config": json.dumps({"gateway": "vpn.example"}),
            },
            headers=self.headers,
        )
        record = await self.wait_for(response.json()["operation"]["id"])

        self.assertEqual(record["status"], "succeeded", record)
        stored = json.loads(self.config.read_text(encoding="utf-8"))["clients"][0]
        self.assertEqual(stored["driver_config"]["trusted_cert"], digest)
        self.assertEqual(stored["driver_config"]["sso_port"], 8020)
        self.assertEqual(
            self.containers.calls,
            [
                ("start", "customer-a"),
                ("wait_ready", "customer-a"),
            ],
        )

    async def test_a_changed_fortinet_certificate_is_saved_and_resumes_saml(self):
        await self.create_saml_client()
        self.containers.running = False
        old_digest = "a" * 64
        response = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "authentication": "saml",
                "driver_config": json.dumps({
                    "gateway": "vpn.example",
                    "sso_port": 8020,
                    "trusted_cert": old_digest,
                }),
            },
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        new_digest = "b" * 64
        self.containers.calls.clear()
        challenge_id = "c" * 22
        self.tunnels.settled = Observation(
            state=TunnelState.AUTH_REQUIRED,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            challenge=Challenge(
                challenge_id,
                AuthMethod.CERTIFICATE,
                expires_in=180,
                gateway_certificate_sha256=new_digest,
            ),
            gateway_certificate_sha256=new_digest,
        )
        self.tunnels.settle_after_submit = True

        started = await self.client.post(
            "/api/v1/vpns/customer-a/start", headers=self.headers
        )
        operation_id = started.json()["operation"]["id"]
        paused = await self.wait_for_step(operation_id, "awaiting_authentication")

        self.assertEqual(
            paused["challenge"]["gateway_certificate_sha256"],
            new_digest,
        )
        confirmed = await self.client.post(
            f"/api/v1/vpns/customer-a/gateway-certificate/{challenge_id}/confirm",
            json={"gateway_certificate_sha256": new_digest},
            headers=self.headers,
        )
        self.assertEqual(confirmed.status_code, 200, confirmed.text)
        record = await self.wait_for(operation_id)

        self.assertEqual(record["status"], "succeeded", record)
        stored = json.loads(self.config.read_text(encoding="utf-8"))["clients"][0]
        self.assertEqual(stored["driver_config"]["trusted_cert"], new_digest)
        self.assertEqual(
            self.tunnels.submitted,
            [
                (
                    challenge_id,
                    {"gateway_certificate_sha256": new_digest},
                )
            ],
        )
        self.assertEqual(
            self.containers.calls,
            [("start", "customer-a"), ("wait_ready", "customer-a")],
        )

    async def test_certificate_confirmation_refuses_a_substituted_fingerprint(self):
        await self.create_saml_client()
        self.containers.running = False
        old_digest = "a" * 64
        configured = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "authentication": "saml",
                "driver_config": json.dumps(
                    {
                        "gateway": "vpn.example",
                        "sso_port": 8020,
                        "trusted_cert": old_digest,
                    }
                ),
            },
            headers=self.headers,
        )
        self.assertEqual(configured.status_code, 200, configured.text)
        challenge_id = "c" * 22
        expected = "b" * 64
        self.tunnels.settled = Observation(
            state=TunnelState.AUTH_REQUIRED,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            challenge=Challenge(
                challenge_id,
                AuthMethod.CERTIFICATE,
                gateway_certificate_sha256=expected,
            ),
        )

        response = await self.client.post(
            f"/api/v1/vpns/customer-a/gateway-certificate/{challenge_id}/confirm",
            json={"gateway_certificate_sha256": "c" * 64},
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 400, response.text)
        stored = json.loads(self.config.read_text(encoding="utf-8"))["clients"][0]
        self.assertEqual(stored["driver_config"]["trusted_cert"], old_digest)
        self.assertEqual(self.tunnels.submitted, [])

    async def test_a_gateway_connection_can_be_changed_to_saml_from_the_api(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "driver_config": json.dumps(
                    {"gateway": "vpn.department.example", "port": 443}
                ),
            },
            headers=self.headers,
        )
        await self.wait_for(response.json()["operation"]["id"])
        self.containers.running = False

        response = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "authentication": "saml",
                "driver_config": json.dumps({
                    "gateway": "vpn.department.example",
                    "port": 443,
                    "sso_port": 8020,
                }),
            },
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["authentication"], "saml")
        item = (await self.client.get("/api/v1/vpns")).json()["items"][0]
        self.assertEqual(item["authentication"], "saml")
        self.assertEqual(item["driver_config"]["sso_port"], 8020)

    async def test_a_stopped_connection_can_be_renamed_and_change_credentials(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "username": "alice",
                "password": "old secret",
                "driver_config": json.dumps({"gateway": "vpn.department.example"}),
            },
            headers=self.headers,
        )
        await self.wait_for(response.json()["operation"]["id"])
        self.containers.running = False
        self.containers.calls.clear()

        response = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "name": "department-vpn",
                "authentication": "saml",
                "driver_config": json.dumps({
                    "gateway": "vpn.department.example",
                    "sso_port": 8020,
                }),
                "credentials": "replace",
                "username": "bob",
                "password": "new secret",
            },
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["previous_client"], "customer-a")
        self.assertEqual(response.json()["client"], "department-vpn")
        self.assertIn(("remove", "customer-a"), self.containers.calls)
        stored = json.loads(self.config.read_text(encoding="utf-8"))["clients"][0]
        self.assertEqual(stored["name"], "department-vpn")
        self.assertEqual(stored["index"], 1)
        self.assertFalse((self.root / "clients/customer-a").exists())
        self.assertFalse((self.root / "clients/department-vpn/.env").exists())
        credentials = self.store.get(stored["credential_ref"])
        self.assertEqual(credentials.username, "bob")
        self.assertEqual(credentials.password, "new secret")
        items = (await self.client.get("/api/v1/vpns")).json()["items"]
        self.assertEqual(items[0]["id"], "department-vpn")
        self.assertIsNone(items[0]["profile_name"])

    async def test_fortinet_saml_configuration_defaults_a_missing_callback_port(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "driver_config": json.dumps({"gateway": "vpn.department.example"}),
            },
            headers=self.headers,
        )
        await self.wait_for(response.json()["operation"]["id"])
        self.containers.running = False

        response = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "authentication": "saml",
                "driver_config": json.dumps({"gateway": "vpn.department.example"}),
            },
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 200, response.text)
        stored = json.loads(self.config.read_text(encoding="utf-8"))["clients"][0]
        self.assertEqual(stored["authentication"], "saml")
        self.assertNotIn("sso_port", stored["driver_config"])
        item = (await self.client.get("/api/v1/vpns")).json()["items"][0]
        self.assertEqual(item["driver_config"]["sso_port"], 8020)

    async def test_a_running_gateway_connection_must_be_stopped_before_configuration(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "driver_config": json.dumps({"gateway": "vpn.department.example"}),
            },
            headers=self.headers,
        )
        await self.wait_for(response.json()["operation"]["id"])

        response = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "authentication": "saml",
                "driver_config": json.dumps({
                    "gateway": "vpn.department.example",
                    "sso_port": 8020,
                }),
            },
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"code": "error.invalid_request", "arguments": {}})

    async def test_an_invalid_edit_does_not_remove_the_stopped_container(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "driver_config": json.dumps({"gateway": "vpn.department.example"}),
            },
            headers=self.headers,
        )
        await self.wait_for(response.json()["operation"]["id"])
        self.containers.running = False
        self.containers.calls.clear()

        response = await self.client.put(
            "/api/v1/vpns/customer-a/configuration",
            data={
                "name": "customer-a",
                "authentication": "saml",
                "driver_config": "{}",
                "credentials": "keep",
            },
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 400)
        self.assertNotIn(("remove", "customer-a"), self.containers.calls)

    async def test_a_gateway_driver_refuses_an_uploaded_profile(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "driver_config": json.dumps({"gateway": "vpn.example"}),
            },
            files={"profile": ("a.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    async def test_a_profile_driver_still_requires_its_profile(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={"name": "alpha", "driver": "openvpn"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"code": "error.invalid_request", "arguments": {}})

    async def test_an_authentication_method_outside_the_driver_is_refused(self):
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "alpha",
                "driver": "openvpn",
                "authentication": "saml",
            },
            files={"profile": ("a.ovpn", b"client\nremote 203.0.113.10 1194\n")},
            headers=self.headers,
        )
        record = await self.wait_for(response.json()["operation"]["id"])
        self.assertEqual(record["status"], "failed")
        self.assertEqual(record["error_code"], "error.invalid_request")

    async def test_driver_options_must_be_a_bounded_object_of_scalars(self):
        for payload in ("not json", "[]", json.dumps({"a": {"nested": 1}})):
            with self.subTest(payload=payload):
                response = await self.client.post(
                    "/api/v1/vpns",
                    data={
                        "name": "customer-a",
                        "driver": "fortinet",
                        "driver_config": payload,
                    },
                    headers=self.headers,
                )
                self.assertEqual(response.status_code, 400)

    # ------------------------------------------------------- interactive login

    async def create_saml_client(self) -> None:
        response = await self.client.post(
            "/api/v1/vpns",
            data={
                "name": "customer-a",
                "driver": "fortinet",
                "authentication": "saml",
                "driver_config": json.dumps(
                    {"gateway": "vpn.example", "port": 443, "sso_port": 8020}
                ),
            },
            headers=self.headers,
        )
        await self.wait_for(response.json()["operation"]["id"])

    def pending(self) -> Observation:
        return Observation(
            state=TunnelState.AUTH_REQUIRED,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            challenge=Challenge(
                "s" * 22,
                AuthMethod.SAML,
                "driver.auth.browser_required",
                expires_in=300,
                callback_port=8020,
            ),
        )

    def connected(self) -> Observation:
        return Observation(
            state=TunnelState.CONNECTED,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            proxy_listening=True,
            tunnel_interface="ppp0",
        )

    async def test_every_action_that_brings_a_container_up_completes_the_sign_in(self):
        # A recreated container is a new connection attempt and asks for its credential
        # again. Restart went straight to the readiness wait, so the driver sat holding
        # a sign-in nobody would answer until that wait timed out.
        await self.create_saml_client()
        for action in ("start", "restart", "test"):
            with self.subTest(action=action):
                # `test` starts the container only when it is not already running, and
                # that is the case where it has a sign-in to complete.
                self.containers.running = action != "test"
                self.tunnels.status_queue = [self.pending()] * 2 + [self.connected()]
                response = await self.client.post(
                    f"/api/v1/vpns/customer-a/{action}", headers=self.headers
                )
                operation_id = response.json()["operation"]["id"]
                paused = await self.wait_for_step(operation_id, "awaiting_authentication")
                self.assertEqual(paused["challenge"]["id"], "s" * 22)
                await self.client.post(
                    f"/api/v1/vpns/customer-a/auth/{'s' * 22}/cancel", headers=self.headers
                )
                await self.wait_for(operation_id, {"succeeded", "failed"})

    async def test_a_pending_sign_in_is_answerable_from_the_connection_itself(self):
        # The operation that first published a challenge can end while the driver is
        # still holding it: a restart, a timeout, a closed browser. The connection
        # carries the same view so the interface can still offer the sign-in.
        await self.create_saml_client()
        self.containers.observation = ContainerObservation(
            "auth_required",
            None,
            False,
            None,
            0,
            driver="fortinet",
            challenge=Challenge(
                "s" * 22,
                AuthMethod.SAML,
                "driver.auth.browser_required",
                expires_in=300,
                callback_port=8020,
            ).to_dict(),
        )

        items = (await self.client.get("/api/v1/vpns")).json()["items"]
        challenge = next(item for item in items if item["name"] == "customer-a")["challenge"]
        self.assertEqual(challenge["id"], "s" * 22)
        self.assertEqual(challenge["client"], "customer-a")
        self.assertEqual(challenge["method"], "saml")
        # A browser method has nothing to type and an address to open, and both are
        # decided by the host rather than guessed by the interface.
        self.assertEqual(challenge["fields"], [])
        self.assertTrue(challenge["sign_in_url"])

    async def test_a_connection_with_nothing_pending_carries_no_challenge(self):
        await self.create_saml_client()
        items = (await self.client.get("/api/v1/vpns")).json()["items"]
        self.assertIsNone(
            next(item for item in items if item["name"] == "customer-a")["challenge"]
        )

    async def test_a_pending_sign_in_pauses_the_start_operation_with_the_link(self):
        await self.create_saml_client()
        self.tunnels.status_queue = [self.pending()] * 2 + [self.connected()]

        started = await self.client.post("/api/v1/vpns/customer-a/start", headers=self.headers)
        operation_id = started.json()["operation"]["id"]
        paused = await self.wait_for_step(operation_id, "awaiting_authentication")

        challenge = paused["challenge"]
        self.assertEqual(challenge["method"], "saml")
        self.assertTrue(challenge["interactive"])
        self.assertEqual(challenge["callback_port"], 8020)
        # The full URL reaches the active local UI, and only it.
        self.assertIn("remote/saml/start", challenge["sign_in_url"])
        record = await self.wait_for(operation_id)
        self.assertEqual(record["status"], "succeeded", record)

    async def test_an_answer_is_forwarded_and_never_echoed_back(self):
        await self.create_saml_client()
        response = await self.client.post(
            "/api/v1/vpns/customer-a/auth/" + "s" * 22 + "/submit",
            json={"fields": {"password": "hunter2"}},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("hunter2", response.text)
        self.assertEqual(self.tunnels.submitted[0][1], {"password": "hunter2"})

    async def test_a_rejected_answer_surfaces_the_drivers_reason(self):
        await self.create_saml_client()
        self.tunnels.reject = "the challenge expired"
        response = await self.client.post(
            "/api/v1/vpns/customer-a/auth/" + "s" * 22 + "/submit",
            json={"fields": {"password": "x"}},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"code": "error.invalid_request", "arguments": {}})

    async def test_a_known_driver_refusal_reaches_the_interface_as_its_code(self):
        await self.create_saml_client()
        self.tunnels.reject = TunnelBoardError(
            "control.auth.invalid_response",
            operator_message=Message("control.auth.invalid_response", {}),
        )
        response = await self.client.post(
            "/api/v1/vpns/customer-a/auth/" + "s" * 22 + "/submit",
            json={"fields": {"password": "x"}},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(), {"code": "control.auth.invalid_response", "arguments": {}}
        )

    async def test_an_empty_answer_is_refused_by_the_schema(self):
        await self.create_saml_client()
        response = await self.client.post(
            "/api/v1/vpns/customer-a/auth/" + "s" * 22 + "/submit",
            json={"fields": {}},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 422)

    async def test_a_sign_in_can_be_cancelled_explicitly(self):
        await self.create_saml_client()
        response = await self.client.post(
            "/api/v1/vpns/customer-a/auth/" + "s" * 22 + "/cancel", headers=self.headers
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.tunnels.cancelled, ["s" * 22])

    async def test_the_answer_endpoint_requires_the_local_csrf_token(self):
        await self.create_saml_client()
        response = await self.client.post(
            "/api/v1/vpns/customer-a/auth/" + "s" * 22 + "/submit",
            json={"fields": {"password": "x"}},
            headers={"Origin": "http://127.0.0.1:8844"},
        )
        self.assertEqual(response.status_code, 403)

    def password_client(self, **credentials):
        created, _warnings = self.client_service.create(
            ClientImport(
                "customer-a",
                driver="fortinet",
                driver_options={"gateway": "vpn.example.com"},
                **credentials,
            )
        )
        return created

    def awaiting_password(self, challenge_id: str = "p" * 22) -> ContainerObservation:
        return ContainerObservation(
            "auth_required", None, False, None, 0, driver="fortinet",
            identity="ours", container_running=True,
            challenge={"id": challenge_id, "method": "password"},
        )

    async def submit_password(self, challenge_id="p" * 22, remember=True, **fields):
        return await self.client.post(
            f"/api/v1/vpns/customer-a/auth/{challenge_id}/submit",
            json={
                "fields": fields or {"username": "ana", "password": "s3cret"},
                "remember": remember,
            },
            headers=self.headers,
        )

    async def credential_save(self) -> dict | None:
        item = (await self.client.get("/api/v1/vpns")).json()["items"][0]
        return item["credential_save"]

    async def settled_credential_save(self) -> dict | None:
        for _ in range(200):
            outcome = await self.credential_save()
            if outcome and outcome["outcome"] != "pending":
                return outcome
            await asyncio.sleep(0.01)
        return outcome

    async def test_a_password_sign_in_is_saved_once_the_connection_is_up(self):
        # Typing the password into the sign-in dialog used to be the only path the
        # operator found, and it never kept anything: every reconnect asked again.
        self.assertIsNone(self.password_client().credential_ref)
        self.containers.observation = self.awaiting_password()
        response = await self.submit_password()
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["remember_pending"])
        self.assertEqual(self.tunnels.submitted[0][1]["password"], "s3cret")

        # Nothing is stored while the gateway has not accepted it yet.
        self.assertEqual((await self.credential_save())["outcome"], "pending")
        self.assertNotIn("credential_ref", json.loads(self.config.read_text())["clients"][0])

        self.containers.observation = ContainerObservation(
            "connected", "healthy", True, None, 0, driver="fortinet"
        )
        self.assertEqual((await self.settled_credential_save())["outcome"], "saved")
        reference = json.loads(self.config.read_text())["clients"][0]["credential_ref"]
        self.assertEqual(self.store.get(reference), VpnCredential("ana", "s3cret"))

    async def test_a_rejected_password_is_never_saved(self):
        self.password_client()
        self.containers.observation = self.awaiting_password()
        await self.submit_password()
        # The gateway asks again with a fresh challenge: the answer was refused.
        self.containers.observation = self.awaiting_password("q" * 22)
        self.assertEqual((await self.settled_credential_save())["outcome"], "discarded")
        self.containers.observation = ContainerObservation(
            "connected", "healthy", True, None, 0, driver="fortinet"
        )
        await self.client.get("/api/v1/vpns")
        self.assertNotIn("credential_ref", json.loads(self.config.read_text())["clients"][0])

    async def test_a_follow_up_one_time_code_keeps_the_password_pending(self):
        self.password_client()
        self.containers.observation = self.awaiting_password()
        await self.submit_password()
        self.containers.observation = ContainerObservation(
            "auth_required", None, False, None, 0, driver="fortinet",
            identity="ours", container_running=True,
            challenge={"id": "o" * 22, "method": "otp"},
        )
        await self.submit_password("o" * 22, remember=False, otp="123456")
        self.assertEqual((await self.credential_save())["outcome"], "pending")
        self.containers.observation = ContainerObservation(
            "connected", "healthy", True, None, 0, driver="fortinet"
        )
        self.assertEqual((await self.settled_credential_save())["outcome"], "saved")

    async def test_saving_a_sign_in_repairs_a_reference_whose_vault_item_vanished(self):
        created = self.password_client(username="old", password="old-secret")
        self.store.delete(created.credential_ref)
        self.containers.observation = self.awaiting_password()
        await self.submit_password()
        self.containers.observation = ContainerObservation(
            "connected", "healthy", True, None, 0, driver="fortinet"
        )
        self.assertEqual((await self.settled_credential_save())["outcome"], "saved")
        self.assertEqual(
            json.loads(self.config.read_text())["clients"][0]["credential_ref"],
            created.credential_ref,
        )
        self.assertEqual(
            self.store.get(created.credential_ref), VpnCredential("ana", "s3cret")
        )

    async def test_a_one_time_answer_is_not_kept_unless_asked(self):
        self.password_client()
        response = await self.submit_password(remember=False)
        self.assertNotIn("remember_pending", response.json())
        self.assertIsNone(await self.credential_save())
        response = await self.submit_password("o" * 22, otp="123456")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.tunnels.submitted), 1)

    async def test_the_listing_names_the_driver_each_connection_runs(self):
        await self.create_saml_client()
        item = (await self.client.get("/api/v1/vpns")).json()["items"][0]
        self.assertEqual(item["driver"], "fortinet")
        self.assertEqual(item["authentication"], "saml")

    async def test_dashboard_presence_never_reads_or_exposes_the_vault_item(self):
        created, _warnings = self.client_service.create(
            ClientImport(
                "customer-a",
                username="private-user",
                password="private-password",
                driver="fortinet",
                driver_options={"gateway": "vpn.example.com"},
            )
        )
        self.assertIsNotNone(created.credential_ref)
        self.assertEqual(self.store.read_count, 0)

        response = await self.client.get("/api/v1/vpns")
        rendered = response.text
        item = response.json()["items"][0]

        self.assertEqual(self.store.read_count, 0)
        self.assertTrue(item["credentials_configured"])
        self.assertEqual(item["credential_store"], "available")
        self.assertFalse(item["automatic_credential_lookup_pending"])
        self.assertIsNone(item["automatic_credential_lookup_error"])
        self.assertNotIn("credential_ref", rendered)
        self.assertNotIn("private-user", rendered)
        self.assertNotIn("private-password", rendered)


class StoredCredentialTest(unittest.TestCase):
    """The host answers what it can, so an ordinary gateway pauses for nothing."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "clients" / "alpha").mkdir(parents=True)
        self.reference = "vpn_" + "a" * 32
        self.store = MemoryCredentialStore()
        self.client = parse_clients(
            [
                {
                    "name": "alpha",
                    "index": 1,
                    "driver": "openvpn",
                    "config": "alpha.ovpn",
                    "credential_ref": self.reference,
                }
            ]
        )[0]

    def test_a_legacy_env_file_is_never_read(self):
        (self.root / "clients" / "alpha" / ".env").write_text(
            "VPN_USERNAME=ana\nVPN_PASSWORD=s3cret\n", encoding="utf-8"
        )
        coordinator = AuthCoordinator(FakeTunnelAdapter(), self.store)
        with self.assertRaises(CredentialStoreError):
            coordinator._answer_from_store(
                self.client, Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
            )

    def test_a_password_challenge_is_answered_without_the_operator(self):
        self.store.replace(self.reference, VpnCredential("operator", "s3cret"))
        coordinator = AuthCoordinator(FakeTunnelAdapter(), self.store)
        answer = coordinator._answer_from_store(
            self.client, Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
        )
        self.assertEqual(answer["password"], "s3cret")

    def test_an_interactive_method_is_never_answered_from_the_store(self):
        # An OTP or a SAML sign-in is by definition something only the operator
        # can produce, so a stored password must not be offered for it.
        self.store.replace(self.reference, VpnCredential("ana", "s3cret"))
        coordinator = AuthCoordinator(FakeTunnelAdapter(), self.store)
        for method in (AuthMethod.OTP, AuthMethod.SAML):
            with self.subTest(method=method):
                self.assertEqual(
                    coordinator._answer_from_store(
                        self.client, Challenge("p" * 22, method, "driver.auth.waiting")
                    ),
                    {},
                )


class CoordinatorTest(unittest.TestCase):
    def test_the_host_waits_for_the_shared_three_minute_sign_in_window(self):
        self.assertEqual(DEFAULT_CHALLENGE_TIMEOUT, 180.0)

    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "clients" / "customer-a").mkdir(parents=True)
        self.tunnels = FakeTunnelAdapter()
        self.reference = "vpn_" + "b" * 32
        self.store = MemoryCredentialStore()
        self.tunnels.settled = None
        self.updates: list[tuple] = []
        self.coordinator = AuthCoordinator(
            self.tunnels, self.store, sleep=lambda _seconds: None, clock=self._clock
        )
        self._ticks = iter(range(0, 10000))
        self.client = parse_clients(
            [
                {
                    "name": "customer-a",
                    "index": 1,
                    "driver": "fortinet",
                    "authentication": "saml",
                    "driver_config": {"gateway": "vpn.example", "sso_port": 8020},
                    "credential_ref": self.reference,
                }
            ]
        )[0]

    def _clock(self) -> float:
        return float(next(self._ticks))

    def update(self, step, message_code, message_arguments=None, challenge=None):
        self.updates.append((step, message_code, message_arguments or {}, challenge))

    def observation(self, state: TunnelState, challenge: Challenge | None = None):
        return Observation(
            state=state,
            kind="fortinet",
            client="customer-a",
            killswitch_active=True,
            proxy_listening=state is TunnelState.CONNECTED,
            challenge=challenge,
        )

    def test_a_driver_that_asks_for_nothing_returns_once_it_is_connected(self):
        self.tunnels.status_queue = [self.observation(TunnelState.CONNECTED)]
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual(self.updates, [])

    def test_a_credential_asked_for_after_the_connection_starts_is_still_answered(self):
        # The vendor client asks when it gets that far, which is a moment after the
        # attempt begins. Treating the first `connecting` as "nothing pending" left
        # the driver holding a closed endpoint and waiting for a credential that the
        # readiness wait then timed out on.
        self.store.replace(self.reference, VpnCredential("ana", "s3cret"))
        challenge = Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
        self.tunnels.status_queue = [
            self.observation(TunnelState.STARTING),
            self.observation(TunnelState.CONNECTING),
            self.observation(TunnelState.CONNECTING),
            self.observation(TunnelState.AUTH_REQUIRED, challenge),
            self.observation(TunnelState.CONNECTED),
        ]
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual([step for step, _code, _args, _view in self.updates], ["authenticating"])
        self.assertEqual(self.tunnels.submitted[0][0], challenge.id)
        self.assertEqual(self.tunnels.submitted[0][1]["password"], "s3cret")

    def test_a_container_that_has_ended_is_not_waited_for(self):
        self.tunnels.status_queue = [None] * 50
        self.tunnels.stopped_queue = [True] * 50
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual(len(self.tunnels.status_queue), 47)

    def test_a_container_between_two_restarts_is_still_waited_for(self):
        self.tunnels.status_queue = [
            *[None] * 5,
            self.observation(TunnelState.CONNECTED),
        ]
        self.tunnels.stopped_queue = [True, True, False, True, True]
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual(self.tunnels.status_queue, [])

    def test_a_missing_vault_item_keeps_the_password_challenge_interactive(self):
        challenge = Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, challenge),
            self.observation(TunnelState.AUTH_REQUIRED, challenge),
            self.observation(TunnelState.CONNECTED),
        ]

        self.coordinator.await_authentication(None, self.client, self.update)

        self.assertEqual(self.tunnels.submitted, [])
        self.assertEqual([step for step, _code, _args, _view in self.updates], [
            "awaiting_authentication",
            "awaiting_authentication",
        ])
        # A missing item is named as such: the generic "could not be loaded" left
        # the operator guessing whether the vault was locked or the item was gone.
        self.assertTrue(
            all(code == "operation.auth.credential_not_found" for _step, code, _args, _view in self.updates)
        )

    def test_every_safe_vault_failure_keeps_the_live_challenge_interactive(self):
        class FailingStore:
            def __init__(self, outcome):
                self.outcome = outcome

            def get(self, reference):
                raise CredentialStoreError(self.outcome, "get", reference)

        outcomes = (
            CredentialStoreOutcome.CORRUPT,
            CredentialStoreReadiness.LOCKED_OR_DENIED,
            CredentialStoreReadiness.SERVICE_UNAVAILABLE,
            CredentialStoreReadiness.DEPENDENCY_MISSING,
            CredentialStoreReadiness.OPERATION_FAILED,
        )
        for outcome in outcomes:
            with self.subTest(outcome=outcome):
                challenge = Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
                self.tunnels.status_queue = [
                    self.observation(TunnelState.AUTH_REQUIRED, challenge),
                    self.observation(TunnelState.CONNECTED),
                ]
                self.tunnels.submitted.clear()
                self.updates.clear()
                self.coordinator.credentials = FailingStore(outcome)

                self.coordinator.await_authentication(None, self.client, self.update)

                self.assertEqual(self.tunnels.submitted, [])
                self.assertEqual(self.updates[0][0], "awaiting_authentication")
                self.assertEqual(self.updates[0][1], "operation.auth.credential_lookup_failed")

    def test_stored_password_is_not_reused_for_a_follow_up_otp(self):
        self.store.replace(self.reference, VpnCredential("ana", "s3cret"))
        password = Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
        otp = Challenge("o" * 22, AuthMethod.OTP, "driver.auth.otp_required")
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, password),
            self.observation(TunnelState.AUTH_REQUIRED, otp),
            self.observation(TunnelState.CONNECTED),
        ]

        self.coordinator.await_authentication(None, self.client, self.update)

        self.assertEqual(len(self.tunnels.submitted), 1)
        self.assertEqual(self.tunnels.submitted[0][0], password.id)
        self.assertEqual([step for step, _code, _args, _view in self.updates], [
            "authenticating",
            "awaiting_authentication",
        ])

    def test_a_rejected_stored_password_is_not_submitted_again(self):
        self.store.replace(self.reference, VpnCredential("ana", "s3cret"))
        first = Challenge("p" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
        rejected = Challenge("q" * 22, AuthMethod.PASSWORD, "driver.auth.credentials_required")
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, first),
            self.observation(TunnelState.AUTH_REQUIRED, rejected),
            self.observation(TunnelState.CONNECTED),
        ]
        failures = []

        def update(step, message_code, message_arguments=None, challenge=None):
            self.update(step, message_code, message_arguments, challenge)
            if challenge and challenge["id"] == rejected.id:
                failures.append(
                    self.coordinator.lookup_failure(self.client.name, rejected.id)
                )

        self.coordinator.await_authentication(None, self.client, update)

        self.assertEqual(len(self.tunnels.submitted), 1)
        self.assertEqual(self.tunnels.submitted[0][0], first.id)
        self.assertEqual(failures, ["rejected"])
        self.assertEqual([step for step, _code, _args, _view in self.updates], [
            "authenticating",
            "awaiting_authentication",
        ])

    def test_a_driver_that_only_ever_connects_is_not_waited_on_forever(self):
        # Still connecting after the grace period and never a word about a
        # credential: that is readiness, and the caller's wait diagnoses it.
        self.tunnels.status_queue = [self.observation(TunnelState.CONNECTING)] * 5000
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual(self.updates, [])

    def test_a_pending_sign_in_is_published_then_cleared(self):
        challenge = Challenge(
            "s" * 22,
            AuthMethod.SAML,
            "driver.auth.browser_required",
            expires_in=300,
            callback_port=8020,
        )
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, challenge),
            self.observation(TunnelState.CONNECTED),
        ]
        self.coordinator.await_authentication(None, self.client, self.update)
        step, _code, _arguments, published = self.updates[0]
        self.assertEqual(step, "awaiting_authentication")
        self.assertEqual(published["id"], challenge.id)

    def test_a_cancelled_sign_in_does_not_keep_the_start_operation_waiting(self):
        challenge = Challenge(
            "s" * 22,
            AuthMethod.SAML,
            "driver.auth.browser_required",
            expires_in=300,
            callback_port=8020,
        )
        self.tunnels.settled = None
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, challenge),
            None,
        ]
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual(len(self.updates), 1)

    def test_a_queued_browser_sign_in_still_notices_its_container_going_away(self):
        # Another connection holds the shared browser sign-in while its operator takes
        # minutes. This one used to block on the lock with no bound, so removing or
        # stopping its container left the start operation, and the connection's
        # controls, waiting until the other sign-in finished.
        challenge = Challenge(
            "s" * 22,
            AuthMethod.SAML,
            "driver.auth.browser_required",
            expires_in=300,
            callback_port=8020,
        )
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, challenge),
            None,
        ]
        lock = interactive_sign_in_lock()
        self.assertTrue(lock.acquire(timeout=1))
        try:
            finished = threading.Event()
            worker = threading.Thread(
                target=lambda: (
                    self.coordinator.await_authentication(None, self.client, self.update),
                    finished.set(),
                ),
                daemon=True,
            )
            worker.start()
            self.assertTrue(finished.wait(5))
        finally:
            lock.release()
        self.assertEqual(self.updates, [])
        self.assertFalse(self.coordinator.answering(self.client.name))

    def test_waiting_forever_is_not_an_option(self):
        challenge = Challenge(
            "s" * 22,
            AuthMethod.SAML,
            "driver.auth.browser_required",
            expires_in=300,
            callback_port=8020,
        )
        self.tunnels.status_queue = [
            self.observation(TunnelState.AUTH_REQUIRED, challenge)
        ] * 5000
        with self.assertRaises(TunnelBoardError) as raised:
            self.coordinator.await_authentication(
                None, self.client, self.update, timeout=5
            )
        self.assertIn("not completed", str(raised.exception))

    def test_a_driver_that_never_answers_hands_the_problem_to_the_readiness_wait(self):
        # A container that does not answer at all is a readiness failure, not an
        # authentication one, so this returns instead of holding the operation open.
        self.tunnels.status_queue = []
        self.coordinator.await_authentication(None, self.client, self.update)
        self.assertEqual(self.updates, [])


if __name__ == "__main__":
    unittest.main()
