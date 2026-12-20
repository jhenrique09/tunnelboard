# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""End-to-end route synchronization pipeline on both transports.

A fake runtime adapter answers `status` and `routes` from the recordings that the
network-namespace scenarios regenerate (tests/fixtures/route_sync_netns). The chain
runs through the real application facade: observation fingerprint, host fetch,
classification, notification decision, review save, pending-route detection,
generated sing-box configuration, routing history, restore, and automatic
synchronization. Nothing reaches the routing service.
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from starlette.testclient import TestClient

try:
    from tests.route_sync_support import FakeClock
except ImportError:  # discovered with tests/ as the top-level directory
    from route_sync_support import FakeClock  # type: ignore[no-redef]

from tunnelboard.api import create_app
from tunnelboard.app_paths import DEFAULT_PATHS, ApplicationPaths, RuntimeEnvironment
from tunnelboard.application import TunnelBoardApplication
from tunnelboard.containers import ContainerObservation
from tunnelboard.core import build_sing_box_config, load_settings
from tunnelboard.credentials import MemoryCredentialStore
from tunnelboard.desktop_bridge import DesktopBridge
from tunnelboard.desktop_security import DesktopSession
from tunnelboard.operations import OperationExecutor, OperationStore
from tunnelboard.preferences import ApplicationPreferences
from tunnelboard.prerequisites import PrerequisiteReport
from tunnelboard.route_apply import RouteApplyService
from tunnelboard.route_sync import manual_subsequence
from tunnelboard.route_sync_service import AUTOMATIC_REMOVAL_DELAY_SECONDS
from tunnelboard.runtime import RuntimeAvailability
from tunnelboard.tunnel import TunnelAdapter, container_status_from_driver


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "route_sync_netns"
IMAGE = "sha256:" + "a" * 64
TARGET = "customer-a"
OTHER = "customer-b"
CSRF = "pipeline-csrf-token"
MANUAL_ROUTES = [
    {"type": "domain", "value": "internal.example.com"},
    {"type": "network", "value": "203.0.113.0/24"},
    {"type": "ip", "value": "203.0.113.80", "alias": "db.example.com"},
]
_ID = re.compile(r'"[0-9a-f]{32}"')
_TIME = re.compile(r'"\d{4}-\d\d-\d\dT[0-9:.]+(?:\+00:00|Z)?"')


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def normalized(value: object) -> str:
    text = json.dumps(value, sort_keys=True)
    return _TIME.sub('"<time>"', _ID.sub('"<id>"', text))


class ReplayRuntime:
    """A Docker-compatible runtime adapter that only builds argument arrays."""

    def inspect_command(self, name):
        return ["inspect", name]

    def exec_command(self, name, arguments, interactive, *, attach_stdin=False):
        return ["exec", name, *arguments]


class ReplayRunner:
    """Answers `inspect`, `status --json`, and `routes --json` from a recording."""

    def __init__(self, interface: str):
        self.interface = interface
        self.step: dict | None = None
        self.calls: list[list[str]] = []

    def __call__(self, arguments, stdin=None, timeout=None):
        self.calls.append(list(arguments))
        if stdin is not None:
            raise AssertionError("route synchronization never writes to a driver's stdin")
        if arguments[0] == "inspect":
            name = arguments[1]
            document = {
                "image": IMAGE,
                "labels": {"com.docker.compose.project": name},
                "state": {"Running": True},
            }
            return subprocess.CompletedProcess(arguments, 0, json.dumps(document), "")
        name = arguments[1].removeprefix("tunnelboard-")
        command = arguments[3]
        if name != TARGET or self.step is None:
            return subprocess.CompletedProcess(arguments, 2, "", "unavailable")
        if command == "status":
            observation = {
                "contract_version": "1",
                "state": "connected",
                "kind": "openvpn",
                "client": name,
                "message_code": "driver.state.connected",
                "message_arguments": {},
                "killswitch_active": True,
                "proxy_listening": True,
                "tunnel_interface": self.interface,
                "healthy": True,
                "error_code": "none",
                "offered_routes": self.step["observation"],
            }
            return subprocess.CompletedProcess(arguments, 0, json.dumps(observation), "")
        if command == "routes":
            return subprocess.CompletedProcess(arguments, 0, json.dumps(self.step["routes"]), "")
        return subprocess.CompletedProcess(arguments, 2, "", "unsupported")


class ReplayContainers:
    def __init__(self, tunnels: TunnelAdapter):
        self.tunnels = tunnels
        self.runtime = RuntimeAvailability("ready", "docker", "test", "ready", None)

    def runtime_availability(self, _settings):
        return self.runtime

    def inspect_all_with_runtime(self, settings):
        observations = {}
        for client in settings.clients:
            status = self.tunnels.status(settings, client)
            driver = status.observation
            if driver is None:
                observations[client.name] = ContainerObservation(
                    "stopped", None, False, None, 0, driver=client.driver
                )
                continue
            observations[client.name] = ContainerObservation(
                status=container_status_from_driver(driver),
                health="healthy",
                socks_reachable=True,
                container_started_at="2026-12-20T00:00:00Z",
                restart_count=0,
                driver=client.driver,
                identity="ours",
                driver_state=driver.state.value,
                driver_message_code=driver.message_code,
                driver_message_arguments=dict(driver.message_arguments),
                error_code=driver.error_code.value,
                tunnel_interface=driver.tunnel_interface,
                killswitch_active=driver.killswitch_active,
                container_running=True,
                offered_routes=driver.offered_routes.to_dict() if driver.offered_routes else None,
            )
        return self.runtime, observations

    def inspect_all(self, settings):
        return self.inspect_all_with_runtime(settings)[1]

    def is_running(self, settings, client):
        return self.tunnels.status(settings, client).observation is not None


class RecordingRouteApply(RouteApplyService):
    """Real pending detection; activation must never be reached."""

    def __init__(self):
        super().__init__()
        self.activations = []

    def apply(self, *arguments, **options):  # pragma: no cover - must never run
        self.activations.append((arguments, options))
        raise AssertionError("route synchronization must never activate routing")


class Preferences:
    value = ApplicationPreferences(locale="en")

    def read(self):
        return self.value


class Harness:
    def __init__(self, root: Path, interface: str, transport: str):
        self.root = root
        self.transport = transport
        self.config = root / "clients.json"
        self.installed = root / "installed" / "config.json"
        document = {
            "sing_box": {
                "tun_address": "172.19.0.1/30",
                "tun_mtu": 1500,
                "public_dns": "https://1.1.1.1/dns-query",
                "clash_api": "127.0.0.1:9090",
                "block_quic": True,
                "install_path": str(self.installed),
            },
            "container_runtime": "auto",
            "clients": [
                self._client(TARGET, 1, MANUAL_ROUTES),
                self._client(OTHER, 2, [{"type": "network", "value": "198.51.100.0/24"}]),
            ],
        }
        self.config.write_text(json.dumps(document), encoding="utf-8")
        # The generated configuration carries the Clash API secret, created at
        # random on first use; a fixed one keeps both transports' hashes equal.
        secret = root / "data" / "runtime" / "sing-box" / "clash-api-secret"
        secret.parent.mkdir(parents=True, mode=0o700)
        secret.write_text("c" * 43 + "\n", encoding="ascii")
        secret.chmod(0o600)
        self.runner = ReplayRunner(interface)
        tunnels = TunnelAdapter(
            self.runner,
            lambda _runtime: ReplayRuntime(),
            release_image_ids={kind: IMAGE for kind in ("openvpn", "fortinet", "azure", "pangolin")},
        )
        self.notifications: list[tuple[str, str, str | None]] = []
        self.routing_service_calls: list[str] = []
        self.route_apply = RecordingRouteApply()
        self.executor = OperationExecutor(OperationStore(root / "data/tunnelboard.sqlite3"), max_workers=1)
        self.clock = FakeClock()
        self.application = TunnelBoardApplication(
            self.config,
            paths=ApplicationPaths(RuntimeEnvironment.CHECKOUT, DEFAULT_PATHS.resources_root, root),
            prerequisite_checker=lambda *_args, **_kwargs: PrerequisiteReport(()),
            container_service=ReplayContainers(tunnels),
            operation_executor=self.executor,
            route_apply_service=self.route_apply,
            image_builder=lambda *_args, **_kwargs: None,
            notification_sink=lambda title, body, action: self.notifications.append((title, body, action)),
            preference_service=Preferences(),
            credential_store=MemoryCredentialStore(),
            host_tun_provider_factory=self._routing_service("host_tun_provider"),
            unavailable_page_client_factory=self._routing_service("unavailable_page_client"),
        )
        self.application.route_sync.clock = self.clock
        self.application.route_sync.host_networks = lambda: ()
        if transport == "http":
            self.http = TestClient(
                create_app(self.config, application=self.application, csrf_token=CSRF, static_directory=None),
                base_url="http://127.0.0.1:8844",
            )
        else:
            self.session = DesktopSession("s" * 43)
            self.bridge = DesktopBridge(
                self.application,
                owner="window-a",
                session=self.session,
                origin_checker=lambda: True,
            )

    @staticmethod
    def _client(name, index, routes):
        return {
            "name": name,
            "index": index,
            "driver": "openvpn",
            "config": f"{name}.ovpn",
            "routes": [dict(route) for route in routes],
            "internal_dns": "10.255.0.53",
            "test_hosts": [],
            "databases": [],
        }

    def _routing_service(self, label):
        """Read-only inspection is allowed; anything that would act is recorded and fails."""
        harness = self

        class Guard:
            kind = "test"

            def inspect(self, *_args, **_kwargs):
                from types import SimpleNamespace

                return SimpleNamespace(state="missing", status="missing", details={})

            def __getattr__(self, name):
                harness.routing_service_calls.append(f"{label}.{name}")
                raise AssertionError(f"{label}.{name} must not be used by route synchronization")

        return lambda *_args, **_kwargs: Guard()

    def close(self):
        if self.transport == "http":
            self.http.close()
        self.executor.shutdown()
        self.application.shutdown()

    # ------------------------------------------------------------ transports

    def call(self, operation: str, **payload) -> dict:
        if self.transport == "bridge":
            response = self.bridge.invoke(
                self.session.token, "request_12345678", operation, payload
            )
            if not response["ok"]:
                raise AssertionError(f"{operation} failed: {response}")
            return response["result"]
        client = payload.pop("client", None)
        base = f"/api/v1/vpns/{client}"
        headers = {"Origin": "http://127.0.0.1:8844", "X-TunnelBoard-CSRF": CSRF}
        routes = {
            "route_sync_status": ("GET", f"{base}/route-sync"),
            "route_sync_review": ("GET", f"{base}/route-sync/review"),
            "route_sync_save": ("POST", f"{base}/route-sync/save"),
            "route_sync_mark_reviewed": ("POST", f"{base}/route-sync/mark-reviewed"),
            "route_sync_settings": ("PUT", f"{base}/route-sync/settings"),
            "route_origin_set": ("POST", f"{base}/routes/origin"),
            "route_origin_clear_all": ("POST", "/api/v1/routes/origins/clear"),
            "list_routes": ("GET", f"{base}/routes"),
        }
        if operation == "restore_routing_revision":
            revision = payload.pop("revision_id")
            method, path = "POST", f"/api/v1/routes/history/{revision}/restore"
        else:
            method, path = routes[operation]
        if method == "GET":
            response = self.http.get(path)
        else:
            response = self.http.request(method, path, json=payload, headers=headers)
        if response.status_code != 200:
            raise AssertionError(f"{operation} failed: {response.status_code} {response.text}")
        return response.json()

    def failure(self, operation: str, **payload) -> tuple[int, str]:
        """The status and error code of a request expected to fail."""
        if self.transport == "bridge":
            response = self.bridge.invoke(
                self.session.token, "request_12345678", operation, payload
            )
            if response["ok"]:
                raise AssertionError(f"{operation} unexpectedly succeeded")
            return response["error"]["status"], response["error"]["code"]
        client = payload.pop("client", None)
        paths = {
            "route_sync_save": f"/api/v1/vpns/{client}/route-sync/save",
            "route_sync_mark_reviewed": f"/api/v1/vpns/{client}/route-sync/mark-reviewed",
        }
        headers = {"Origin": "http://127.0.0.1:8844", "X-TunnelBoard-CSRF": CSRF}
        response = self.http.post(paths[operation], json=payload, headers=headers)
        if response.status_code == 200:
            raise AssertionError(f"{operation} unexpectedly succeeded")
        return response.status_code, response.json()["code"]

    # ------------------------------------------------------------ helpers

    def poll(self, step: dict, at: float) -> None:
        self.runner.step = step
        self.clock.now = 1_800_000_000.0 + at
        self.application.poll_connections()

    def routes(self, name: str = TARGET) -> list[dict]:
        document = json.loads(self.config.read_text(encoding="utf-8"))
        return next(item for item in document["clients"] if item["name"] == name)["routes"]

    def generated_cidrs(self) -> set[str]:
        settings = load_settings(self.config)
        generated = build_sing_box_config(settings)
        client = next(item for item in settings.clients if item.name == TARGET)
        values: set[str] = set()
        for rule in generated.get("route", {}).get("rules", []):
            if rule.get("outbound") == client.tag:
                values.update(rule.get("ip_cidr", []))
        return values

    def install_generated(self) -> None:
        """Stand in for a completed activation without touching any service."""
        self.installed.parent.mkdir(parents=True, exist_ok=True)
        self.installed.write_text(
            json.dumps(build_sing_box_config(load_settings(self.config))), encoding="utf-8"
        )


def run_scenario(name: str, transport: str, *, automatic: bool = False) -> tuple[list[str], dict]:
    """Drive one recording through the full chain and return the transport responses."""
    recording = fixture(name)
    responses: list[str] = []
    with tempfile.TemporaryDirectory() as directory:
        harness = Harness(Path(directory), recording["interface"], transport)
        case = unittest.TestCase()
        try:
            original = harness.routes()
            manual = manual_subsequence(original)
            other = harness.routes(OTHER)
            baseline = harness.application.repository.initialize_history()
            if automatic:
                responses.append(normalized(harness.call("route_sync_settings", client=TARGET, mode="sync_automatically")))
            last_ready = None
            for step in recording["steps"]:
                harness.poll(step, float(step["at"]))
                case.assertEqual(manual_subsequence(harness.routes()), manual)
                if step["observation"]["state"] == "ready":
                    last_ready = step
                responses.append(normalized(harness.call("route_sync_status", client=TARGET)))
            if automatic and last_ready is not None:
                harness.poll(last_ready, float(recording["steps"][-1]["at"]) + AUTOMATIC_REMOVAL_DELAY_SECONDS + 1)
                case.assertEqual(manual_subsequence(harness.routes()), manual)
            review = harness.call("route_sync_review", client=TARGET)
            responses.append(normalized(review))
            fetches = [call for call in harness.runner.calls if call[0] == "exec" and call[3] == "routes"]
            ready_fingerprints = {
                step["observation"]["sha256"] for step in recording["steps"]
                if step["observation"]["state"] == "ready"
            }
            case.assertLessEqual(len(fetches), len(ready_fingerprints) + 1)
            route_notifications = [
                item for item in harness.notifications
                if item[2] is not None and item[2].startswith("tunnelboard-action:")
            ]
            outcome = {
                "notifications": route_notifications,
                "fetches": len(fetches),
                "ready_fingerprints": len(ready_fingerprints),
                "review": review,
                "saved": False,
                "automatic_vpn_routes": [route["value"] for route in harness.routes() if route.get("origin") == "vpn"],
            }
            offered_values = {
                value
                for step in recording["steps"]
                for key in ("networks", "covered", "pool", "infrastructure")
                for value in step["routes"][key]
            }
            for _title, body, _action in harness.notifications:
                case.assertFalse(any(value.split("/")[0] in body for value in offered_values))
            for _title, _body, action in route_notifications:
                case.assertEqual(action, f"tunnelboard-action:route-review/{TARGET}")
            if review["available"] and review["expected_fingerprint"] and not automatic:
                add = [row["network"] for row in review["rows"] if row["type"] == "new" and row["selected"]]
                remove = [row["network"] for row in review["rows"] if row["type"] == "withdrawn"]
                before_save = harness.application.repository.initialize_history()
                saved = harness.call(
                    "route_sync_save",
                    client=TARGET,
                    expected_fingerprint=review["expected_fingerprint"],
                    expected_revision=review["expected_revision"],
                    add=add,
                    remove=remove,
                    ignore=[],
                )
                responses.append(normalized(saved))
                outcome["saved"] = bool(add or remove)
                routes_after = harness.routes()
                case.assertEqual(manual_subsequence(routes_after), manual)
                case.assertEqual(harness.routes(OTHER), other)
                vpn_after = [route["value"] for route in routes_after if route.get("origin") == "vpn"]
                case.assertEqual(vpn_after, add)
                cidrs = harness.generated_cidrs()
                for value in add:
                    case.assertIn(value, cidrs)
                case.assertIn("203.0.113.0/24", cidrs)
                if add:
                    latest = harness.application.routing_history.latest()
                    case.assertEqual(latest.action, "routes_synchronized_from_vpn")
                    case.assertIn(TARGET, harness.route_apply.pending_clients(harness.config))
                    harness.install_generated()
                    case.assertEqual(harness.route_apply.pending_clients(harness.config), ())
                    revision = harness.application.repository.initialize_history().id
                    kept = harness.call(
                        "route_origin_set", client=TARGET, value=add[0], origin="manual",
                        expected_revision=revision,
                    )
                    responses.append(normalized(kept))
                    case.assertEqual(harness.route_apply.pending_clients(harness.config), ())
                    case.assertEqual(harness.application.routing_history.latest().action, "route_origin_kept")
                    current = harness.application.repository.initialize_history().id
                    restored = harness.call(
                        "restore_routing_revision", revision_id=before_save.id,
                        expected_current_revision_id=current,
                    )
                    responses.append(normalized(restored))
                    case.assertEqual(harness.routes(), original)
                    case.assertEqual(harness.application.routing_history.latest().action, "revision_restored")
            case.assertEqual(manual_subsequence(harness.routes()), manual)
            case.assertEqual(harness.routing_service_calls, [])
            case.assertEqual(harness.route_apply.activations, [])
            if baseline is not None and not outcome["saved"] and not automatic:
                case.assertEqual(harness.routes(), original)
            outcome["automatic_vpn_routes_final"] = [
                route["value"] for route in harness.routes() if route.get("origin") == "vpn"
            ]
            return responses, outcome
        finally:
            harness.close()


SCENARIOS = sorted(path.stem for path in FIXTURES.glob("*.json"))


class RouteSyncPipelineTestCase(unittest.TestCase):
    maxDiff = None

    def test_recordings_exist_for_every_required_scenario(self):
        required = {
            "openvpn-split", "openvpn-def1", "openvpn-ipv6", "openvpn-pool",
            "fortinet-split", "azure-split", "pangolin-resources", "pangolin-utility-subnet",
            "pangolin-runtime-change", "pangolin-exit-node-suppression", "pangolin-gateway",
        }
        for driver in ("openvpn", "fortinet", "azure", "pangolin"):
            required.update(f"{driver}-{kind}" for kind in ("progressive", "reconnect", "truncated", "endpoint-routes"))
        self.assertTrue(required.issubset(SCENARIOS), sorted(required - set(SCENARIOS)))

    def test_every_scenario_through_both_transports(self):
        for name in SCENARIOS:
            with self.subTest(scenario=name):
                http, outcome = run_scenario(name, "http")
                bridge, _bridge_outcome = run_scenario(name, "bridge")
                self.assertEqual(http, bridge)
                review = outcome["review"]
                full_tunnel = any(
                    step["observation"]["full_tunnel"] for step in fixture(name)["steps"]
                )
                if full_tunnel:
                    self.assertEqual(review["summary"]["status"], "full_tunnel")
                    self.assertEqual(outcome["notifications"], [])
                if name.endswith(("-progressive", "-reconnect", "-split", "-resources")):
                    self.assertEqual(len(outcome["notifications"]), 1)
                    self.assertEqual(outcome["fetches"], 1)
                if name.endswith("-truncated"):
                    self.assertTrue(review["offer"]["truncated"])
                if name.endswith("-endpoint-routes"):
                    networks = {row["network"] for row in review["rows"]}
                    endpoint_networks = {
                        str(ipaddress.ip_network(value))
                        for step in fixture(name)["steps"]
                        for value in step["routes"]["infrastructure"]
                    }
                    self.assertFalse(networks & endpoint_networks)

    def test_exit_node_suppression_withdraws_nothing(self):
        _responses, outcome = run_scenario("pangolin-exit-node-suppression", "bridge")
        summary = outcome["review"]["summary"]
        self.assertTrue(summary["empty_offer"])
        self.assertEqual(summary["withdrawn_count"], 0)

    def test_automatic_synchronization_adds_then_removes_after_the_delay(self):
        _responses, outcome = run_scenario("pangolin-runtime-change", "bridge", automatic=True)
        recording = fixture("pangolin-runtime-change")
        final = [step for step in recording["steps"] if step["observation"]["state"] == "ready"][-1]
        self.assertEqual(sorted(outcome["automatic_vpn_routes_final"]), sorted(final["routes"]["networks"]))
        kinds = [body for _title, body, _action in outcome["notifications"]]
        self.assertTrue(any("added" in body for body in kinds))

    def test_a_malformed_fingerprint_fails_identically_on_both_transports(self):
        outcomes = {}
        for transport in ("http", "bridge"):
            with tempfile.TemporaryDirectory() as directory:
                harness = Harness(Path(directory), "tun0", transport)
                try:
                    revision = harness.call("route_sync_review", client=TARGET)["expected_revision"]
                    results = []
                    for value in (None, "Z" * 64, "A" * 64, "a" * 63, "a" * 65):
                        results.append(harness.failure(
                            "route_sync_save", client=TARGET,
                            expected_fingerprint=value, expected_revision=revision,
                        ))
                        results.append(harness.failure(
                            "route_sync_mark_reviewed", client=TARGET, expected_fingerprint=value,
                        ))
                    outcomes[transport] = results
                finally:
                    harness.close()
        self.assertEqual(outcomes["http"], outcomes["bridge"])
        self.assertEqual(set(outcomes["http"]), {(422, "error.validation")})

    def test_an_origin_only_change_reports_no_pending_activation(self):
        from tunnelboard.application_models import RouteInput

        with tempfile.TemporaryDirectory() as directory:
            harness = Harness(Path(directory), "tun0", "bridge")
            try:
                repository = harness.application.repository
                document = repository.read()
                owner = next(item for item in document["clients"] if item["name"] == TARGET)
                owner["routes"].append(
                    {"type": "network", "value": "192.0.2.0/24", "origin": "vpn"}
                )
                repository.replace(document, action="route_added")
                harness.install_generated()
                self.assertFalse(harness.application.route_apply_status()["route_changes_pending"])
                # Adding the same route explicitly only makes it manual.
                added = harness.application.add_route(TARGET, RouteInput("network", "192.0.2.0/24"))
                self.assertNotIn("origin", harness.routes()[-1])
                self.assertFalse(added["pending_apply"])
                self.assertFalse(harness.application.first_resource_setup.pending())
            finally:
                harness.close()

    def test_automatic_mode_through_both_transports_is_identical(self):
        http, _outcome = run_scenario("openvpn-progressive", "http", automatic=True)
        bridge, _outcome = run_scenario("openvpn-progressive", "bridge", automatic=True)
        self.assertEqual(http, bridge)


class UnconfirmedObservationTestCase(unittest.TestCase):
    def test_an_observation_the_runtime_did_not_confirm_never_reaches_route_sync(self):
        from types import SimpleNamespace

        observed = []
        host = SimpleNamespace(
            states=SimpleNamespace(reconnection_expected=lambda _name: False),
            route_sync=SimpleNamespace(observe=lambda *args, **kwargs: observed.append(kwargs) or "seen"),
        )
        client = SimpleNamespace(name=TARGET)
        state = SimpleNamespace(status="connected")
        confirmed = SimpleNamespace(
            inspection_failed=False, driver_state="connected", ours=True, offered_routes=None
        )
        repeated = SimpleNamespace(
            inspection_failed=True, driver_state="connected", ours=True, offered_routes=None
        )

        self.assertIsNone(
            TunnelBoardApplication._observe_route_sync(host, client, (), state, repeated)
        )
        self.assertEqual(observed, [])
        self.assertEqual(
            TunnelBoardApplication._observe_route_sync(host, client, (), state, confirmed),
            "seen",
        )
        self.assertEqual(len(observed), 1)


if __name__ == "__main__":
    unittest.main()
