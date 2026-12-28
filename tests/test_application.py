# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.api import create_app
from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.application import TunnelBoardApplication
from tunnelboard.application_models import CreateVpnInput, UpdateVpnInput, UploadedFile
from tunnelboard.containers import ContainerObservation
from tunnelboard.core import load_settings
from tunnelboard.errors import TunnelBoardError
from tunnelboard.operations import OperationExecutor, OperationStore
from tunnelboard.prerequisites import CheckResult, PrerequisiteReport
from tunnelboard.preferences import ApplicationPreferences, PreferenceService
from tunnelboard.runtime import RuntimeFailure, RuntimeUnavailableError
from tunnelboard.unavailable_page import UnavailablePageTrust, UnavailablePageTrustDeclined


def empty_configuration():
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
        "clients": [],
    }


class TunnelBoardApplicationTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.config = self.root / "clients.json"
        self.config.write_text(json.dumps(empty_configuration()), encoding="utf-8")
        self.executor = OperationExecutor(
            OperationStore(self.root / "data/tunnelboard.sqlite3"), max_workers=1
        )

    def tearDown(self):
        self.executor.shutdown()
        self.temporary.cleanup()

    def test_running_connections_are_read_with_one_batched_inspection(self):
        calls = []

        class Containers:
            def running_names(self, _settings, clients):
                calls.append(tuple(client.name for client in clients))
                return ("customer-a",)

            def is_running(self, *_args):  # pragma: no cover - must not be used
                raise AssertionError("one inspection per connection")

        application = TunnelBoardApplication(
            self.config, operation_executor=self.executor, container_service=Containers()
        )
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="customer-a"), SimpleNamespace(name="customer-b"))
        )

        self.assertEqual(application._running_names(settings), ("customer-a",))
        self.assertEqual(calls, [("customer-a", "customer-b")])

    def test_a_snapshot_reuses_its_route_revision_for_every_service_probe(self):
        application = TunnelBoardApplication(
            self.config, operation_executor=self.executor, container_service=SimpleNamespace()
        )
        probe = SimpleNamespace(route_revision="rev-1", to_dict=lambda: {"state": "reachable"})
        application.service_probe_state = SimpleNamespace(get=lambda *_args: probe)
        client = SimpleNamespace(name="customer-a", domains=(), subnets=())
        service = SimpleNamespace(id="svc_0123456789abcdef", host="app.example.com")

        with patch.object(
            application.routing_history, "latest", side_effect=AssertionError("queried")
        ), patch(
            "tunnelboard.application.service_to_dict",
            side_effect=lambda _service, **values: values,
        ):
            current = application._service_summary(client, service, "rev-1")
            stale = application._service_summary(client, service, "rev-2")

        self.assertFalse(current["probe"]["stale"])
        self.assertTrue(stale["probe"]["stale"])

    def test_a_snapshot_survives_an_unavailable_routing_history(self):
        from tunnelboard.routing_history import RoutingHistoryError

        application = TunnelBoardApplication(
            self.config, operation_executor=self.executor, container_service=SimpleNamespace()
        )
        observed = (SimpleNamespace(to_dict=lambda: {"state": "ready"}), {}, {})
        with patch.object(application, "_observe_connections", return_value=observed):
            self.assertTrue(application.vpn_snapshot()["routing_history_available"])
            with patch.object(
                application.repository,
                "initialize_history",
                side_effect=RoutingHistoryError("history disagrees with the file"),
            ):
                snapshot = application.vpn_snapshot()
        self.assertFalse(snapshot["routing_history_available"])
        self.assertEqual(snapshot["items"], [])

    def test_operations_on_one_connection_are_excluded_where_they_would_race(self):
        application = TunnelBoardApplication(
            self.config, operation_executor=self.executor, container_service=SimpleNamespace()
        )
        release = threading.Event()
        started = threading.Event()

        def slow(update):
            started.set()
            release.wait(5)
            return {}

        application._submit_claimed_operation("connection:customer-a", False, "start", slow)
        self.assertTrue(started.wait(5))
        # Lifecycle actions share the connection: stop can still end a start.
        application._claim_operation("connection:customer-a", False)
        application._release_operation("connection:customer-a", False)
        with self.assertRaises(TunnelBoardError) as raised:
            application._claim_operation("connection:customer-a", True)
        self.assertEqual(raised.exception.operator_message.code, "error.operation_in_progress")
        # Another connection and routing are independent subjects.
        application._claim_operation("connection:customer-b", True)
        application._release_operation("connection:customer-b", True)
        release.set()
        for _ in range(100):
            if not application._operation_claims:
                break
            time.sleep(0.01)
        application._claim_operation("connection:customer-a", True)
        with self.assertRaises(TunnelBoardError):
            application._claim_operation("connection:customer-a", False)
        application._release_operation("connection:customer-a", True)
        application.shutdown()

    def test_transport_inputs_have_secret_free_representations(self):
        profile = UploadedFile("alpha.ovpn", b"private profile")
        created = CreateVpnInput(
            "alpha", "private-user", "private-password", profile=profile
        )
        updated = UpdateVpnInput(
            "alpha",
            "password",
            {},
            credentials="replace",
            username="private-user",
            password="private-password",
            profile=profile,
        )

        rendered = repr(profile) + repr(created) + repr(updated)
        self.assertNotIn("private-user", rendered)
        self.assertNotIn("private-password", rendered)
        self.assertNotIn("private profile", rendered)

    def test_startup_removes_leftover_diagnostics_containers(self):
        removed = threading.Event()

        class Containers:
            calls = []

            def remove_diagnostic_containers(self, settings, client=None):
                self.calls.append((settings.source, client))
                removed.set()
                return ()

        class Scheduler:
            def start(self):
                pass

            def stop(self):
                pass

        containers = Containers()
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=containers,
            service_probe_scheduler=Scheduler(),
        )
        application.start_background_services()

        self.assertTrue(removed.wait(5))
        self.assertEqual(containers.calls, [(self.config.resolve(), None)])

    def test_startup_keeps_a_configuration_that_names_another_sing_box(self):
        configured = empty_configuration()
        configured["sing_box"]["version"] = "1.13.14"
        content = json.dumps(configured)
        self.config.write_text(content, encoding="utf-8")

        application = TunnelBoardApplication(self.config, operation_executor=self.executor)

        self.assertEqual(self.config.read_text(encoding="utf-8"), content)
        self.assertEqual(application.repository.read(), configured)

    def test_an_explicit_runtime_check_drops_the_observation_runtime_cache(self):
        class Containers:
            invalidations = 0

            def invalidate_runtime_cache(self):
                Containers.invalidations += 1

        def checker(_config_path, **_options):
            return PrerequisiteReport("Darwin", "arm64", ())

        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=Containers(),
            prerequisite_checker=checker,
        )

        application.prerequisites()
        self.assertEqual(Containers.invalidations, 0)
        application.check_prerequisites(runtime="docker")
        self.assertEqual(Containers.invalidations, 1)

    def test_leftover_cleanup_never_fails_startup(self):
        class Containers:
            def remove_diagnostic_containers(self, _settings, client=None):
                raise OSError("runtime client missing")

        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=Containers(),
        )
        application.remove_leftover_diagnostic_containers()

    def test_an_error_with_an_operator_message_is_localized_for_text_channels(self):
        from tunnelboard.localization import Message

        application = TunnelBoardApplication(
            self.config, operation_executor=self.executor
        )
        error = TunnelBoardError(
            "missing",
            operator_message=Message("error.diagnostics_image_unavailable", {}),
        )
        application.preferences = SimpleNamespace(
            read=lambda: SimpleNamespace(locale="en")
        )
        self.assertIn("Restart the connection", application.operator_text(error))
        self.assertIsNone(application.operator_text(TunnelBoardError("plain")))

    def test_favorite_web_service_exposes_open_and_copy_actions(self):
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
        )
        owner = SimpleNamespace(domains=("portal.example.com",), subnets=())
        service = SimpleNamespace(
            action="copy",
            protocol="https",
            host="portal.example.com",
            port=443,
            path="/admin",
            address="portal.example.com:443",
        )
        application._service = lambda *_args: (SimpleNamespace(), owner, service)

        self.assertEqual(
            application.favorite_service_action("customer-a", "svc_one", "open"),
            {"action": "open", "value": "https://portal.example.com/admin"},
        )
        self.assertEqual(
            application.favorite_service_action("customer-a", "svc_one", "copy"),
            {"action": "copy", "value": "https://portal.example.com/admin"},
        )
        with self.assertRaisesRegex(TunnelBoardError, "action is invalid"):
            application.favorite_service_action("customer-a", "svc_one", "run")

    def test_only_one_guided_diagnostic_runs_per_connection(self):
        entered = threading.Event()
        release = threading.Event()

        class Result:
            def to_dict(self): return {"outcome": "inconclusive"}

        class Service:
            def diagnose(self, *_args, **_kwargs):
                entered.set()
                release.wait(1)
                return Result()

        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            destination_diagnostic_service=Service(),
        )
        selected = SimpleNamespace(name="customer-a")
        application.selected_client = lambda _name: (SimpleNamespace(), selected)
        first = threading.Thread(
            target=application.diagnose_destination,
            args=("customer-a", "service.example.com", 443),
        )
        first.start()
        self.assertTrue(entered.wait(1))
        try:
            with self.assertRaisesRegex(TunnelBoardError, "already running"):
                application.diagnose_destination(
                    "customer-a", "service.example.com", 443
                )
            self.assertEqual(
                application.cancel_destination_diagnostic("customer-a"),
                {"cancelled": True},
            )
        finally:
            release.set()
            first.join(1)

    def test_connection_snapshots_reach_the_status_sink(self):
        updates = []
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            status_sink=updates.append,
        )
        settings = SimpleNamespace(
            clients=(
                SimpleNamespace(name="customer-a"),
                SimpleNamespace(name="customer-b"),
            ),
        )
        connected = ContainerObservation(
            "connected",
            "healthy",
            True,
            "2026-01-01T00:00:00+00:00",
            0,
            driver_message_code="driver.state.reconnecting",
        )
        stopped = ContainerObservation("stopped", None, False, None, 0)

        current = application.observe_statuses(
            settings,
            {"customer-a": connected, "customer-b": stopped},
        )

        self.assertEqual(set(current), {"customer-a", "customer-b"})
        self.assertEqual(set(updates[0]), {"customer-a"})
        self.assertEqual(updates[0]["customer-a"].status, "connected")
        self.assertEqual(
            updates[0]["customer-a"].driver_message_code,
            "driver.state.reconnecting",
        )

        application._set_connection_expected("customer-a", False)
        application.observe_statuses(
            settings,
            {"customer-a": stopped, "customer-b": stopped},
        )
        self.assertEqual(updates[-1], {})

    def test_cancelled_authentication_is_an_intentional_tray_stop(self):
        updates = []
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            status_sink=updates.append,
        )
        client = SimpleNamespace(name="customer-a", credential_ref=None)
        settings = SimpleNamespace(clients=(client,))
        application.selected_client = lambda _name: (settings, client)
        application.require_container_runtime = lambda _settings: None
        application.auth.cancel = lambda *_args: None
        application._set_connection_expected(client.name, True)

        self.assertEqual(
            application.cancel_auth(client.name, "challenge-a"),
            {"cancelled": True, "client": client.name},
        )
        application.observe_statuses(
            settings,
            {
                client.name: ContainerObservation(
                    "failed",
                    None,
                    False,
                    None,
                    0,
                    error_code="auth_cancelled",
                )
            },
        )

        self.assertEqual(updates[-1], {})

        application._set_connection_expected(client.name, True)
        application.observe_statuses(
            settings,
            {
                client.name: ContainerObservation(
                    "failed",
                    None,
                    False,
                    None,
                    0,
                    error_code="auth_cancelled",
                )
            },
        )
        self.assertEqual(set(updates[-1]), {client.name})

    def test_password_notification_waits_for_lookup_failure(self):
        notifications = []
        application = TunnelBoardApplication(
            self.config, operation_executor=self.executor,
            notification_sink=lambda *args: notifications.append(args),
        )
        client = SimpleNamespace(
            name="customer-a", credential_ref="customer-a",
            descriptor=SimpleNamespace(label="OpenVPN"),
        )
        settings = SimpleNamespace(clients=(client,))
        observation = ContainerObservation(
            "auth_required", None, False, None, 0,
            challenge={"id": "pending-password", "method": "password"},
        )
        observations = {client.name: observation}
        application.auth._enter_answering(client.name)
        try:
            application.observe_statuses(settings, observations)
            self.assertEqual(notifications, [])
            with patch.object(application.auth, "lookup_failure", return_value="not_found"):
                application.observe_statuses(settings, observations)
                application.observe_statuses(settings, observations)
        finally:
            application.auth._leave_answering(client.name)
        self.assertEqual(len(notifications), 1)

    def test_restart_counter_emits_reconnected_notification(self):
        notifications = []
        preferences = SimpleNamespace(
            read=lambda: ApplicationPreferences(locale="en")
        )
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            notification_sink=lambda *args: notifications.append(args),
            preference_service=preferences,
        )
        client = SimpleNamespace(
            name="customer-a",
            credential_ref=None,
            descriptor=SimpleNamespace(label="OpenVPN"),
        )
        settings = SimpleNamespace(clients=(client,))

        application.observe_statuses(
            settings,
            {client.name: ContainerObservation("connected", "healthy", True, None, 0)},
        )
        notifications.clear()
        application.observe_statuses(
            settings,
            {client.name: ContainerObservation("connected", "healthy", True, None, 1)},
        )

        self.assertEqual(
            notifications,
            [("customer-a · OpenVPN", "Reconnected successfully", None)],
        )

    def test_stored_password_lookup_reports_connecting_instead_of_sign_in(self):
        application = TunnelBoardApplication(self.config, operation_executor=self.executor)
        client = SimpleNamespace(
            name="customer-a", credential_ref="customer-a",
            descriptor=SimpleNamespace(label="OpenVPN"),
        )
        settings = SimpleNamespace(clients=(client,))
        observation = ContainerObservation(
            "auth_required", None, False, None, 0,
            challenge={"id": "pending-password", "method": "password"},
        )
        observations = {client.name: observation}

        # Restarting a connection with a stored password must not flash a sign-in
        # badge for the second the vault lookup takes.
        application.auth._enter_answering(client.name)
        try:
            current = application.observe_statuses(settings, observations)
            self.assertEqual(current["customer-a"].status, "connecting")
            self.assertIsNone(
                application._credential_lookup_error(client, observation)
            )

            with patch.object(application.auth, "lookup_failure", return_value="not_found"):
                current = application.observe_statuses(settings, observations)
            self.assertEqual(current["customer-a"].status, "auth_required")
        finally:
            application.auth._leave_answering(client.name)

    def test_unanswered_stored_password_challenge_reaches_the_operator(self):
        application = TunnelBoardApplication(self.config, operation_executor=self.executor)
        client = SimpleNamespace(
            name="customer-a", credential_ref="customer-a",
            descriptor=SimpleNamespace(label="OpenVPN"),
        )
        settings = SimpleNamespace(clients=(client,))
        observation = ContainerObservation(
            "auth_required", None, False, None, 0,
            challenge={"id": "pending-password", "method": "password"},
        )

        # No start operation is answering: a route reapply's resume loop gave up
        # before the driver asked, or the driver asked again on its own. Masking it
        # as "connecting" left the card stuck with nothing able to finish it.
        self.assertFalse(application.auth.answering(client.name))
        current = application.observe_statuses(settings, {client.name: observation})
        self.assertEqual(current["customer-a"].status, "auth_required")
        self.assertEqual(
            application._credential_lookup_error(client, observation), "unattended"
        )

    def test_a_password_kept_for_later_waits_for_proof_it_was_accepted(self):
        from tunnelboard.application import _PendingCredential, _pending_credential_verdict
        from tunnelboard.credentials import VpnCredential

        pending = _PendingCredential(VpnCredential("ana", "s3cret"), "p" * 22, 100.0)
        waiting = ContainerObservation(
            "auth_required", None, False, None, 0,
            challenge={"id": "p" * 22, "method": "password"},
        )
        self.assertIsNone(_pending_credential_verdict(pending, waiting, 1.0))
        self.assertIsNone(_pending_credential_verdict(
            pending, ContainerObservation("connecting", "starting", False, None, 0), 1.0
        ))
        self.assertEqual(_pending_credential_verdict(
            pending, ContainerObservation("connected", "healthy", True, None, 0), 1.0
        ), "save")
        for observation in (
            ContainerObservation("stopped", None, False, None, 0),
            ContainerObservation("failed", None, False, None, 0),
            ContainerObservation(
                "degraded", None, False, None, 0, error_code="credentials_rejected"
            ),
            None,
        ):
            self.assertEqual(
                _pending_credential_verdict(pending, observation, 1.0), "discard"
            )
        self.assertEqual(_pending_credential_verdict(pending, waiting, 100.0), "discard")
        self.assertNotIn("s3cret", repr(pending))

    def test_sign_in_is_reported_without_a_stored_password(self):
        application = TunnelBoardApplication(self.config, operation_executor=self.executor)
        client = SimpleNamespace(
            name="customer-a", credential_ref=None,
            descriptor=SimpleNamespace(label="OpenVPN"),
        )
        settings = SimpleNamespace(clients=(client,))
        observations = {
            client.name: ContainerObservation(
                "auth_required", None, False, None, 0,
                challenge={"id": "pending-password", "method": "password"},
            )
        }

        current = application.observe_statuses(settings, observations)
        self.assertEqual(current["customer-a"].status, "auth_required")

    def test_interactive_method_is_reported_even_with_stored_credentials(self):
        application = TunnelBoardApplication(self.config, operation_executor=self.executor)
        client = SimpleNamespace(
            name="customer-a", credential_ref="customer-a",
            descriptor=SimpleNamespace(label="OpenVPN"),
        )
        settings = SimpleNamespace(clients=(client,))
        observations = {
            client.name: ContainerObservation(
                "auth_required", None, False, None, 0,
                challenge={"id": "pending-otp", "method": "otp"},
            )
        }

        # A one-time code is never answered from the vault.
        current = application.observe_statuses(settings, observations)
        self.assertEqual(current["customer-a"].status, "auth_required")

    def test_observers_publish_in_inspection_order(self):
        application = TunnelBoardApplication(self.config, operation_executor=self.executor)
        settings = SimpleNamespace(clients=())
        first_entered = threading.Event()
        release_first = threading.Event()
        second_entered = threading.Event()
        published = []

        def inspect(_settings):
            if threading.current_thread().name == "first-observer":
                first_entered.set()
                release_first.wait(2)
                return "first", {}
            second_entered.set()
            return "second", {}

        def publish(_settings, observations):
            published.append(threading.current_thread().name)
            return {}

        with patch.object(application.containers, "inspect_all_with_runtime", side_effect=inspect), patch.object(
            application, "observe_statuses", side_effect=publish
        ):
            first = threading.Thread(target=application._observe_connections, args=(settings,), name="first-observer")
            second = threading.Thread(target=application._observe_connections, args=(settings,), name="second-observer")
            first.start()
            self.assertTrue(first_entered.wait(1))
            second.start()
            try:
                self.assertFalse(second_entered.wait(0.05))
            finally:
                release_first.set()
                first.join(2)
                second.join(2)
        self.assertEqual(published, ["first-observer", "second-observer"])

    def test_the_unavailable_page_lease_follows_monitoring(self):
        class Client:
            def __init__(self):
                self.requests = []

            def request(self, action, **payload):
                self.requests.append((action, payload))
                return {"state": "listening", "parked": ["vpn-alpha"]}

        class Trust:
            def trusted_cached(self, _settings):
                return True

            def claim_new_browsers(self):
                return False

        configuration = empty_configuration()
        configuration["clients"] = [
            {"name": "alpha", "index": 1, "driver": "openvpn", "config": "alpha.ovpn", "routes": []}
        ]
        self.config.write_text(json.dumps(configuration), encoding="utf-8")
        client = Client()
        autostart = SimpleNamespace(
            enabled=lambda: False, reconcile=lambda: False, enable=lambda: None, disable=lambda: None
        )
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            preference_service=PreferenceService(self.root / "data/preferences.json", autostart),
            unavailable_page_client_factory=lambda _settings: client,
            unavailable_page_trust=Trust(),
            service_probe_scheduler=SimpleNamespace(start=lambda: None, stop=lambda: None),
        )
        stopped = ContainerObservation("stopped", None, False, None, 0, driver="openvpn", identity="missing")
        runtime = SimpleNamespace(ready=True)
        with patch.object(
            application.containers,
            "inspect_all_with_runtime",
            return_value=(runtime, {"alpha": stopped}),
        ):
            application.poll_connections()
            self.assertEqual(client.requests, [], "no lease before the background services start")
            application._background_services_started = True
            application.poll_connections()
            action, payload = client.requests[-1]
            self.assertEqual(action, "unavailable-lease")
            self.assertEqual(payload["lease"]["parked"], {"vpn-alpha": "stopped"})
            self.assertTrue(payload["lease"]["https"])

    def test_a_lease_failure_is_logged_once_per_cause(self):
        import contextlib
        import io

        # Without the installed service's trust, whose own thread logs here too.
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            host_tun_provider_factory=lambda _settings: None,
        )
        failures = ["service down", "service down", "service down", None, "refused", "refused"]

        class Publisher:
            last_error = None

            def publish(self, _settings, _document):
                Publisher.last_error = failures.pop(0)

        application.unavailable_page = Publisher()
        settings = SimpleNamespace(clients=())
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            for _ in range(6):
                application._publish_unavailable_page(
                    settings, SimpleNamespace(ready=True), {}, {}
                )
        lines = stream.getvalue().splitlines()
        self.assertEqual(
            lines,
            [
                "Unavailable-page lease was not published: service down",
                "Unavailable-page lease is published again",
                "Unavailable-page lease was not published: refused",
            ],
        )

    def test_installing_the_routing_service_trusts_the_page_certificate(self):
        class Trust:
            supported = True

            def __init__(self, trusted=False, refuse=False, ready=True, declined=False, fail=False):
                self.state = trusted
                self.refuse = refuse
                self.ready = ready
                self.declined_before = declined
                self._change_lock = threading.RLock()
                self.fail = fail
                self.installs = 0
                self.probes = 0

            def wait_until_available(self, _settings):
                return self.ready

            def declined(self, _settings):
                return self.declined_before

            def trusted(self, _settings, *, refresh=False):
                self.probes += 1
                return self.state

            def remember_decline(self, _settings, declined):
                self.declined_before = declined

            def ensure(self, settings, before=None):
                return UnavailablePageTrust.ensure(self, settings, before)

            def install(self, _settings):
                self.installs += 1
                if self.fail:
                    raise TunnelBoardError("the routing service did not create the certificate")
                if self.refuse:
                    self.declined_before = True
                    raise UnavailablePageTrustDeclined("the certificate was not trusted")
                self.state = True

        publisher = SimpleNamespace(resets=0)
        publisher.reset = lambda: setattr(publisher, "resets", publisher.resets + 1)
        autostart = SimpleNamespace(
            enabled=lambda: False, reconcile=lambda: False, enable=lambda: None, disable=lambda: None
        )
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            preference_service=PreferenceService(self.root / "data/preferences.json", autostart),
            host_tun_provider_factory=lambda _settings: None,
        )
        application.unavailable_page = publisher
        notices = []
        application.notification_sink = lambda *arguments: notices.append(arguments)
        updates = []
        update = lambda *arguments, **_details: updates.append(arguments[0])
        settings = SimpleNamespace()

        application.unavailable_trust = Trust()
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "installed",
        )
        self.assertEqual(application.unavailable_trust.installs, 1)
        self.assertEqual(updates, ["trusting_certificate"])
        self.assertEqual(publisher.resets, 1, "the next lease must announce HTTPS")
        self.assertEqual(notices, [], "trusting the certificate is not announced")

        application.unavailable_trust = Trust(trusted=True)
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "trusted",
        )
        self.assertEqual(application.unavailable_trust.installs, 0)
        self.assertEqual(notices, [])

        application.unavailable_trust = Trust(refuse=True)
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "declined",
            "a cancelled system prompt must not fail the service setup",
        )

        trust = Trust(refuse=True)
        application.unavailable_trust = trust
        application._trust_unavailable_page_after_service_install(settings, update)
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "declined",
        )
        self.assertEqual(trust.installs, 1, "a remembered decline must not prompt again")
        trust.refuse = False
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(
                settings, update, first_install=True
            ),
            "installed",
            "installing the service anew is how the operator changes that answer",
        )

        application.unavailable_trust = Trust(ready=False)
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "unavailable",
            "a service that never answered was not declined",
        )
        self.assertEqual(application.unavailable_trust.probes, 0)
        self.assertEqual(application.unavailable_trust.installs, 0)

        application.unavailable_trust = Trust(fail=True)
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "failed",
        )

        application.unavailable_trust = SimpleNamespace(supported=False)
        self.assertEqual(
            application._trust_unavailable_page_after_service_install(settings, update),
            "unsupported",
        )

    def test_a_routing_service_that_comes_up_gets_its_certificate_trusted(self):
        autostart = SimpleNamespace(
            enabled=lambda: False, reconcile=lambda: False, enable=lambda: None, disable=lambda: None
        )
        notices = []
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            preference_service=PreferenceService(self.root / "data/preferences.json", autostart),
            host_tun_provider_factory=lambda _settings: None,
            notification_sink=lambda *arguments: notices.append(arguments),
        )
        publisher = SimpleNamespace(last_error="service down", resets=0)
        publisher.publish = lambda _settings, _document: True
        publisher.reset = lambda: setattr(publisher, "resets", publisher.resets + 1)
        application.unavailable_page = publisher
        outcomes = ["installed", "trusted", UnavailablePageTrustDeclined("no"), OSError("x")]
        asked = []

        def ensure(_settings):
            outcome = outcomes[len(asked)]
            asked.append(outcome)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        new_browsers = []
        application.unavailable_trust = SimpleNamespace(
            supported=True,
            ensure=ensure,
            trusted_cached=lambda _s: False,
            claim_new_browsers=lambda: bool(new_browsers) and new_browsers.pop(),
        )
        settings = load_settings(self.config)

        def poll(error):
            publisher.last_error = error
            application._publish_unavailable_page(settings, None, {}, {})
            for thread in threading.enumerate():
                if thread.name == "tunnelboard-unavailable-trust-setup":
                    thread.join(timeout=5)

        with patch("sys.stderr", io.StringIO()):
            poll("service down")
            self.assertEqual(asked, [], "a service that is down has no certificate")
            poll(None)
            poll(None)
            self.assertEqual(asked, ["installed"], "asked once while the service stays up")
            self.assertEqual(publisher.resets, 1, "the next lease must announce HTTPS")
            poll("service down")
            poll(None)
            self.assertEqual(asked, ["installed", "trusted"])
            for _outcome in range(2):
                poll("service down")
                poll(None)
            self.assertEqual(len(asked), 4)
            outcomes.append("installed")
            new_browsers.append(True)
            poll(None)
            poll(None)
            self.assertEqual(asked[4:], ["installed"], "a new browser needs the certificate")
            self.assertEqual(notices, [], "the page needs no announcement")

    def test_tests_never_reach_the_installed_routing_service(self):
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            host_tun_provider_factory=lambda _settings: None,
        )
        self.assertIsNone(application.unavailable_page)
        self.assertIsNone(application.unavailable_trust)

    def test_starting_a_connection_needs_active_host_routing(self):
        settings = SimpleNamespace()
        state = "stopped"
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            host_tun_provider_factory=lambda _settings: SimpleNamespace(
                inspect=lambda: SimpleNamespace(state=state)
            ),
        )
        for state in ("stopped", "failed", "outdated"):
            with self.subTest(state=state), self.assertRaises(TunnelBoardError) as raised:
                application.require_host_routing(settings)
            self.assertEqual(
                raised.exception.operator_message.code, "error.host_routing_inactive"
            )
        for state in ("ready", "missing", "unsupported"):
            with self.subTest(state=state):
                application.require_host_routing(settings)

        # Routing that is starting with the application is not judged yet.
        state = "stopped"
        application._startup_routing_active = True
        application.require_host_routing(settings)

    def test_a_group_starts_only_with_active_host_routing(self):
        calls = []
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            host_tun_provider_factory=lambda _settings: SimpleNamespace(
                inspect=lambda: SimpleNamespace(state="stopped")
            ),
        )
        application.require_container_runtime = lambda _settings: None
        application.group_operations = SimpleNamespace(
            run=lambda _settings, _members, action, _update: calls.append(action) or {}
        )
        settings = SimpleNamespace(clients=(SimpleNamespace(name="customer-a", group="work"),))
        with patch("tunnelboard.application.load_settings", return_value=settings):
            for action in ("start", "restart"):
                with self.subTest(action=action), self.assertRaises(TunnelBoardError):
                    application.group_lifecycle("work", action)
            application.group_lifecycle("work", "stop")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and self.executor.active():
                time.sleep(0.01)
        self.assertEqual(calls, ["stop"])

    def test_tray_activity_tracks_operations_and_pauses_for_sign_in(self):
        activity = []
        challenged = threading.Event()
        release = threading.Event()
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            activity_sink=activity.append,
        )

        def work(update):
            update(
                "waiting_for_sign_in",
                "operation.connection.authenticating",
                challenge={"id": "challenge-a"},
            )
            challenged.set()
            release.wait(timeout=1)
            return {}

        application._submit_operation(
            "restart",
            work,
            tray_activity=True,
        )

        self.assertTrue(challenged.wait(timeout=1))
        self.assertEqual(activity, [True, False])
        release.set()
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline and self.executor.active():
            time.sleep(0.01)
        self.assertEqual(activity, [True, False])

    def test_facade_owns_transport_neutral_system_and_prerequisite_operations(self):
        calls = []

        def checker(config_path, **options):
            calls.append((config_path, options))
            return PrerequisiteReport(
                "Darwin",
                "arm64",
                (CheckResult("platform", "ready", True, "Supported"),),
            )

        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            prerequisite_checker=checker,
        )

        self.assertEqual(
            application.system_info(transport="pywebview")["transport"],
            "pywebview",
        )
        self.assertEqual(
            application.system_info(transport="pywebview")["application_version"],
            "dev",
        )
        self.assertEqual(
            application.system_info(transport="pywebview")["build_channel"],
            "development",
        )
        self.assertIsNone(
            application.system_info(transport="pywebview")["source_commit"]
        )
        self.assertIsNone(
            application.system_info(transport="pywebview")["build_target"]
        )
        self.assertEqual(
            application.system_info(transport="http")["window_controls"],
            {"enabled": False, "platform": None},
        )
        self.assertTrue(application.prerequisites()["ready"])
        self.assertEqual(calls, [(self.config, {})])

    def test_bundled_facade_uses_the_embedded_release_version(self):
        (self.root / "build-info.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "version": "1.2.3",
                    "channel": "release",
                    "source_commit": "0123456789abcdef0123456789abcdef01234567",
                    "target": "linux-x86_64",
                }
            ),
            encoding="utf-8",
        )
        application = TunnelBoardApplication(
            self.config,
            paths=ApplicationPaths(
                RuntimeEnvironment.BUNDLED,
                self.root,
                self.root,
            ),
            operation_executor=self.executor,
        )

        info = application.system_info(transport="pywebview")
        self.assertEqual(info["application_version"], "1.2.3")
        self.assertEqual(info["build_channel"], "release")
        self.assertEqual(info["source_commit"], "01234567")
        self.assertEqual(info["build_target"], "linux-x86_64")
        self.assertEqual(info["package_format"], "portable")

    def test_bundled_facade_applies_current_release_image_ids_to_inspection(self):
        expected = "sha256:" + "b" * 64
        paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, self.root, self.root)

        with patch(
            "tunnelboard.embedded_images.parse_catalogue",
            return_value={"openvpn": SimpleNamespace(image_id=expected, accepted_image_ids=(expected,))},
        ):
            application = TunnelBoardApplication(
                self.config,
                paths=paths,
                operation_executor=self.executor,
            )

        self.assertEqual(application.containers.release_image_ids, {"openvpn": (expected,)})
        self.assertEqual(application.tunnels.release_image_ids, {"openvpn": (expected,)})

    def test_bundled_facade_reports_verified_native_package_format(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        (self.root / "build-info.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "version": "1.2.3",
                    "channel": "release",
                    "source_commit": commit,
                    "target": "linux-x86_64",
                }
            ),
            encoding="utf-8",
        )
        executable = self.root / "TunnelBoard"
        executable.write_bytes(b"application")
        (self.root / "native-package.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "format": "deb",
                    "version": "1.2.3",
                    "source_commit": commit,
                    "target": "linux-x86_64",
                }
            ),
            encoding="utf-8",
        )
        application = TunnelBoardApplication(
            self.config,
            paths=ApplicationPaths(RuntimeEnvironment.BUNDLED, self.root, self.root),
            operation_executor=self.executor,
        )

        with patch.object(sys, "executable", str(executable)):
            info = application.system_info(transport="pywebview")

        self.assertEqual(info["package_format"], "deb")

    def test_facade_exposes_transport_neutral_application_preferences(self):
        class Preferences:
            def __init__(self):
                self.value = ApplicationPreferences()
                self.reconciled = 0

            def read(self):
                return self.value

            def reconcile_autostart(self):
                self.reconciled += 1
                return True

            def update(self, *, show_in_tray, start_at_login, locale):
                self.value = ApplicationPreferences(show_in_tray, start_at_login, locale)
                return self.value

        preferences = Preferences()
        preference_updates = []
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            preference_service=preferences,
            preference_sink=preference_updates.append,
        )

        self.assertEqual(
            application.application_preferences(),
            {"show_in_tray": True, "start_at_login": False, "locale": "system"},
        )
        self.assertTrue(application.reconcile_autostart_at_startup())
        self.assertEqual(preferences.reconciled, 1)
        self.assertEqual(
            application.update_application_preferences(
                show_in_tray=False,
                start_at_login=True,
                locale="pt-BR",
            ),
            {"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"},
        )
        self.assertEqual(
            preference_updates,
            [{"show_in_tray": False, "start_at_login": True, "locale": "pt-BR"}],
        )

    def test_a_sign_in_countdown_does_not_publish_a_status_change(self):
        application = TunnelBoardApplication(self.config, operation_executor=self.executor)
        client = SimpleNamespace(name="customer-a", credential_ref=None)
        settings = SimpleNamespace(clients=(client,))

        def observed(expires_in, challenge_id="c" * 22):
            return ContainerObservation(
                "auth_required", None, False, None, 0, driver="fortinet",
                driver_state="auth_required",
                challenge={"id": challenge_id, "method": "saml", "expires_in": expires_in},
                container_running=True,
            )

        application._observe_statuses(settings, {"customer-a": observed(300)})
        revision = application._status_revision
        application._observe_statuses(settings, {"customer-a": observed(299)})
        self.assertEqual(application._status_revision, revision)
        application._observe_statuses(settings, {"customer-a": observed(298, "d" * 22)})
        self.assertEqual(application._status_revision, revision + 1)

    def test_status_revisions_wake_transport_waiters_without_busy_polling(self):
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
        )

        # The first request of a page is answered at once with its baseline.
        started = time.monotonic()
        self.assertEqual(application.wait_for_status_change(0, timeout=5), {"revision": 1})
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(
            application.wait_for_status_change(1, timeout=0.001),
            {"revision": 1},
        )
        application._publish_status_change()
        self.assertEqual(
            application.wait_for_status_change(1, timeout=0.001),
            {"revision": 2},
        )
        # A revision from an earlier process answers at once rather than timing out.
        started = time.monotonic()
        self.assertEqual(application.wait_for_status_change(57, timeout=5), {"revision": 2})
        self.assertLess(time.monotonic() - started, 1)

    def test_startup_clears_routes_only_when_no_container_is_running(self):
        class Containers:
            running = False

            def is_running(self, _settings, _client):
                return self.running

        class Provider:
            def __init__(self):
                self.state = "ready"
                self.calls = []

            def inspect(self):
                return SimpleNamespace(state=self.state)

            def deactivate(self):
                self.calls.append("deactivate")

            def activate(self):
                self.calls.append("activate")

        containers = Containers()
        provider = Provider()
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=containers,
            host_tun_provider_factory=lambda _settings: provider,
        )
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="customer-a"),),
            install_path=self.config,
        )

        with patch("tunnelboard.application.load_settings", return_value=settings):
            self.assertTrue(application.reconcile_host_routing_at_startup())
            self.assertEqual(provider.calls, ["deactivate", "activate"])

            provider.calls.clear()
            containers.running = True
            self.assertFalse(application.reconcile_host_routing_at_startup())
            self.assertEqual(provider.calls, [])

            provider.state = "stopped"
            self.assertTrue(application.reconcile_host_routing_at_startup())
            self.assertEqual(provider.calls, ["activate"])

            # A runtime that cannot say whether a container runs changes nothing.
            from tunnelboard.containers import ContainerInspectionError

            provider.calls.clear()
            provider.state = "ready"
            containers.running = False
            original = Containers.is_running
            Containers.is_running = lambda _self, _settings, _client: (_ for _ in ()).throw(
                ContainerInspectionError("daemon busy")
            )
            self.assertFalse(application.reconcile_host_routing_at_startup())
            self.assertEqual(provider.calls, [])
            Containers.is_running = original

            provider.calls.clear()
            provider.state = "ready"
            containers.running = False
            settings.install_path = self.root / "missing-config.json"
            self.assertFalse(application.reconcile_host_routing_at_startup())
            self.assertEqual(provider.calls, [])

    def startup_application(self, provider, is_running):
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=SimpleNamespace(is_running=is_running),
            host_tun_provider_factory=lambda _settings: provider,
        )
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="customer-a"),),
            install_path=self.config,
        )
        loader = patch("tunnelboard.application.load_settings", return_value=settings)
        loader.start()
        self.addCleanup(loader.stop)
        return application

    def test_startup_starts_stopped_routing_without_the_container_runtime(self):
        calls = []
        provider = SimpleNamespace(
            inspect=lambda: SimpleNamespace(
                state="stopped", details={"sing_box_state": "stopped"}
            ),
            activate=lambda: calls.append("activate"),
            deactivate=lambda: calls.append("deactivate"),
        )
        application = self.startup_application(
            provider, lambda *_args: self.fail("no container runtime is needed")
        )
        revision = application._status_revision

        self.assertTrue(application.reconcile_host_routing_at_startup())

        self.assertEqual(calls, ["activate"])
        # A dashboard that loaded during the activation refreshes at once.
        self.assertGreater(application._status_revision, revision)
        self.assertEqual(application._operation_claims, {})

    def test_startup_waits_for_an_installed_service_that_does_not_answer_yet(self):
        calls = []
        inspections = [
            SimpleNamespace(state="failed", details={}),
            SimpleNamespace(state="failed", details={}),
        ]
        ready = SimpleNamespace(state="stopped", details={"sing_box_state": "stopped"})
        provider = SimpleNamespace(
            inspect=lambda: inspections.pop(0) if inspections else ready,
            activate=lambda: calls.append("activate"),
        )
        application = self.startup_application(provider, lambda *_args: False)

        with patch("tunnelboard.application.STARTUP_SERVICE_POLL_SECONDS", 0):
            self.assertTrue(application.reconcile_host_routing_at_startup())
        self.assertEqual(calls, ["activate"])

        # A service that answered and reports a failure is not waited for.
        provider.inspect = lambda: SimpleNamespace(
            state="failed", details={"service_version": "1.0.0"}
        )
        started = time.monotonic()
        self.assertFalse(application.reconcile_host_routing_at_startup())
        self.assertLess(time.monotonic() - started, 5)

    def test_startup_leaves_routing_to_an_operator_action_in_progress(self):
        provider = SimpleNamespace(
            inspect=lambda: SimpleNamespace(state="stopped", details={}),
            activate=lambda: self.fail("the operator's action owns routing"),
            deactivate=lambda: self.fail("the operator's action owns routing"),
        )
        application = self.startup_application(provider, lambda *_args: False)
        application._claim_operation("routing", True)
        self.assertFalse(application.reconcile_host_routing_at_startup())

        # A connection being started counts as running: its routes stay.
        application._release_operation("routing", True)
        provider.inspect = lambda: SimpleNamespace(state="ready", details={})
        application._operations_running = 1
        self.assertFalse(application.reconcile_host_routing_at_startup())

    def test_an_operation_waits_until_startup_routing_finished(self):
        activating = threading.Event()
        release = threading.Event()
        events = []

        def activate():
            activating.set()
            release.wait(5)
            events.append("activated")

        provider = SimpleNamespace(
            inspect=lambda: SimpleNamespace(
                state="stopped", details={"sing_box_state": "stopped"}
            ),
            activate=activate,
        )
        application = self.startup_application(provider, lambda *_args: False)
        submitted = []
        application.executor = SimpleNamespace(
            submit=lambda _kind, work: submitted.append(work)
        )
        application._submit_operation("start", lambda _update: events.append("started"))

        startup = threading.Thread(target=application.reconcile_host_routing_at_startup)
        startup.start()
        self.assertTrue(activating.wait(5))
        operation = threading.Thread(target=submitted[0], args=(lambda *_args: None,))
        operation.start()
        operation.join(0.05)
        self.assertEqual(events, [])
        release.set()
        startup.join(5)
        operation.join(5)
        self.assertEqual(events, ["activated", "started"])

    def test_startup_does_not_install_or_repair_an_unavailable_provider(self):
        provider = SimpleNamespace(
            inspect=lambda: SimpleNamespace(state="missing"),
            activate=lambda: self.fail("startup must not activate a missing provider"),
            deactivate=lambda: self.fail("startup must not alter a missing provider"),
        )
        containers = SimpleNamespace(
            is_running=lambda *_args: self.fail(
                "startup must not inspect containers for an unavailable provider"
            )
        )
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=containers,
            host_tun_provider_factory=lambda _settings: provider,
        )

        self.assertFalse(application.reconcile_host_routing_at_startup())

    def test_uninstalling_the_routing_service_untrusts_the_page_authority_first(self):
        events = []

        class Trust:
            supported = True

            def remove(self, _settings):
                events.append("untrust")

        class Provider:
            def uninstall(self):
                events.append("uninstall")

        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            host_tun_provider_factory=lambda _settings: Provider(),
        )
        application.unavailable_trust = Trust()
        operation = application.uninstall_routing_service()["operation"]
        for _ in range(200):
            current = application.operation(operation["id"])
            if current["status"] in {"succeeded", "failed"}:
                break
            time.sleep(0.01)
        self.assertEqual(current["status"], "succeeded")
        self.assertEqual(events, ["untrust", "uninstall"])
        self.assertEqual(current["result"]["unavailable_page_certificate"], "removed")

    def test_uninstall_preparation_cleans_runtime_service_and_autostart(self):
        class Preferences:
            def __init__(self):
                self.updated = None

            def read(self):
                return ApplicationPreferences(True, True, "pt-BR")

            def update(self, **values):
                self.updated = values
                return ApplicationPreferences(
                    values["show_in_tray"], values["start_at_login"], values["locale"]
                )

        class Provider:
            def __init__(self):
                self.uninstalled = 0

            def uninstall(self):
                self.uninstalled += 1

        preferences = Preferences()
        provider = Provider()
        paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, self.root, self.root)
        marker = self.root / "data/runtime/routing-service/installation.json"
        marker.parent.mkdir(parents=True)
        marker.write_text("{}", encoding="utf-8")
        application = TunnelBoardApplication(
            self.config,
            paths=paths,
            operation_executor=self.executor,
            preference_service=preferences,
            host_tun_provider_factory=lambda _settings: provider,
        )

        with (
            patch.object(
                application,
                "_submit_operation",
                return_value=SimpleNamespace(to_dict=lambda: {"id": "prepare-1"}),
            ) as submit,
            patch(
                "tunnelboard.uninstall_cleanup.cleanup_managed_runtime",
                return_value=SimpleNamespace(
                    to_dict=lambda: {
                        "containers_removed": ["tunnelboard-alpha"],
                        "images_removed": ["tunnelboard/openvpn:1"],
                        "foreign_resources_preserved": [],
                    }
                ),
            ),
        ):
            response = application.prepare_uninstall()
            result = submit.call_args.args[1](lambda *_args: None)

        self.assertEqual(response["operation"]["id"], "prepare-1")
        self.assertEqual(
            preferences.updated,
            {"show_in_tray": True, "start_at_login": False, "locale": "pt-BR"},
        )
        self.assertEqual(provider.uninstalled, 1)
        self.assertTrue(result["user_data_preserved"])
        self.assertTrue(result["routing_service_removed"])

        for failure in (
            subprocess.TimeoutExpired(["security"], 120),
            ValueError("not a certificate"),
        ):
            with self.subTest(failure=type(failure).__name__):
                def refuse(_settings, failure=failure):
                    raise failure

                application.unavailable_trust = SimpleNamespace(supported=True, remove=refuse)
                with (
                    patch.object(
                        application,
                        "_submit_operation",
                        return_value=SimpleNamespace(to_dict=lambda: {"id": "prepare-2"}),
                    ) as submit,
                    patch(
                        "tunnelboard.uninstall_cleanup.cleanup_managed_runtime",
                        return_value=SimpleNamespace(to_dict=lambda: {}),
                    ),
                ):
                    application.prepare_uninstall()
                    result = submit.call_args.args[1](lambda *_args: None)
                self.assertTrue(result["routing_service_removed"])

    def test_startup_waits_silently_for_an_unavailable_container_runtime(self):
        provider = SimpleNamespace(
            inspect=lambda: SimpleNamespace(state="ready"),
            activate=lambda: self.fail("startup must not activate without a runtime"),
            deactivate=lambda: self.fail("startup must not alter routes without a runtime"),
        )

        def unavailable(*_args):
            raise RuntimeUnavailableError(
                (RuntimeFailure("docker", "stopped", "daemon starting", "orbstack"),)
            )

        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
            container_service=SimpleNamespace(is_running=unavailable),
            host_tun_provider_factory=lambda _settings: provider,
        )
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="customer-a"),),
            install_path=self.config,
        )

        with patch("tunnelboard.application.load_settings", return_value=settings):
            self.assertFalse(application.reconcile_host_routing_at_startup())

    def test_fastapi_adapter_keeps_the_injected_facade(self):
        application = TunnelBoardApplication(
            self.config,
            operation_executor=self.executor,
        )

        api = create_app(application=application, static_directory=None)

        self.assertIs(api.state.application, application)

    def test_importing_the_facade_does_not_import_http_frameworks(self):
        command = [
            sys.executable,
            "-c",
            (
                "import sys; import tunnelboard.application; "
                "assert 'fastapi' not in sys.modules; "
                "assert 'uvicorn' not in sys.modules"
            ),
        ]

        repository_root = Path(__file__).resolve().parents[1]
        result = subprocess.run(command, cwd=repository_root, check=False)

        self.assertEqual(result.returncode, 0)
