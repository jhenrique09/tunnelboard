# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from tunnelboard.errors import TunnelBoardError
from tunnelboard.routing_service import RoutingServiceRequestError
from tunnelboard.unavailable_page import (
    LEASE_RETRY_SECONDS,
    LEASE_TTL_SECONDS,
    PARK_AFTER_UNHEALTHY_OBSERVATIONS,
    REASONS,
    RENEW_INTERVAL_SECONDS,
    UNAVAILABLE_RETRY_SECONDS,
    ParkingTracker,
    UnavailablePagePublisher,
    UnavailablePageTrust,
    UnavailablePageTrustDeclined,
    lease_document,
    parked_reason,
)


# A self-signed authority with the routing service's subject, generated for these
# tests only; its key was discarded.
CERTIFICATE = """-----BEGIN CERTIFICATE-----
MIIB9jCCAZygAwIBAgIUeM970mdWJZFQsQw7yFoWFBovNoUwCgYIKoZIzj0EAwIw
ZzErMCkGA1UEAwwiVHVubmVsQm9hcmQgTG9jYWwgVW5hdmFpbGFibGUgUGFnZTEU
MBIGA1UECgwLVHVubmVsQm9hcmQxIjAgBgNVBAsMGUluc3RhbGxhdGlvbiAwYTFi
MmMzZDRlNWYwHhcNMjYxMjIwMTY1MTUwWhcNMzYxMjE3MTY1MTUwWjBnMSswKQYD
VQQDDCJUdW5uZWxCb2FyZCBMb2NhbCBVbmF2YWlsYWJsZSBQYWdlMRQwEgYDVQQK
DAtUdW5uZWxCb2FyZDEiMCAGA1UECwwZSW5zdGFsbGF0aW9uIDBhMWIyYzNkNGU1
ZjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCsbl9Nhl3n3dqVo+Cg7x1Xgl1O9
2hQgox+ZQtBNjmL9jikwsjGZta4HqRLuLVwgdidfYM2pDvxh/ynCwyq0an+jJjAk
MBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMC
A0gAMEUCIQCab6hvQo7W2JGKSYs/O389kRL1+YwJ+IsjkdO5+6oetwIgYMb9U6HF
im6m7sWMPkyS/mgZ04kn294l81vBMS/gLbs=
-----END CERTIFICATE-----
"""
# The same subject, but not a certificate authority.
LEAF_CERTIFICATE = """-----BEGIN CERTIFICATE-----
MIIBmTCCAT6gAwIBAgIULmESZQ+i5ma6UvC7Y8C8+XrmaR4wCgYIKoZIzj0EAwIw
QzErMCkGA1UEAwwiVHVubmVsQm9hcmQgTG9jYWwgVW5hdmFpbGFibGUgUGFnZTEU
MBIGA1UECgwLVHVubmVsQm9hcmQwHhcNMjYxMjIwMTY1MTQ2WhcNMzYxMjE3MTY1
MTQ2WjBDMSswKQYDVQQDDCJUdW5uZWxCb2FyZCBMb2NhbCBVbmF2YWlsYWJsZSBQ
YWdlMRQwEgYDVQQKDAtUdW5uZWxCb2FyZDBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABMrXqC45gfLhO7RdS9sqxB3pXTUzeJzG9arsncFM805z2TM/VXVVECfiKwqs
YOIsn+XQSkEzQo9qpLr5/LS5jZWjEDAOMAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0E
AwIDSQAwRgIhAMCy+z9/hA1xHVk1pJs44kZMXcHEQBfutu4bZzBrjJtmAiEAlsL4
oevLAN/dF2wm/aaypt0goLJblIWl744Gqy7egS4=
-----END CERTIFICATE-----
"""


def observation(**values):
    defaults = {
        "status": "connected",
        "killswitch_active": True,
        "socks_reachable": True,
        "identity": "ours",
        "container_running": True,
        "challenge": None,
        "driver_message_code": None,
        "driver_state": "connected",
        "inspection_failed": False,
    }
    defaults.update(values)
    return SimpleNamespace(**defaults)


class ParkedReasonTestCase(unittest.TestCase):
    def test_a_healthy_connection_is_never_parked(self):
        self.assertIsNone(parked_reason("connected", observation(), True))

    def test_a_working_tunnel_on_an_older_image_is_not_parked(self):
        older = observation(status="untrusted", identity="foreign_image", killswitch_active=None)
        self.assertIsNone(parked_reason("untrusted", older, True))

    def test_every_unhealthy_state_has_a_closed_reason(self):
        cases = [
            ("stopped", observation(status="stopped", container_running=False, identity="missing"), True, "stopped"),
            ("connecting", observation(status="connecting", killswitch_active=None), True, "starting"),
            ("connected", observation(socks_reachable=False), True, "starting"),
            ("auth_required", observation(status="auth_required", challenge={"method": "password"}), True, "credentials_required"),
            ("auth_required", observation(status="auth_required", challenge={"method": "otp"}), True, "code_required"),
            ("auth_required", observation(status="auth_required", challenge={"method": "saml"}), True, "browser_sign_in_required"),
            ("auth_required", observation(status="auth_required", challenge={"method": "oidc"}), True, "browser_sign_in_required"),
            ("auth_required", observation(status="auth_required", challenge={"method": "device"}), True, "device_authorization_required"),
            ("auth_required", observation(status="auth_required", challenge={"method": "certificate"}), True, "certificate_confirmation_required"),
            ("auth_required", observation(status="auth_required"), True, "sign_in_required"),
            ("degraded", observation(status="degraded", driver_message_code="driver.state.reconnecting"), True, "reconnecting"),
            ("degraded", observation(status="degraded"), True, "failed"),
            ("failed", observation(status="failed"), True, "failed"),
            ("untrusted", observation(identity="foreign_image", socks_reachable=False), True, "update_required"),
            ("untrusted", observation(identity="foreign_image", container_running=False, socks_reachable=False), True, "update_required"),
            ("unknown", observation(status="unknown", identity="foreign_project"), True, "failed"),
            ("connected", observation(), False, "runtime_unavailable"),
        ]
        for status, observed, runtime_ready, expected in cases:
            with self.subTest(status=status, expected=expected):
                reason = parked_reason(status, observed, runtime_ready)
                self.assertEqual(reason, expected)
                self.assertIn(reason, REASONS)


class LeaseDocumentTestCase(unittest.TestCase):
    def setUp(self):
        self.clients = [
            SimpleNamespace(name="customer-a", tag="vpn-customer-a"),
            SimpleNamespace(name="customer-b", tag="vpn-customer-b"),
        ]
        self.statuses = {
            "customer-a": SimpleNamespace(status="stopped"),
            "customer-b": SimpleNamespace(status="connected"),
        }
        self.observations = {
            "customer-a": observation(status="stopped", container_running=False),
            "customer-b": observation(),
        }

    def test_only_unhealthy_connections_are_parked(self):
        document = lease_document(
            self.clients, self.statuses, self.observations,
            runtime_ready=True, locale="pt-BR", https=True, enabled=True,
        )
        self.assertEqual(
            document,
            {
                "ttl_seconds": LEASE_TTL_SECONDS,
                "locale": "pt-BR",
                "https": True,
                "parked": {"vpn-customer-a": "stopped"},
            },
        )

    def test_turning_the_page_off_parks_nothing(self):
        document = lease_document(
            self.clients, self.statuses, self.observations,
            runtime_ready=True, locale="xx", https=True, enabled=False,
        )
        self.assertEqual(document["parked"], {})
        self.assertFalse(document["https"])
        self.assertEqual(document["locale"], "en")


class ParkingTrackerTestCase(unittest.TestCase):
    def setUp(self):
        self.clients = [SimpleNamespace(name="customer-a", tag="vpn-customer-a")]
        self.tracker = ParkingTracker()

    def observe(self, status, observed, runtime_ready=True):
        return self.tracker.reasons(
            self.clients,
            {"customer-a": SimpleNamespace(status=status)},
            {"customer-a": observed},
            runtime_ready=runtime_ready,
        )

    def test_a_connection_down_at_the_first_observation_is_parked_at_once(self):
        stopped = observation(status="stopped", container_running=False, identity="missing")
        self.assertEqual(self.observe("stopped", stopped), {"vpn-customer-a": "stopped"})

    def test_a_healthy_connection_is_parked_only_after_consecutive_failures(self):
        self.assertEqual(self.observe("connected", observation()), {})
        stopped = observation(status="stopped", container_running=False, identity="missing")
        for _poll in range(PARK_AFTER_UNHEALTHY_OBSERVATIONS - 1):
            self.assertEqual(self.observe("stopped", stopped), {})
        self.assertEqual(self.observe("stopped", stopped), {"vpn-customer-a": "stopped"})
        # Unparked at once.
        self.assertEqual(self.observe("connected", observation()), {})

    def test_one_runtime_hiccup_never_parks_a_healthy_connection(self):
        self.assertEqual(self.observe("connected", observation()), {})
        self.assertEqual(self.observe("connected", observation(), runtime_ready=False), {})
        self.assertEqual(self.observe("connected", observation()), {})
        self.assertEqual(self.observe("connected", observation(), runtime_ready=False), {})

    def test_an_inconclusive_observation_keeps_the_previous_decision(self):
        self.assertEqual(self.observe("connected", observation()), {})
        unanswered = observation(killswitch_active=None, driver_state=None)
        failed_batch = observation(status="unknown", identity="unknown", inspection_failed=True)
        for _poll in range(PARK_AFTER_UNHEALTHY_OBSERVATIONS + 2):
            self.assertEqual(self.observe("connected", unanswered), {})
            self.assertEqual(self.observe("unknown", failed_batch), {})
        stopped = observation(status="stopped", container_running=False, identity="missing")
        for _poll in range(PARK_AFTER_UNHEALTHY_OBSERVATIONS):
            parked = self.observe("stopped", stopped)
        self.assertEqual(parked, {"vpn-customer-a": "stopped"})
        self.assertEqual(self.observe("unknown", failed_batch), {"vpn-customer-a": "stopped"})

    def test_a_disabled_page_resets_the_tracker(self):
        stopped = observation(status="stopped", container_running=False, identity="missing")
        self.observe("stopped", stopped)
        document = lease_document(
            self.clients, {"customer-a": SimpleNamespace(status="stopped")},
            {"customer-a": stopped}, runtime_ready=True, locale="en", https=False,
            enabled=False, tracker=self.tracker,
        )
        self.assertEqual(document["parked"], {})
        self.assertEqual(self.observe("connected", observation()), {})


class FakeClient:
    def __init__(self):
        self.requests = []
        self.error = None
        self.responses = {}

    def request(self, action, **payload):
        self.requests.append((action, payload))
        if self.error is not None:
            raise self.error
        response = self.responses.get((action, payload.get("operation")))
        return response if response is not None else {"state": "listening", "parked": []}


class Clock:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        return self.value


class PublisherTestCase(unittest.TestCase):
    def setUp(self):
        self.client = FakeClient()
        self.clock = Clock()
        self.publisher = UnavailablePagePublisher(lambda _settings: self.client, clock=self.clock)
        self.parked = {"ttl_seconds": 30, "locale": "en", "https": False, "parked": {"vpn-customer-a": "stopped"}}
        self.empty = {**self.parked, "parked": {}}

    def test_changes_are_sent_at_once_and_a_lease_is_renewed_before_it_lapses(self):
        self.assertTrue(self.publisher.publish(None, self.parked))
        self.assertFalse(self.publisher.publish(None, self.parked))
        self.clock.value += RENEW_INTERVAL_SECONDS
        self.assertTrue(self.publisher.publish(None, self.parked))
        self.assertLess(RENEW_INTERVAL_SECONDS * 2, LEASE_TTL_SECONDS)
        self.assertTrue(self.publisher.publish(None, self.empty))
        self.assertEqual(
            [payload["lease"] for _action, payload in self.client.requests],
            [self.parked, self.parked, self.empty],
        )

    def test_an_empty_lease_known_to_the_service_is_left_to_lapse(self):
        self.assertTrue(self.publisher.publish(None, self.empty))
        self.clock.value += RENEW_INTERVAL_SECONDS * 3
        self.assertFalse(self.publisher.publish(None, self.empty))

    def test_a_missing_or_older_service_is_retried_later(self):
        self.client.error = RoutingServiceRequestError("unsupported_action", "the routing service does not support this action")
        self.assertFalse(self.publisher.publish(None, self.parked))
        self.client.error = None
        self.assertFalse(self.publisher.publish(None, self.parked))
        self.clock.value += UNAVAILABLE_RETRY_SECONDS
        self.assertTrue(self.publisher.publish(None, self.parked))
        self.assertEqual(len(self.client.requests), 2)


    def test_a_failed_renewal_of_a_parking_lease_is_retried_before_it_lapses(self):
        self.assertTrue(self.publisher.publish(None, self.parked))
        self.clock.value += RENEW_INTERVAL_SECONDS
        self.client.error = TunnelBoardError("the routing service is not available")
        self.assertFalse(self.publisher.publish(None, self.parked))
        self.client.error = None
        self.clock.value += LEASE_RETRY_SECONDS
        self.assertTrue(self.publisher.publish(None, self.parked))
        self.assertGreaterEqual(
            LEASE_TTL_SECONDS, RENEW_INTERVAL_SECONDS + 2 * LEASE_RETRY_SECONDS
        )

    def test_the_lease_request_has_a_longer_timeout_than_the_page_client(self):
        from tunnelboard.routing_service import RoutingServiceClient

        client = RoutingServiceClient(
            SimpleNamespace(), system="Darwin", timeout=2.0
        )
        self.assertGreaterEqual(client._timeout("unavailable-lease"), 10.0)
        self.assertEqual(client._timeout("unavailable-status"), 2.0)

class RecordingRunner:
    def __init__(self, returncodes=None):
        self.calls = []
        self.returncodes = returncodes or {}
        self.files = {}

    def __call__(self, arguments, **_options):
        self.calls.append(list(arguments))
        for value in arguments:
            if str(value).endswith(".pem") and Path(value).exists():
                self.files[Path(value).name] = Path(value).read_text(encoding="ascii")
        verb = arguments[1]
        stdout = '    "/Users/operator/Library/Keychains/login.keychain-db"\n' if verb == "login-keychain" else ""
        return subprocess.CompletedProcess(arguments, self.returncodes.get(verb, 0), stdout, "")


class TrustTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.client = FakeClient()
        self.client.responses = {
            ("unavailable-certificate", "read"): {"certificate": CERTIFICATE},
            ("unavailable-certificate", "create"): {"certificate": CERTIFICATE},
            ("unavailable-certificate", "remove"): {"certificate": None},
            ("unavailable-certificate", "probe"): {
                "certificate": CERTIFICATE,
                "probe": CERTIFICATE,
                "probe_name": "trust-check.tunnelboard.invalid",
            },
        }
        self.clock = Clock()
        self.settings_root = tempfile.TemporaryDirectory()
        self.settings = SimpleNamespace(
            source=Path(self.settings_root.name) / "clients.json"
        )

    def tearDown(self):
        self.temporary.cleanup()
        self.settings_root.cleanup()

    def trust(self, runner, system="Darwin"):
        return UnavailablePageTrust(
            lambda _settings: self.client,
            system=system,
            runner=runner,
            clock=self.clock,
            temporary_root=Path(self.temporary.name),
        )

    def test_trust_is_verified_by_the_operating_system_and_cached(self):
        runner = RecordingRunner()
        trust = self.trust(runner)
        self.assertTrue(trust.trusted(self.settings))
        self.assertTrue(trust.trusted(self.settings))
        verify = [call for call in runner.calls if call[1] == "verify-cert"]
        self.assertEqual(len(verify), 1)
        self.assertEqual(verify[0][-6:], ["-p", "ssl", "-n", "trust-check.tunnelboard.invalid", "-L", "-q"])
        self.assertNotIn("-r", verify[0], "verification must never supply its own anchor")
        self.assertEqual(list(Path(self.temporary.name).iterdir()), [], "temporary files must be removed")

    def test_monitoring_reads_trust_without_waiting_for_the_verification(self):
        release = threading.Event()
        verified = threading.Event()
        inner = RecordingRunner()

        def runner(arguments, **options):
            if arguments[1] == "verify-cert":
                release.wait(5)
                verified.set()
            return inner(arguments, **options)

        trust = self.trust(runner)
        started = time.monotonic()
        self.assertFalse(trust.trusted_cached(self.settings))
        self.assertFalse(trust.trusted_cached(self.settings))
        self.assertLess(time.monotonic() - started, 1)
        # A reader of the cached answer is not blocked by the running check.
        with trust._lock:
            pass
        release.set()
        self.assertTrue(verified.wait(5))
        for _ in range(100):
            if trust.trusted_cached(self.settings):
                break
            time.sleep(0.01)
        self.assertTrue(trust.trusted_cached(self.settings))
        verify = [call for call in inner.calls if call[1] == "verify-cert"]
        self.assertEqual(len(verify), 1, "one refresh at a time")

    def test_an_outdated_service_is_reported_as_outdated(self):
        trust = self.trust(RecordingRunner())
        self.client.error = RoutingServiceRequestError(
            "unsupported_action", "the routing service does not support this action"
        )
        outdated = trust.status(self.settings)
        self.assertFalse(outdated["available"])
        self.assertEqual(outdated["reason"], "service_outdated")
        self.assertTrue(outdated["service_outdated"])
        self.client.error = TunnelBoardError("the routing service is not available")
        missing = trust.status(self.settings)
        self.assertFalse(missing["available"])
        self.assertEqual(missing["reason"], "service_unavailable")
        self.assertFalse(missing["service_outdated"])

    def test_an_untrusted_authority_is_reported(self):
        trust = self.trust(RecordingRunner({"verify-cert": 1}))
        self.assertEqual(trust.status(self.settings), {"supported": True, "available": True, "store": "system", "installed": True, "trusted": False})

    def test_install_trusts_for_ssl_in_the_login_keychain_only(self):
        runner = RecordingRunner()
        status = self.trust(runner).install(self.settings)
        add = next(call for call in runner.calls if call[1] == "add-trusted-cert")
        self.assertEqual(
            add[:8],
            ["/usr/bin/security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", "/Users/operator/Library/Keychains/login.keychain-db"],
        )
        self.assertNotIn("-d", add, "the admin trust domain is never used")
        self.assertEqual(runner.files["authority.pem"], CERTIFICATE)
        self.assertTrue(status["trusted"])

    def test_only_the_services_own_authority_can_reach_the_trust_store(self):
        from tunnelboard.unavailable_page import validate_authority_certificate

        self.assertTrue(validate_authority_certificate(CERTIFICATE))
        for refused in (
            LEAF_CERTIFICATE,
            CERTIFICATE + LEAF_CERTIFICATE,
            CERTIFICATE + "trailing text",
            "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIQ\n-----END CERTIFICATE-----\n",
        ):
            with self.subTest(refused=refused[-40:]):
                with self.assertRaises(TunnelBoardError):
                    validate_authority_certificate(refused)
        runner = RecordingRunner()
        self.client.responses[("unavailable-certificate", "create")] = {
            "certificate": LEAF_CERTIFICATE
        }
        with self.assertRaises(TunnelBoardError):
            self.trust(runner).install(self.settings)
        self.assertFalse([call for call in runner.calls if call[1] == "add-trusted-cert"])

    def test_the_trusted_authority_is_remembered(self):
        trust = self.trust(RecordingRunner())
        trust.install(self.settings)
        record = Path(self.settings_root.name) / "data/runtime/unavailable-page/trusted-authority.pem"
        self.assertEqual(record.read_text(encoding="ascii"), CERTIFICATE)
        self.assertEqual(record.stat().st_mode & 0o777, 0o600)

    def test_a_cancelled_prompt_is_an_error(self):
        with self.assertRaisesRegex(TunnelBoardError, "not trusted"):
            self.trust(RecordingRunner({"add-trusted-cert": 1})).install(self.settings)

    def test_a_decline_is_remembered_until_trust_is_installed(self):
        trust = self.trust(RecordingRunner({"add-trusted-cert": 1}))
        self.assertFalse(trust.declined(self.settings))
        with self.assertRaises(UnavailablePageTrustDeclined):
            trust.install(self.settings)
        self.assertTrue(trust.declined(self.settings))
        self.trust(RecordingRunner()).install(self.settings)
        self.assertFalse(trust.declined(self.settings))
        trust.remember_decline(self.settings, True)
        self.assertTrue(trust.declined(self.settings))
        trust.remember_decline(self.settings, False)
        self.assertFalse(trust.declined(self.settings))

    def test_ensuring_trust_asks_once_and_respects_a_decline(self):
        runner = RecordingRunner({"verify-cert": 1, "add-trusted-cert": 1})
        trust = self.trust(runner)
        asked = []
        with self.assertRaises(UnavailablePageTrustDeclined):
            trust.ensure(self.settings, lambda: asked.append(True))
        self.assertEqual(trust.ensure(self.settings, lambda: asked.append(True)), "declined")
        self.assertEqual(asked, [True])

        runner.returncodes = {}
        self.assertEqual(trust.ensure(self.settings), "trusted")

    def test_waits_for_a_freshly_installed_service_to_answer(self):
        trust = self.trust(RecordingRunner())
        failures = [TunnelBoardError("not listening yet")] * 3
        original = self.client.request

        def request(action, **payload):
            if failures:
                raise failures.pop()
            return original(action, **payload)

        self.client.request = request
        sleeps = []
        trust.sleep = lambda seconds: (sleeps.append(seconds), setattr(self.clock, "value", self.clock.value + seconds))
        self.assertTrue(trust.wait_until_available(self.settings))
        self.assertEqual(len(sleeps), 3)

        self.client.request = lambda *_args, **_payload: (_ for _ in ()).throw(
            TunnelBoardError("not listening")
        )
        self.assertFalse(trust.wait_until_available(self.settings, timeout=2))

        outdated = TunnelBoardError("unknown action")
        outdated.code = "unsupported_action"
        self.client.request = lambda *_args, **_payload: (_ for _ in ()).throw(outdated)
        sleeps.clear()
        self.assertFalse(trust.wait_until_available(self.settings))
        self.assertEqual(sleeps, [], "an outdated service will not start answering")

    def test_remove_untrusts_deletes_and_drops_the_authority(self):
        runner = RecordingRunner()
        trust = self.trust(runner)
        trust.trusted(self.settings)
        self.client.responses[("unavailable-certificate", "read")] = {"certificate": CERTIFICATE}
        trust.remove(self.settings)
        verbs = [call[1] for call in runner.calls]
        self.assertIn("remove-trusted-cert", verbs)
        delete = next(call for call in runner.calls if call[1] == "delete-certificate")
        self.assertEqual(delete[2], "-Z")
        self.assertRegex(delete[3], r"^[0-9A-F]{40}$")
        self.assertIn(("unavailable-certificate", {"operation": "remove"}), self.client.requests)

    def test_a_refused_untrust_stops_before_the_service_deletes_the_authority(self):
        runner = RecordingRunner({"remove-trusted-cert": 1})
        with self.assertRaisesRegex(TunnelBoardError, "still trusted"):
            self.trust(runner).remove(self.settings)
        self.assertNotIn(
            ("unavailable-certificate", {"operation": "remove"}), self.client.requests
        )

    def test_the_recorded_authority_is_untrusted_when_the_service_is_gone(self):
        trust = self.trust(RecordingRunner())
        trust.install(self.settings)
        runner = RecordingRunner()
        trust = self.trust(runner)
        self.client.error = TunnelBoardError("the routing service is not available")
        trust.remove(self.settings)
        self.assertEqual(runner.files.get("authority.pem"), CERTIFICATE)
        self.assertIn("delete-certificate", [call[1] for call in runner.calls])
        record = Path(self.settings_root.name) / "data/runtime/unavailable-page/trusted-authority.pem"
        self.assertFalse(record.exists())

    def test_without_any_record_roots_are_found_by_their_subject(self):
        class Finder(RecordingRunner):
            def __call__(self, arguments, **options):
                result = super().__call__(arguments, **options)
                if arguments[1] == "find-certificate" and "-p" in arguments:
                    return subprocess.CompletedProcess(
                        arguments, 0, CERTIFICATE + LEAF_CERTIFICATE, ""
                    )
                return result

        runner = Finder()
        self.client.error = TunnelBoardError("the routing service is not available")
        self.trust(runner).remove(self.settings)
        removed = [call for call in runner.calls if call[1] == "remove-trusted-cert"]
        self.assertEqual(len(removed), 1, "only the authority, never another certificate")

    def test_other_platforms_serve_http_only(self):
        runner = RecordingRunner()
        trust = self.trust(runner, system="Linux")
        self.assertFalse(trust.trusted(self.settings))
        self.assertEqual(trust.status(self.settings)["supported"], False)
        with self.assertRaises(TunnelBoardError):
            trust.install(self.settings)
        self.assertEqual(runner.calls, [])


if __name__ == "__main__":
    unittest.main()
