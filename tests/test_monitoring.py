import tempfile
import unittest
from pathlib import Path

from vpnhub.containers import ContainerObservation
from vpnhub.monitoring import VpnStateStore


class VpnStateStoreTestCase(unittest.TestCase):
    def test_connected_since_survives_healthy_observations_and_resets(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            healthy = ContainerObservation(
                "connected", "healthy", True, "2026-08-13T12:00:00Z", 1
            )
            first = store.observe("alpha", healthy)
            second = store.observe("alpha", healthy)
            self.assertEqual(second.connected_since, first.connected_since)
            self.assertEqual(second.consecutive_failures, 0)
            stopped = store.observe(
                "alpha", ContainerObservation("stopped", None, False, None, 1)
            )
            self.assertIsNone(stopped.connected_since)
            self.assertIsNotNone(stopped.last_disconnected_at)
            reconnected = store.observe("alpha", healthy)
            self.assertNotEqual(reconnected.connected_since, first.connected_since)

    def test_failures_and_errors_are_sanitized(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            state = store.observe(
                "alpha",
                ContainerObservation(
                    "unknown", None, False, None, 0, "runtime\nnot available"
                ),
            )
            self.assertEqual(state.consecutive_failures, 1)
            self.assertEqual(state.error, "runtime not available")

    def test_connection_notifications_follow_meaningful_transitions(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            connected = ContainerObservation("connected", "healthy", True, None, 0)
            degraded = ContainerObservation("degraded", "unhealthy", False, None, 0)
            authentication = ContainerObservation("auth_required", "starting", False, None, 0)

            _state, first = store.observe_with_transition("alpha", connected)
            _state, duplicate = store.observe_with_transition("alpha", connected)
            _state, lost = store.observe_with_transition("alpha", degraded)
            _state, reconnected = store.observe_with_transition("alpha", connected)
            _state, auth = store.observe_with_transition("alpha", authentication)
            _state, auth_duplicate = store.observe_with_transition("alpha", authentication)

            self.assertEqual(first.kind, "connected")
            self.assertIsNone(duplicate)
            self.assertEqual(lost.kind, "disconnected")
            self.assertEqual(reconnected.kind, "reconnected")
            self.assertEqual(auth.kind, "authentication_required")
            self.assertIsNone(auth_duplicate)

    def test_intentional_stop_does_not_report_a_connection_drop(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            store.observe("alpha", ContainerObservation("connected", "healthy", True, None, 0))
            _state, transition = store.observe_with_transition(
                "alpha", ContainerObservation("stopped", None, False, None, 0)
            )
            self.assertIsNone(transition)


if __name__ == "__main__":
    unittest.main()
