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


if __name__ == "__main__":
    unittest.main()
