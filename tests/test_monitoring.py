# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.containers import ContainerObservation
from tunnelboard.monitoring import VpnStateStore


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

    def test_restart_counter_reports_a_reconnect_missed_between_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            connected = ContainerObservation("connected", "healthy", True, None, 0)
            recovered = ContainerObservation("connected", "healthy", True, None, 1)

            first, _initial = store.observe_with_transition("customer-a", connected)
            current, transition = store.observe_with_transition("customer-a", recovered)
            duplicate, repeated = store.observe_with_transition("customer-a", recovered)

            self.assertEqual(transition.kind, "reconnected")
            self.assertNotEqual(current.connected_since, first.connected_since)
            self.assertEqual(current.last_disconnected_at, current.connected_since)
            self.assertEqual(duplicate.connected_since, current.connected_since)
            self.assertIsNone(repeated)

    def test_a_container_recreated_between_observations_resets_uptime(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            old = ContainerObservation("connected", "healthy", True, "2026-12-20T10:00:00Z", 2)
            new = ContainerObservation("connected", "healthy", True, "2026-12-20T10:05:00Z", 0)

            first, _initial = store.observe_with_transition("customer-a", old)
            current, transition = store.observe_with_transition("customer-a", new)

            self.assertEqual(transition.kind, "reconnected")
            self.assertNotEqual(current.connected_since, first.connected_since)

    def test_a_stopped_connection_starts_normally_instead_of_reconnecting(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            store.observe("alpha", ContainerObservation("connected", "healthy", True, None, 0))
            _state, stopped = store.observe_with_transition(
                "alpha", ContainerObservation("stopped", None, False, None, 0)
            )
            _state, started = store.observe_with_transition(
                "alpha", ContainerObservation("connected", "healthy", True, None, 0)
            )

            self.assertEqual(stopped.kind, "stopped")
            self.assertEqual(started.kind, "connected")

    def test_route_reapply_suppresses_stop_and_reports_reconnection(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            connected = ContainerObservation("connected", "healthy", True, None, 0)
            stopped = ContainerObservation("stopped", None, False, None, 0)
            store.observe("alpha", connected)
            store.expect_reconnections(("alpha",))

            _state, temporary_stop = store.observe_with_transition("alpha", stopped)
            _state, reconnected = store.observe_with_transition("alpha", connected)

            self.assertIsNone(temporary_stop)
            self.assertEqual(reconnected.kind, "reconnected")

    def test_route_reapply_does_not_reconnect_before_the_stop_is_confirmed(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            connected = ContainerObservation("connected", "healthy", True, None, 0)
            store.observe("alpha", connected)
            store.expect_reconnections(("alpha",))

            _state, premature = store.observe_with_transition("alpha", connected)
            store.confirm_expected_reconnections(("alpha",))
            _state, reconnected = store.observe_with_transition("alpha", connected)

            self.assertIsNone(premature)
            self.assertEqual(reconnected.kind, "reconnected")

    def test_failed_route_recreation_restores_the_stopped_notification(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            connected = ContainerObservation("connected", "healthy", True, None, 0)
            stopped = ContainerObservation("stopped", None, False, None, 0)
            store.observe("alpha", connected)
            store.expect_reconnections(("alpha",))
            store.observe("alpha", stopped)

            store.cancel_expected_reconnection("alpha")
            _state, transition = store.observe_with_transition("alpha", stopped)

            self.assertEqual(transition.kind, "stopped")


class UnchangedObservationTestCase(unittest.TestCase):
    def test_an_unchanged_stopped_observation_is_not_written_or_counted(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            stopped = ContainerObservation("stopped", None, False, None, 0)

            first = store.observe("customer-a", stopped)
            stored = store.get("customer-a")
            time.sleep(0.002)
            with patch.object(store, "_write", wraps=store._write) as write:
                repeated = [store.observe("customer-a", stopped) for _ in range(7)]

            write.assert_not_called()
            self.assertEqual(first.consecutive_failures, 0)
            self.assertEqual({state.consecutive_failures for state in repeated}, {0})
            # The stored row keeps the time of the last change; each observation
            # still reports when it was made.
            self.assertEqual(store.get("customer-a").updated_at, stored.updated_at)
            self.assertGreater(repeated[-1].updated_at, stored.updated_at)

    def test_a_healthy_connection_stores_its_healthy_time_at_most_once_a_minute(self):
        import sqlite3
        from datetime import UTC, datetime, timedelta

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.sqlite3"
            store = VpnStateStore(path)
            healthy = ContainerObservation("connected", "healthy", True, "2026-08-13T12:00:00Z", 0)
            start = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
            moments = [start + timedelta(seconds=3 * step) for step in range(25)]

            class Clock(datetime):
                current = start

                @classmethod
                def now(cls, tz=None):
                    return cls.current

            with patch("tunnelboard.monitoring.datetime", Clock), patch.object(
                store, "_write", wraps=store._write
            ) as write:
                for moment in moments:
                    Clock.current = moment
                    store.observe("customer-a", healthy)

            # The first observation, then one after sixty seconds.
            self.assertEqual(write.call_count, 2)
            with sqlite3.connect(path) as connection:
                mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")

    def test_a_changed_observation_is_written(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            store.observe("customer-a", ContainerObservation("stopped", None, False, None, 0))

            store.observe("customer-a", ContainerObservation("failed", None, False, None, 0))

            self.assertEqual(store.get("customer-a").status, "failed")
            self.assertEqual(store.get("customer-a").consecutive_failures, 1)

    def test_only_failures_count_and_transitional_states_keep_the_count(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = VpnStateStore(Path(temporary) / "state.sqlite3")
            sequence = [
                ("failed", 1),
                ("degraded", 2),
                ("connecting", 2),
                ("auth_required", 2),
                ("untrusted", 2),
                ("unknown", 3),
                ("connected", 0),
                ("failed", 1),
                ("stopped", 0),
            ]
            for status, expected in sequence:
                with self.subTest(status=status):
                    state = store.observe(
                        "customer-a",
                        ContainerObservation(
                            status, None, status == "connected", None, 0
                        ),
                    )
                    self.assertEqual(state.consecutive_failures, expected)
                    self.assertEqual(
                        store.get("customer-a").consecutive_failures, expected
                    )


if __name__ == "__main__":
    unittest.main()
