# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from pathlib import Path
from types import SimpleNamespace

from tunnelboard.errors import TunnelBoardError
from tunnelboard.route_activation import RouteActivationCoordinator
from tunnelboard.route_apply import RouteApplyStatus


class FakeContainers:
    def __init__(self, events, *, running=("alpha", "beta"), stop_error=None):
        self.events = events
        self.running = set(running)
        self.stop_error = stop_error

    def is_running(self, _settings, client):
        self.events.append(("inspect", client.name))
        return client.name in self.running

    def stop_named_many(self, _settings, clients):
        names = tuple(client.name for client in clients)
        self.events.append(("stop_many", names))
        if self.stop_error:
            self.running.discard(names[0])
            raise TunnelBoardError("stop failed")
        self.running.difference_update(names)

    def wait_stopped(self, _settings, clients):
        self.events.append(("wait_stopped", tuple(client.name for client in clients)))


class FakeRouteApply:
    def __init__(self, events, error=None):
        self.events = events
        self.error = error

    def apply(self, _config_path, update):
        self.events.append(("apply", None))
        update("reloading_sing_box", "operation.routes.activating")
        if self.error is not None:
            raise self.error
        return RouteApplyStatus(False, True, "same", "same")


class RouteActivationCoordinatorTestCase(unittest.TestCase):
    def make_coordinator(
        self,
        *,
        running=("alpha", "beta"),
        stop_error=None,
        apply_error=None,
        start_error=None,
        reconnect_marker=lambda _clients: None,
        reconnect_confirmation=lambda _clients: None,
        reconnect_cancellation=lambda _client: None,
    ):
        events = []
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="alpha"), SimpleNamespace(name="beta"))
        )
        containers = FakeContainers(
            events, running=running, stop_error=stop_error
        )

        def start(_settings, client, _update):
            events.append(("start", client.name))
            if start_error == client.name:
                raise TunnelBoardError("start failed")
            containers.running.add(client.name)

        coordinator = RouteActivationCoordinator(
            FakeRouteApply(events, apply_error),
            containers,
            start,
            settings_loader=lambda _path: settings,
            reconnect_marker=reconnect_marker,
            reconnect_confirmation=reconnect_confirmation,
            reconnect_cancellation=reconnect_cancellation,
        )
        return coordinator, containers, events

    def test_active_connections_are_stopped_applied_and_restarted(self):
        coordinator, containers, events = self.make_coordinator()

        result = coordinator.apply(Path("clients.json"))

        self.assertEqual(
            events,
            [
                ("inspect", "alpha"),
                ("inspect", "beta"),
                ("stop_many", ("alpha", "beta")),
                ("wait_stopped", ("alpha", "beta")),
                ("apply", None),
                ("start", "alpha"),
                ("start", "beta"),
            ],
        )
        self.assertEqual(containers.running, {"alpha", "beta"})
        self.assertEqual(result["restarted_connections"], 2)
        self.assertFalse(result["pending"])

    def test_stopped_connections_are_not_started(self):
        coordinator, containers, events = self.make_coordinator(running=("beta",))

        result = coordinator.apply(Path("clients.json"))

        self.assertNotIn(("stop_many", ("alpha",)), events)
        self.assertNotIn(("start", "alpha"), events)
        self.assertEqual(containers.running, {"beta"})
        self.assertEqual(result["restarted_connections"], 1)

    def test_apply_failure_still_restores_previously_active_connections(self):
        coordinator, containers, events = self.make_coordinator(
            apply_error=TunnelBoardError("validation failed")
        )

        with self.assertRaisesRegex(TunnelBoardError, "validation failed"):
            coordinator.apply(Path("clients.json"))

        self.assertEqual(containers.running, {"alpha", "beta"})
        self.assertEqual(events[-2:], [("start", "alpha"), ("start", "beta")])

    def test_stop_failure_prevents_apply_and_restores_connections_already_stopped(self):
        coordinator, containers, events = self.make_coordinator(stop_error="beta")

        with self.assertRaisesRegex(TunnelBoardError, "routes were not activated"):
            coordinator.apply(Path("clients.json"))

        self.assertNotIn(("apply", None), events)
        self.assertEqual(containers.running, {"alpha", "beta"})
        self.assertEqual(events[-2:], [("start", "alpha"), ("start", "beta")])

    def test_restart_failure_reports_that_routes_were_activated(self):
        coordinator, _containers, _events = self.make_coordinator(start_error="beta")

        with self.assertRaisesRegex(
            TunnelBoardError, "routes were activated, but.*beta: start failed"
        ):
            coordinator.apply(Path("clients.json"))

    def test_restart_failure_records_partial_activation_when_history_is_available(self):
        coordinator, _containers, _events = self.make_coordinator(start_error="beta")
        outcomes = []

        result = coordinator.apply(
            Path("clients.json"),
            activation_recorder=lambda state, outcome: outcomes.append((state, outcome)),
        )

        self.assertTrue(result["reconnection_partial"])
        self.assertEqual(result["restart_failure_count"], 1)
        self.assertEqual(outcomes, [("partial", {"stage": "reconnecting", "restart_failure_count": 1})])

    def test_reapply_tracks_only_connections_that_complete_the_restart(self):
        tracking = []
        coordinator, _containers, _events = self.make_coordinator(
            start_error="beta",
            reconnect_marker=lambda clients: tracking.append(("marked", clients)),
            reconnect_confirmation=lambda clients: tracking.append(
                ("confirmed", clients)
            ),
            reconnect_cancellation=lambda client: tracking.append(
                ("cancelled", client)
            ),
        )

        with self.assertRaises(TunnelBoardError):
            coordinator.apply(Path("clients.json"))

        self.assertEqual(
            tracking,
            [
                ("marked", ("alpha", "beta")),
                ("confirmed", ("alpha", "beta")),
                ("cancelled", "beta"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
