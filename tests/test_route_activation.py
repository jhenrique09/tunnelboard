# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

from tunnelboard.errors import TunnelBoardError
from tunnelboard.route_activation import RouteActivationCoordinator, connection_healthy
from tunnelboard.route_apply import RouteApplyStatus
from tunnelboard.transport_exclusion import ConnectionCoverage, ExclusionPlan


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

    def test_the_configuration_lock_is_held_only_for_checks_and_installation(self):
        coordinator, containers, events = self.make_coordinator()
        held = []

        class Lock:
            def __enter__(self):
                held.append(True)
                events.append(("lock", None))

            def __exit__(self, *_exc):
                held.pop()
                events.append(("unlock", None))

        checks = []
        coordinator.apply(
            Path("clients.json"),
            precondition=lambda active: checks.append((tuple(active), bool(held))),
            configuration_lock=Lock,
        )

        self.assertEqual(checks, [(("alpha", "beta"), True)] * 2)
        self.assertEqual(
            events,
            [
                ("lock", None),
                ("inspect", "alpha"),
                ("inspect", "beta"),
                ("unlock", None),
                ("stop_many", ("alpha", "beta")),
                ("wait_stopped", ("alpha", "beta")),
                ("lock", None),
                ("apply", None),
                ("unlock", None),
                ("start", "alpha"),
                ("start", "beta"),
            ],
        )

    def test_a_change_saved_while_connections_stopped_is_never_installed(self):
        coordinator, containers, events = self.make_coordinator()
        calls = []
        outcomes = []

        def precondition(_active):
            calls.append(True)
            if len(calls) > 1:
                raise TunnelBoardError("the reviewed revision is no longer current")

        with self.assertRaisesRegex(TunnelBoardError, "no longer current"):
            coordinator.apply(
                Path("clients.json"),
                precondition=precondition,
                activation_recorder=lambda state, outcome: outcomes.append(state),
            )

        self.assertNotIn(("apply", None), events)
        self.assertEqual(containers.running, {"alpha", "beta"})
        self.assertEqual(outcomes, ["failed"])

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


class PlannedRouteApply:
    def __init__(self, events, error=None):
        self.events = events
        self.error = error
        self.options = None

    def apply(self, _config_path, update, **options):
        self.options = options
        self.events.append(("apply", tuple(options.get("preserve_runtime", ()))))
        if self.error is not None:
            raise self.error
        return RouteApplyStatus(False, True, "same", "same")


def plan_keeping(*covered, enabled=True, addresses=("203.0.113.10",)):
    return ExclusionPlan(
        enabled=enabled,
        configured=enabled,
        platform="Darwin",
        platform_default=False,
        addresses=addresses,
        connections=tuple(
            ConnectionCoverage(
                name=name,
                driver="openvpn",
                running=True,
                covered=name in covered,
                reason=None if name in covered else "not_active",
                addresses=addresses,
            )
            for name in ("alpha", "beta")
        ),
    )


def observation(status="connected", killswitch=True, socks=True, restarts=0):
    return SimpleNamespace(
        status=status,
        killswitch_active=killswitch,
        socks_reachable=socks,
        restart_count=restarts,
    )


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class TransportExclusionCoordinatorTestCase(unittest.TestCase):
    def make(self, plan, observations=None, *, apply_error=None, tracking=None, planner=None):
        events = []
        progress = []
        outcomes = []
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="alpha"), SimpleNamespace(name="beta"))
        )
        containers = FakeContainers(events)
        route_apply = PlannedRouteApply(events, apply_error)
        clock = FakeClock()
        queues = {name: list(items) for name, items in (observations or {}).items()}

        def inspect(_settings, client):
            events.append(("health", client.name))
            queue = queues.get(client.name) or [observation()]
            return queue.pop(0) if len(queue) > 1 else queue[0]

        def start(_settings, client, _update):
            events.append(("start", client.name))
            containers.running.add(client.name)

        tracking = tracking if tracking is not None else []
        coordinator = RouteActivationCoordinator(
            route_apply,
            containers,
            start,
            settings_loader=lambda _path: settings,
            reconnect_marker=lambda names: tracking.append(("marked", names)),
            reconnect_confirmation=lambda names: tracking.append(("confirmed", names)),
            reconnect_cancellation=lambda name: tracking.append(("cancelled", name)),
            exclusion_planner=planner or (lambda _settings, running: plan),
            health_inspector=inspect,
            kept_health_timeout=20,
            kept_health_stable=4,
            kept_health_interval=2,
            clock=clock,
            sleep=clock.sleep,
        )

        def run():
            return coordinator.apply(
                Path("clients.json"),
                lambda stage, code, arguments=None: progress.append((stage, code, arguments)),
                activation_recorder=lambda state, outcome: outcomes.append((state, outcome)),
            )

        return run, events, progress, outcomes, route_apply

    def test_covered_connections_stay_up_and_only_others_restart(self):
        tracking = []
        run, events, progress, outcomes, route_apply = self.make(
            plan_keeping("alpha"), tracking=tracking
        )

        result = run()

        self.assertIn(("stop_many", ("beta",)), events)
        self.assertNotIn(("start", "alpha"), events)
        self.assertIn(("start", "beta"), events)
        self.assertEqual(
            route_apply.options,
            {"transport_exclusions": ("203.0.113.10",), "preserve_runtime": ("alpha",)},
        )
        self.assertIn(
            (
                "classifying_connections",
                "operation.routes.keeping_connections",
                {"kept": 1, "kept_names": "alpha", "restarting": 1, "restarting_names": "beta"},
            ),
            progress,
        )
        self.assertEqual(tracking[0], ("marked", ("beta",)))
        self.assertEqual(result["kept_connections"], ["alpha"])
        self.assertEqual(result["kept_fallback_restarts"], [])
        self.assertEqual(result["restarted_connections"], 1)
        self.assertEqual(
            outcomes,
            [
                (
                    "activated",
                    {
                        "stage": "complete",
                        "kept_connections": 1,
                        "kept_fallback_restarts": 0,
                        "kept_reconnected": 0,
                    },
                )
            ],
        )

    def test_uncovered_connections_follow_the_existing_stop_and_restart_path(self):
        run, events, progress, _outcomes, route_apply = self.make(plan_keeping())

        result = run()

        self.assertIn(("stop_many", ("alpha", "beta")), events)
        self.assertEqual(route_apply.options["preserve_runtime"], ())
        self.assertEqual(result["kept_connections"], [])
        self.assertEqual(result["restarted_connections"], 2)
        self.assertNotIn("health", [event[0] for event in events])

    def test_a_disabled_plan_keeps_nothing(self):
        run, events, _progress, _outcomes, _route_apply = self.make(
            plan_keeping("alpha", "beta", enabled=False)
        )

        run()

        self.assertIn(("stop_many", ("alpha", "beta")), events)

    def test_a_planning_failure_restarts_everything_and_says_so(self):
        def failing(_settings, _running):
            raise TunnelBoardError("resolver crashed")

        run, events, progress, _outcomes, route_apply = self.make(None, planner=failing)

        result = run()

        self.assertIn(("stop_many", ("alpha", "beta")), events)
        self.assertEqual(route_apply.options, {})
        self.assertEqual(result["restarted_connections"], 2)
        self.assertIn(
            (
                "classifying_connections",
                "operation.routes.keeping_connections",
                {"kept": 0, "kept_names": "-", "restarting": 2, "restarting_names": "alpha, beta"},
            ),
            progress,
        )

    def test_a_kept_connection_that_stays_unhealthy_is_restarted_as_today(self):
        tracking = []
        run, events, progress, outcomes, _route_apply = self.make(
            plan_keeping("alpha"),
            # The baseline sample is healthy; after activation the tunnel is down.
            {"alpha": [observation(), observation(status="degraded")]},
            tracking=tracking,
        )

        result = run()

        self.assertIn(("stop_many", ("alpha",)), events)
        self.assertEqual(events[-1], ("start", "alpha"))
        self.assertEqual(result["kept_connections"], [])
        self.assertEqual(result["kept_fallback_restarts"], ["alpha"])
        self.assertEqual(result["restarted_connections"], 2)
        self.assertIn(("marked", ("alpha",)), tracking)
        self.assertIn(("confirmed", ("alpha",)), tracking)
        self.assertIn(
            (
                "restarting_unhealthy_connections",
                "operation.routes.restarting_unhealthy_connections",
                {"count": 1, "names": "alpha"},
            ),
            progress,
        )
        self.assertEqual(outcomes[-1][1]["kept_fallback_restarts"], 1)

    def test_a_kept_connection_unhealthy_before_activation_is_left_alone(self):
        # Waiting for a sign-in, for instance: restarting it would discard that.
        run, events, _progress, _outcomes, _route_apply = self.make(
            plan_keeping("alpha"),
            {"alpha": [observation(status="auth_required", socks=False)]},
        )

        result = run()

        self.assertNotIn(("start", "alpha"), events)
        self.assertEqual(result["kept_fallback_restarts"], [])
        self.assertEqual(result["kept_connections"], ["alpha"])
        self.assertEqual([event for event in events if event == ("health", "alpha")], [("health", "alpha")])

    def test_a_failed_batched_stop_is_counted_once_per_connection(self):
        run, events, _progress, _outcomes, _route_apply = self.make(
            plan_keeping("alpha", "beta"),
            {
                "alpha": [observation(), observation(status="degraded")],
                "beta": [observation(), observation(status="degraded")],
            },
        )
        original = FakeContainers.stop_named_many

        def stop(self, settings, clients):
            if clients:
                raise TunnelBoardError("daemon busy")
            return original(self, settings, clients)

        self.enterContext(patch.object(FakeContainers, "stop_named_many", stop))

        result = run()

        self.assertEqual(result["restart_failure_count"], 1)
        self.assertEqual(result["restarted_connections"], 0)

    def test_health_requires_a_stable_window(self):
        flapping = [observation()] + [observation(), observation(status="degraded")] * 10
        run, events, _progress, _outcomes, _route_apply = self.make(
            plan_keeping("alpha"), {"alpha": flapping}
        )

        result = run()

        self.assertEqual(result["kept_fallback_restarts"], ["alpha"])

    def test_a_missing_kill_switch_or_endpoint_is_unhealthy(self):
        self.assertTrue(connection_healthy(observation()))
        self.assertFalse(connection_healthy(observation(killswitch=False)))
        self.assertFalse(connection_healthy(observation(killswitch=None)))
        self.assertFalse(connection_healthy(observation(socks=False)))
        self.assertFalse(connection_healthy(observation(status="connecting")))
        self.assertFalse(connection_healthy(None))

    def test_a_healthy_kept_connection_that_reconnected_is_reported_not_restarted(self):
        run, events, _progress, outcomes, _route_apply = self.make(
            plan_keeping("alpha"),
            {"alpha": [observation(restarts=0), observation(restarts=1)]},
        )

        result = run()

        self.assertNotIn(("start", "alpha"), events)
        self.assertEqual(result["kept_reconnected"], ["alpha"])
        self.assertEqual(outcomes[-1][1]["kept_reconnected"], 1)

    def test_kept_connections_are_verified_even_when_activation_fails(self):
        run, events, _progress, outcomes, _route_apply = self.make(
            plan_keeping("alpha"),
            {"alpha": [observation(), observation(status="failed")]},
            apply_error=TunnelBoardError("validation failed"),
        )

        with self.assertRaisesRegex(TunnelBoardError, "validation failed"):
            run()

        self.assertIn(("start", "alpha"), events)
        self.assertEqual(outcomes[-1][0], "failed")
        self.assertEqual(outcomes[-1][1]["kept_fallback_restarts"], 1)


if __name__ == "__main__":
    unittest.main()
