# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Coordinate route activation with the lifecycle of active connections."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path
from typing import Any, Callable, ContextManager

from .containers import ContainerService
from .core import Client, Settings, load_settings
from .errors import TunnelBoardError
from .route_apply import RouteApplyService
from .transport_exclusion import ExclusionPlan


ConnectionStarter = Callable[[Settings, Client, Callable[..., None]], None]
ReconnectMarker = Callable[[tuple[str, ...]], None]
ReconnectConfirmation = Callable[[tuple[str, ...]], None]
ReconnectCancellation = Callable[[str], None]
# Returns an exclusion plan when the experimental exclusion is enabled, else None.
ExclusionPlanner = Callable[[Settings, tuple[str, ...]], ExclusionPlan | None]
# Returns a container observation (status, killswitch_active, socks_reachable,
# restart_count) for one connection.
HealthInspector = Callable[[Settings, Client], Any]

KEPT_HEALTH_TIMEOUT = 60.0
KEPT_HEALTH_STABLE = 10.0
KEPT_HEALTH_INTERVAL = 2.0


def _names(clients) -> str:
    return ", ".join(client.name for client in clients) or "-"


def connection_healthy(observation: Any) -> bool:
    """The contract's health conjunction, never mere process existence.

    The driver must report an established tunnel with its kill switch loaded, and
    the published SOCKS5 endpoint must accept connections.
    """
    return (
        getattr(observation, "status", None) == "connected"
        and getattr(observation, "killswitch_active", None) is True
        and getattr(observation, "socks_reachable", None) is True
    )


class RouteActivationCoordinator:
    """Keep container tunnels down while the host TUN is being recreated.

    RouteApplyService remains the single owner of generation, installation,
    validation, reload, verification, and rollback. This coordinator only preserves
    the set of running connections around that transaction.

    With the experimental transport endpoint exclusion enabled, a running
    connection whose whole transport stays outside the TUN is left up. Every other
    running connection is stopped and restarted as before. After activation each
    kept connection must stay healthy; one that does not within a bounded time is
    restarted the same way, so the worst outcome equals the stop-and-restart path.
    """

    def __init__(
        self,
        route_apply: RouteApplyService,
        containers: ContainerService,
        connection_starter: ConnectionStarter,
        *,
        settings_loader=load_settings,
        reconnect_marker: ReconnectMarker = lambda _clients: None,
        reconnect_confirmation: ReconnectConfirmation = lambda _clients: None,
        reconnect_cancellation: ReconnectCancellation = lambda _client: None,
        exclusion_planner: ExclusionPlanner | None = None,
        health_inspector: HealthInspector | None = None,
        kept_health_timeout: float = KEPT_HEALTH_TIMEOUT,
        kept_health_stable: float = KEPT_HEALTH_STABLE,
        kept_health_interval: float = KEPT_HEALTH_INTERVAL,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.route_apply = route_apply
        self.containers = containers
        self.connection_starter = connection_starter
        self.settings_loader = settings_loader
        self.reconnect_marker = reconnect_marker
        self.reconnect_confirmation = reconnect_confirmation
        self.reconnect_cancellation = reconnect_cancellation
        self.exclusion_planner = exclusion_planner
        self.health_inspector = health_inspector or self._inspect
        self.kept_health_timeout = kept_health_timeout
        self.kept_health_stable = kept_health_stable
        self.kept_health_interval = kept_health_interval
        self.clock = clock
        self.sleep = sleep

    def apply(
        self,
        config_path: Path,
        update: Callable[..., None] = lambda *_args: None,
        *,
        precondition: Callable[[tuple[str, ...]], None] | None = None,
        activation_recorder: Callable[[str, dict[str, object]], None] | None = None,
        configuration_lock: Callable[[], ContextManager[object]] = contextlib.nullcontext,
    ) -> dict[str, object]:
        """Activate the saved routes around the running connections.

        `configuration_lock` is held only while the precondition is checked and
        while the configuration is generated and installed. Stopping, restarting
        and verifying connections can take minutes and run without it, so the
        dashboard and unrelated edits are not blocked behind them; the
        precondition is checked again under the lock right before installation, so
        a routing change saved meanwhile is never installed unreviewed.
        """
        with configuration_lock():
            settings = self.settings_loader(config_path)
            update("checking_connections", "operation.routes.checking_connections")
            batched = getattr(self.containers, "running_names", None)
            if callable(batched):
                # One runtime inspection for every connection, not one per connection.
                running = set(batched(settings))
                active = tuple(
                    client for client in settings.clients if client.name in running
                )
            else:
                active = tuple(
                    client
                    for client in settings.clients
                    if self.containers.is_running(settings, client)
                )
            active_names = tuple(client.name for client in active)
            if precondition is not None:
                precondition(active_names)

        plan: ExclusionPlan | None = None
        planning_failed = False
        if self.exclusion_planner is not None:
            update("planning_exclusions", "operation.routes.planning_exclusions")
            try:
                plan = self.exclusion_planner(
                    settings, tuple(client.name for client in active)
                )
            except Exception:
                # Planning is an optimisation. Without a plan every connection takes
                # the existing path, and the progress message below says so.
                plan, planning_failed = None, True
        kept = tuple(
            client for client in active if plan is not None and plan.keeps(client.name)
        )
        stopping = tuple(client for client in active if client not in kept)
        if plan is not None or planning_failed:
            # Say which connections stay up and which restart; never downgrade an
            # uncovered connection silently.
            update(
                "classifying_connections",
                "operation.routes.keeping_connections",
                {
                    "kept": len(kept),
                    "kept_names": _names(kept),
                    "restarting": len(stopping),
                    "restarting_names": _names(stopping),
                },
            )
        baseline = self._baseline(settings, kept)

        stopped = list(stopping)
        self.reconnect_marker(tuple(client.name for client in stopping))
        if stopping:
            update(
                "stopping_connections",
                "operation.routes.stopping_connections",
                {"count": len(stopping)},
            )
        try:
            self.containers.stop_named_many(settings, stopping)
            if stopping:
                update(
                    "waiting_for_connections",
                    "operation.routes.waiting_connections",
                )
                self.containers.wait_stopped(settings, stopping)
                self.reconnect_confirmation(
                    tuple(client.name for client in stopping)
                )
        except Exception as error:
            if activation_recorder is not None:
                activation_recorder("failed", {"stage": "stopping_connections"})
            for client in stopped:
                self.reconnect_cancellation(client.name)
            restart_failures = self._restart(settings, stopped, update)
            detail = self._failure_detail(restart_failures)
            raise TunnelBoardError(
                "routes were not activated because an active VPN connection could "
                f"not be stopped: {error}{detail}"
            ) from error

        applied = None
        apply_error: Exception | None = None
        stale_error: Exception | None = None
        with configuration_lock():
            try:
                if precondition is not None:
                    precondition(active_names)
            except Exception as error:
                # Saved while connections were stopping: nothing is installed, and
                # the operator reviews the new change first.
                stale_error = error
            else:
                try:
                    if plan is None:
                        applied = self.route_apply.apply(config_path, update)
                    else:
                        applied = self.route_apply.apply(
                            config_path,
                            update,
                            transport_exclusions=plan.addresses,
                            preserve_runtime=tuple(client.name for client in kept),
                        )
                except Exception as error:
                    apply_error = error
        if stale_error is not None:
            if activation_recorder is not None:
                activation_recorder("failed", {"stage": "revalidating"})
            restart_failures = self._restart(settings, stopped, update)
            if restart_failures:
                raise TunnelBoardError(
                    f"routes were not activated ({stale_error}); previously active "
                    "connections also could not all be restarted"
                    f"{self._failure_detail(restart_failures)}"
                ) from stale_error
            raise stale_error

        failed_names: list[str] = []
        restart_failures = self._restart(settings, stopped, update, failed_names)
        kept_outcome = self._verify_kept(settings, kept, baseline, update)
        restart_failures.extend(kept_outcome["failures"])
        failed_names.extend(kept_outcome["failed_names"])
        exclusion_outcome: dict[str, object] = {}
        if plan is not None:
            exclusion_outcome = {
                "kept_connections": len(kept) - len(kept_outcome["restarted"]),
                "kept_fallback_restarts": len(kept_outcome["restarted"]),
                "kept_reconnected": len(kept_outcome["reconnected"]),
            }
        if apply_error is not None:
            if activation_recorder is not None:
                activation_recorder(
                    "failed", {"stage": "route_activation", **exclusion_outcome}
                )
            if restart_failures:
                raise TunnelBoardError(
                    f"route activation failed ({apply_error}); previously active "
                    "connections also could not all be restarted"
                    f"{self._failure_detail(restart_failures)}"
                ) from apply_error
            raise apply_error
        restarted_count = len(stopped) + len(kept_outcome["restarted"])
        if restart_failures:
            if activation_recorder is not None:
                result = applied.to_dict() if applied is not None else {}
                result.update({
                    # One failure line can cover several connections (a batched
                    # stop), so the count is by name.
                    "restarted_connections": restarted_count - len(set(failed_names)),
                    "reconnection_partial": True,
                    "restart_failure_count": len(restart_failures),
                })
                result.update(self._kept_result(plan, kept, kept_outcome))
                activation_recorder(
                    "partial",
                    {
                        "stage": "reconnecting",
                        "restart_failure_count": len(restart_failures),
                        **exclusion_outcome,
                    },
                )
                return result
            raise TunnelBoardError(
                "routes were activated, but previously active connections could not "
                f"all be restarted{self._failure_detail(restart_failures)}"
            )

        if applied is None:  # pragma: no cover - guarded by the branches above
            raise TunnelBoardError("route activation returned no result")
        result = applied.to_dict()
        result["restarted_connections"] = restarted_count
        result["reconnection_partial"] = False
        result.update(self._kept_result(plan, kept, kept_outcome))
        if activation_recorder is not None:
            activation_recorder("activated", {"stage": "complete", **exclusion_outcome})
        return result

    @staticmethod
    def _kept_result(
        plan: ExclusionPlan | None,
        kept: tuple[Client, ...],
        outcome: dict[str, list[str]],
    ) -> dict[str, object]:
        if plan is None:
            return {}
        restarted = set(outcome["restarted"])
        return {
            "kept_connections": [
                client.name for client in kept if client.name not in restarted
            ],
            "kept_fallback_restarts": list(outcome["restarted"]),
            "kept_reconnected": list(outcome["reconnected"]),
        }

    def _inspect(self, settings: Settings, client: Client) -> Any:
        # A cached reachability answer from before activation proves nothing.
        invalidate = getattr(self.containers, "_invalidate_socks_probe", None)
        if callable(invalidate):
            invalidate(client)
        return self.containers.inspect(settings, client)

    def _baseline(
        self, settings: Settings, kept: tuple[Client, ...]
    ) -> dict[str, tuple[int | None, bool | None]]:
        """Each kept connection's restart count and health before activation.

        Health is None when it could not be read, which is verified as before.
        """
        baseline: dict[str, tuple[int | None, bool | None]] = {}
        for client in kept:
            try:
                observation = self.health_inspector(settings, client)
            except Exception:
                baseline[client.name] = (None, None)
                continue
            count = getattr(observation, "restart_count", None)
            baseline[client.name] = (
                count if isinstance(count, int) else None,
                connection_healthy(observation),
            )
        return baseline

    def _verify_kept(
        self,
        settings: Settings,
        kept: tuple[Client, ...],
        baseline: dict[str, tuple[int | None, bool | None]],
        update: Callable[..., None],
    ) -> dict[str, list[str]]:
        """Require every kept connection to stay healthy, else restart it as today.

        A connection is accepted once it has been continuously healthy for the
        stability window. One that is not by the deadline is stopped and recreated
        through the same path as an uncovered connection, and the fallback is
        reported in the activation outcome. A kept connection that is healthy but
        whose driver reconnected meanwhile is reported, not restarted.

        A connection that was not healthy before activation, such as one waiting
        for a sign-in, is left alone: waiting for it to become healthy stalled the
        activation and the fallback restart discarded the pending sign-in.
        """
        outcome: dict[str, list[str]] = {
            "restarted": [],
            "reconnected": [],
            "failures": [],
            "failed_names": [],
        }
        kept = tuple(
            client for client in kept if baseline.get(client.name, (None, None))[1] is not False
        )
        if not kept:
            return outcome
        update(
            "verifying_kept_connections",
            "operation.routes.verifying_kept_connections",
            {"count": len(kept)},
        )
        pending = {client.name: client for client in kept}
        healthy_since: dict[str, float] = {}
        start = self.clock()
        deadline = start + self.kept_health_timeout
        while pending:
            now = self.clock()
            for name, client in tuple(pending.items()):
                try:
                    observation = self.health_inspector(settings, client)
                except Exception:
                    observation = None
                if not connection_healthy(observation):
                    healthy_since.pop(name, None)
                    continue
                first = healthy_since.setdefault(name, now)
                if now - first >= self.kept_health_stable:
                    count = getattr(observation, "restart_count", None)
                    previous = baseline.get(name, (None, None))[0]
                    if isinstance(count, int) and previous is not None and count > previous:
                        outcome["reconnected"].append(name)
                    del pending[name]
            if not pending or now >= deadline:
                break
            self.sleep(self.kept_health_interval)

        unhealthy = [client for client in kept if client.name in pending]
        if not unhealthy:
            return outcome
        update(
            "restarting_unhealthy_connections",
            "operation.routes.restarting_unhealthy_connections",
            {"count": len(unhealthy), "names": _names(unhealthy)},
        )
        names = tuple(client.name for client in unhealthy)
        outcome["restarted"].extend(names)
        self.reconnect_marker(names)
        try:
            self.containers.stop_named_many(settings, unhealthy)
            self.containers.wait_stopped(settings, unhealthy)
            self.reconnect_confirmation(names)
        except Exception as error:
            for name in names:
                self.reconnect_cancellation(name)
            outcome["failures"].append(f"{', '.join(names)}: {error}")
            outcome["failed_names"].extend(names)
            return outcome
        outcome["failures"].extend(
            self._restart(settings, unhealthy, update, outcome["failed_names"])
        )
        return outcome

    def _restart(
        self,
        settings: Settings,
        clients: list[Client],
        update: Callable[..., None],
        failed_names: list[str] | None = None,
    ) -> list[str]:
        if clients:
            update(
                "restarting_connections",
                "operation.routes.restarting_connections",
                {"count": len(clients)},
            )
        failures: list[str] = []
        for client in clients:
            try:
                self.connection_starter(settings, client, update)
            except Exception as error:
                self.reconnect_cancellation(client.name)
                failures.append(f"{client.name}: {error}")
                if failed_names is not None:
                    failed_names.append(client.name)
        return failures

    @staticmethod
    def _failure_detail(failures: list[str]) -> str:
        return f" ({'; '.join(failures)})" if failures else ""
