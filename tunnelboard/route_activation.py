# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Coordinate route activation with the lifecycle of active connections."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .containers import ContainerService
from .core import Client, Settings, load_settings
from .errors import TunnelBoardError
from .route_apply import RouteApplyService


ConnectionStarter = Callable[[Settings, Client, Callable[..., None]], None]
ReconnectMarker = Callable[[tuple[str, ...]], None]
ReconnectConfirmation = Callable[[tuple[str, ...]], None]
ReconnectCancellation = Callable[[str], None]


class RouteActivationCoordinator:
    """Keep container tunnels down while the host TUN is being recreated.

    RouteApplyService remains the single owner of generation, installation,
    validation, reload, verification, and rollback. This coordinator only preserves
    the set of running connections around that transaction.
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
    ) -> None:
        self.route_apply = route_apply
        self.containers = containers
        self.connection_starter = connection_starter
        self.settings_loader = settings_loader
        self.reconnect_marker = reconnect_marker
        self.reconnect_confirmation = reconnect_confirmation
        self.reconnect_cancellation = reconnect_cancellation

    def apply(
        self,
        config_path: Path,
        update: Callable[..., None] = lambda *_args: None,
        *,
        precondition: Callable[[tuple[str, ...]], None] | None = None,
        activation_recorder: Callable[[str, dict[str, object]], None] | None = None,
    ) -> dict[str, object]:
        settings = self.settings_loader(config_path)
        update("checking_connections", "operation.routes.checking_connections")
        active = tuple(
            client
            for client in settings.clients
            if self.containers.is_running(settings, client)
        )
        if precondition is not None:
            precondition(tuple(client.name for client in active))
        stopped = list(active)
        self.reconnect_marker(tuple(client.name for client in active))
        if active:
            update(
                "stopping_connections",
                "operation.routes.stopping_connections",
                {"count": len(active)},
            )
        try:
            self.containers.stop_named_many(settings, active)
            if active:
                update(
                    "waiting_for_connections",
                    "operation.routes.waiting_connections",
                )
                self.containers.wait_stopped(settings, active)
                self.reconnect_confirmation(
                    tuple(client.name for client in active)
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
        try:
            applied = self.route_apply.apply(config_path, update)
        except Exception as error:
            apply_error = error

        restart_failures = self._restart(settings, stopped, update)
        if apply_error is not None:
            if activation_recorder is not None:
                activation_recorder("failed", {"stage": "route_activation"})
            if restart_failures:
                raise TunnelBoardError(
                    f"route activation failed ({apply_error}); previously active "
                    "connections also could not all be restarted"
                    f"{self._failure_detail(restart_failures)}"
                ) from apply_error
            raise apply_error
        if restart_failures:
            if activation_recorder is not None:
                result = applied.to_dict() if applied is not None else {}
                result.update({
                    "restarted_connections": len(stopped) - len(restart_failures),
                    "reconnection_partial": True,
                    "restart_failure_count": len(restart_failures),
                })
                activation_recorder(
                    "partial",
                    {"stage": "reconnecting", "restart_failure_count": len(restart_failures)},
                )
                return result
            raise TunnelBoardError(
                "routes were activated, but previously active connections could not "
                f"all be restarted{self._failure_detail(restart_failures)}"
            )

        if applied is None:  # pragma: no cover - guarded by the branches above
            raise TunnelBoardError("route activation returned no result")
        result = applied.to_dict()
        result["restarted_connections"] = len(stopped)
        result["reconnection_partial"] = False
        if activation_recorder is not None:
            activation_recorder("activated", {"stage": "complete"})
        return result

    def _restart(
        self,
        settings: Settings,
        clients: list[Client],
        update: Callable[..., None],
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
        return failures

    @staticmethod
    def _failure_detail(failures: list[str]) -> str:
        return f" ({'; '.join(failures)})" if failures else ""
