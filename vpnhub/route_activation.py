"""Coordinate route activation with the lifecycle of active connections."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from .containers import ContainerService
from .core import Client, Settings, load_settings
from .errors import VpnHubError
from .route_apply import RouteApplyService


ConnectionStarter = Callable[[Settings, Client, Callable[..., None]], None]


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
    ) -> None:
        self.route_apply = route_apply
        self.containers = containers
        self.connection_starter = connection_starter
        self.settings_loader = settings_loader

    def apply(
        self,
        config_path: Path,
        update: Callable[..., None] = lambda _step, _message: None,
    ) -> dict[str, object]:
        settings = self.settings_loader(config_path)
        update("checking_connections", "Checking for active VPN connections")
        active = tuple(
            client
            for client in settings.clients
            if self.containers.is_running(settings, client)
        )
        stopped = list(active)
        if active:
            update(
                "stopping_connections",
                f"Stopping {len(active)} active VPN connection(s) before route activation",
            )
        try:
            self.containers.stop_named_many(settings, active)
            if active:
                update(
                    "waiting_for_connections",
                    "Verifying that every active VPN container has stopped",
                )
                self.containers.wait_stopped(settings, active)
        except Exception as error:
            restart_failures = self._restart(settings, stopped, update)
            detail = self._failure_detail(restart_failures)
            raise VpnHubError(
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
            if restart_failures:
                raise VpnHubError(
                    f"route activation failed ({apply_error}); previously active "
                    "connections also could not all be restarted"
                    f"{self._failure_detail(restart_failures)}"
                ) from apply_error
            raise apply_error
        if restart_failures:
            raise VpnHubError(
                "routes were activated, but previously active connections could not "
                f"all be restarted{self._failure_detail(restart_failures)}"
            )

        if applied is None:  # pragma: no cover - guarded by the branches above
            raise VpnHubError("route activation returned no result")
        result = applied.to_dict()
        result["restarted_connections"] = len(stopped)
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
                f"Restarting {len(clients)} previously active VPN connection(s)",
            )
        failures: list[str] = []
        for client in clients:
            try:
                self.connection_starter(settings, client, update)
            except Exception as error:
                failures.append(f"{client.name}: {error}")
        return failures

    @staticmethod
    def _failure_detail(failures: list[str]) -> str:
        return f" ({'; '.join(failures)})" if failures else ""
