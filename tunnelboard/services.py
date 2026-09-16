# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Cross-platform management for the TunnelBoard Routing Service."""

from __future__ import annotations

import json
import platform
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Literal, Protocol, Sequence

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .errors import TunnelBoardError
from .routing_service import (
    SERVICE_PROTOCOL_VERSION,
    RoutingServiceClient,
    expected_service_version,
    installation_marker_path,
    install_routing_service,
    uninstall_routing_service,
)


DARWIN_SERVICE_NAME = "app.tunnelboard.routing-service"
LINUX_SERVICE_NAME = "tunnelboard-routing.service"
WINDOWS_SERVICE_NAME = "TunnelBoardRoutingService"
DEFAULT_SERVICE_LOG_TAIL = 500
MAX_SERVICE_LOG_TAIL = 2000
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


@dataclass(frozen=True)
class NativeServiceInspection:
    status: Literal["ready", "missing", "stopped", "failed", "outdated"]
    message: str
    remediation: str | None
    details: dict[str, Any]


@dataclass(frozen=True)
class NativeServiceLogs:
    tail: int
    output: str
    last_error: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class ServiceSettings(Protocol):
    source: Path
    sing_box_version: str
    install_path: Path


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def _run(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(arguments, 127, "", str(error))


def native_service_logs(
    settings: ServiceSettings,
    tail: int = DEFAULT_SERVICE_LOG_TAIL,
    *,
    client: RoutingServiceClient | None = None,
    paths: ApplicationPaths | None = None,
) -> NativeServiceLogs:
    if not 1 <= tail <= MAX_SERVICE_LOG_TAIL:
        raise TunnelBoardError(
            f"service log tail must be between 1 and {MAX_SERVICE_LOG_TAIL}"
        )
    selected = client or RoutingServiceClient(settings, paths=paths or DEFAULT_PATHS)
    try:
        logs = selected.logs(tail)
    except TunnelBoardError as error:
        if installation_marker_path(settings).is_file():
            return NativeServiceLogs(tail, "", str(error))
        return NativeServiceLogs(tail, "", None)
    return NativeServiceLogs(
        tail,
        ANSI_ESCAPE_RE.sub("", str(logs.get("output") or "")),
        str(logs["last_error"]) if logs.get("last_error") else None,
    )


class NativeServiceManager(Protocol):
    def install(self) -> None: ...

    def restart(self) -> None: ...

    def stop(self) -> None: ...

    def uninstall(self) -> None: ...

    def state(self) -> str: ...

    def inspect(self) -> NativeServiceInspection: ...


def _provider_kind(system: str) -> str:
    return {
        "Darwin": "macos-launchd",
        "Linux": "linux-systemd",
        "Windows": "windows-scm",
    }.get(system, "unsupported")


def _provider_name(system: str) -> str:
    return {
        "Darwin": DARWIN_SERVICE_NAME,
        "Linux": LINUX_SERVICE_NAME,
        "Windows": WINDOWS_SERVICE_NAME,
    }.get(system, system)


def _authorization(system: str) -> str:
    return {
        "Darwin": "macos_administrator",
        "Linux": "polkit",
        "Windows": "uac",
    }.get(system, "unsupported")


def _resolver_mode(system: str) -> str:
    return {
        "Darwin": "darwin-resolver-files",
        "Linux": "systemd-resolved",
        "Windows": "windows-nrpt",
    }.get(system, "unsupported")


class RoutingServiceManager:
    def __init__(
        self,
        settings: ServiceSettings,
        *,
        system: str | None = None,
        runner: Runner = _run,
        client: RoutingServiceClient | None = None,
        installer=install_routing_service,
        uninstaller=uninstall_routing_service,
        paths: ApplicationPaths | None = None,
    ) -> None:
        self.settings = settings
        self.system = system or platform.system()
        self.runner = runner
        self.paths = paths or DEFAULT_PATHS
        self.client = client or RoutingServiceClient(
            settings, system=self.system, paths=self.paths
        )
        self.installer = installer
        self.uninstaller = uninstaller

    def install(self) -> None:
        self.client = self.installer(
            self.settings,
            runner=self.runner,
            system=self.system,
            paths=self.paths,
        )

    def restart(self) -> None:
        if not self.settings.install_path.is_file():
            raise TunnelBoardError(
                f"sing-box configuration is not installed at {self.settings.install_path}"
            )
        if self.settings.install_path.is_symlink():
            raise TunnelBoardError(
                f"refusing to apply symlinked sing-box configuration: {self.settings.install_path}"
            )
        if not self.client.available():
            raise TunnelBoardError(
                "the routing service must be installed or updated explicitly before routes are applied"
            )
        try:
            document = json.loads(
                self.settings.install_path.read_text(encoding="utf-8")
            )
        except json.JSONDecodeError as error:
            raise TunnelBoardError(
                "installed sing-box configuration is invalid"
            ) from error
        if not isinstance(document, dict):
            raise TunnelBoardError("installed sing-box configuration must be an object")
        self.client.apply(document)

    def stop(self) -> None:
        if self.client.installed_version() is not None:
            self.client.stop()

    def uninstall(self) -> None:
        self.uninstaller(
            self.settings,
            runner=self.runner,
            system=self.system,
            paths=self.paths,
        )

    def state(self) -> str:
        return self.inspect().message

    def _details(self) -> dict[str, Any]:
        return {
            "kind": _provider_kind(self.system),
            "name": _provider_name(self.system),
            "service_protocol_version": SERVICE_PROTOCOL_VERSION,
            "expected_service_version": expected_service_version(self.paths),
            "authorization": _authorization(self.system),
            "requires_elevation": True,
            "can_install": True,
            "can_update": True,
            "can_uninstall": True,
            "resolver_mode": _resolver_mode(self.system),
        }

    def inspect(self) -> NativeServiceInspection:
        details = self._details()
        marker_exists = installation_marker_path(self.settings).is_file()
        try:
            ping = self.client.ping()
        except TunnelBoardError:
            return NativeServiceInspection(
                "failed" if marker_exists else "missing",
                (
                    "The TunnelBoard Routing Service is unavailable"
                    if marker_exists
                    else "The TunnelBoard Routing Service is not installed"
                ),
                (
                    "Repair the routing service with explicit native authorization."
                    if marker_exists
                    else "Install the routing service with explicit native authorization."
                ),
                details,
            )
        installed = str(ping.get("service_version") or "unknown")
        protocol_version = ping.get("service_protocol_version")
        details.update(
            {
                "service_version": installed,
                "installed_service_protocol_version": protocol_version,
            }
        )
        if (
            installed != expected_service_version(self.paths)
            or protocol_version != SERVICE_PROTOCOL_VERSION
        ):
            return NativeServiceInspection(
                "outdated",
                "The installed routing service is incompatible with this TunnelBoard build",
                "Update the routing service with explicit native authorization.",
                details,
            )
        try:
            status = self.client.status()
        except TunnelBoardError:
            return NativeServiceInspection(
                "failed",
                "The TunnelBoard Routing Service could not report status",
                "Repair the routing service with explicit native authorization.",
                details,
            )
        details.update(status)
        routing_active = status.get("routing_state") == "active"
        endpoint_ready = status.get("endpoint_ready") is True
        if routing_active and endpoint_ready:
            return NativeServiceInspection(
                "ready",
                "The routing service is ready and routing is active",
                None,
                details,
            )
        if status.get("last_exit_category"):
            if status.get("last_exit_category") == "resolver_policy":
                return NativeServiceInspection(
                    "failed",
                    "Windows DNS policy prevents domain-based route activation",
                    "Ask the system administrator to allow local NRPT rules, or use only IP and CIDR routes.",
                    details,
                )
            return NativeServiceInspection(
                "failed",
                "The routing service is installed but routing failed",
                "Review routing-service logs, then apply the saved routes again.",
                details,
            )
        return NativeServiceInspection(
            "stopped",
            "The routing service is ready and routing is inactive",
            "Apply or start routing without reinstalling the service.",
            details,
        )


def native_service_manager(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    runner: Runner = _run,
    paths: ApplicationPaths | None = None,
) -> RoutingServiceManager:
    selected = system or platform.system()
    if selected not in {"Darwin", "Linux", "Windows"}:
        raise TunnelBoardError(f"unsupported native service platform: {selected}")
    return RoutingServiceManager(
        settings,
        system=selected,
        runner=runner,
        paths=paths,
    )


def uninstall_native_service(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    paths: ApplicationPaths | None = None,
) -> None:
    native_service_manager(settings, system=system, paths=paths).uninstall()
