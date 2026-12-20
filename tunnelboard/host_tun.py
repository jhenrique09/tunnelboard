# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Host TUN provider backed by the cross-platform native routing service."""

from __future__ import annotations

import platform
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from .app_paths import ApplicationPaths
from .errors import TunnelBoardError
from .services import NativeServiceInspection, ServiceSettings, native_service_manager


@dataclass(frozen=True)
class HostTunCapabilities:
    manages_system_resolver: bool
    can_install: bool
    can_update: bool
    can_uninstall: bool
    requires_elevation: bool
    resolver_mode: str

    def to_dict(self) -> dict[str, bool | str]:
        return asdict(self)


@dataclass(frozen=True)
class HostTunProviderInfo:
    kind: str
    label: str
    state: str
    message: str
    remediation: str | None
    intercepts_host_applications: bool
    capabilities: HostTunCapabilities
    details: dict[str, Any]

    @property
    def ready(self) -> bool:
        return self.state == "ready"

    def to_dict(self) -> dict[str, Any]:
        # Every catalogue key named here exists: an unsupported platform has its
        # own label and state message rather than routing-service ones.
        unsupported = self.kind == "unsupported"
        return {
            "kind": self.kind,
            "label_code": (
                "host_tun.unsupported.label" if unsupported else "host_tun.routing_service.label"
            ),
            "state": self.state,
            "message_code": (
                "host_tun.state.unsupported"
                if unsupported
                else f"host_tun.routing_service.{self.state}"
            ),
            "message_arguments": {},
            "fallback": self.message,
            "remediation_code": (
                ("host_tun.remediation" if unsupported else "host_tun.routing_service.remediation")
                if self.remediation
                else None
            ),
            "remediation_fallback": self.remediation,
            "ready": self.ready,
            "intercepts_host_applications": self.intercepts_host_applications,
            "capabilities": self.capabilities.to_dict(),
            "details": self.details,
        }


class HostTunProvider(Protocol):
    kind: str
    label: str
    capabilities: HostTunCapabilities
    intercepts_host_applications: bool

    def inspect(self) -> HostTunProviderInfo: ...

    def install(self) -> None: ...

    def activate(self) -> None: ...

    def deactivate(self) -> None: ...

    def uninstall(self) -> None: ...


def _capabilities(system: str) -> HostTunCapabilities:
    resolver_modes = {
        "Darwin": "darwin-resolver-files",
        "Linux": "systemd-resolved",
        "Windows": "windows-nrpt",
    }
    return HostTunCapabilities(
        manages_system_resolver=True,
        can_install=True,
        can_update=True,
        can_uninstall=True,
        requires_elevation=True,
        resolver_mode=resolver_modes[system],
    )


class RoutingServiceProvider:
    label = "TunnelBoard Routing Service"
    intercepts_host_applications = True

    def __init__(
        self,
        settings: ServiceSettings,
        *,
        system: str,
        runner=None,
        paths: ApplicationPaths | None = None,
    ) -> None:
        self.system = system
        self.kind = {
            "Darwin": "macos-launchd",
            "Linux": "linux-systemd",
            "Windows": "windows-scm",
        }[system]
        self.capabilities = _capabilities(system)
        manager_arguments: dict[str, Any] = {"system": system, "paths": paths}
        if runner is not None:
            manager_arguments["runner"] = runner
        self._manager = native_service_manager(settings, **manager_arguments)

    def inspect(self) -> HostTunProviderInfo:
        try:
            inspection = self._manager.inspect()
        except TunnelBoardError as error:
            inspection = NativeServiceInspection("failed", str(error), None, {})
        details = dict(inspection.details)
        if self.system == "Windows" and (
            details.get("resolver_policy_state") == "blocked"
            or details.get("last_exit_category") == "resolver_policy"
        ):
            details["resolver_warning_code"] = "host_tun.resolver.windows_policy"
        return HostTunProviderInfo(
            kind=self.kind,
            label=self.label,
            state=inspection.status,
            message=inspection.message,
            remediation=inspection.remediation,
            intercepts_host_applications=self.intercepts_host_applications,
            capabilities=self.capabilities,
            details=details,
        )

    def install(self) -> None:
        self._manager.install()

    def activate(self) -> None:
        self._manager.restart()

    def deactivate(self) -> None:
        self._manager.stop()

    def uninstall(self) -> None:
        self._manager.uninstall()


class UnsupportedProvider:
    kind = "unsupported"
    label = "Unsupported platform"
    capabilities = HostTunCapabilities(False, False, False, False, False, "unsupported")
    intercepts_host_applications = False

    def __init__(self, system: str) -> None:
        self.system = system

    def inspect(self) -> HostTunProviderInfo:
        return HostTunProviderInfo(
            kind=self.kind,
            label=self.label,
            state="unsupported",
            message=f"TunnelBoard has no host TUN provider for {self.system}",
            remediation="Use a supported desktop target.",
            intercepts_host_applications=False,
            capabilities=self.capabilities,
            details={"platform": self.system},
        )

    def install(self) -> None:
        raise TunnelBoardError(f"no host TUN provider exists for {self.system}")

    activate = install
    deactivate = install
    uninstall = install


def host_tun_provider(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    runner=None,
    paths: ApplicationPaths | None = None,
) -> HostTunProvider:
    selected = system or platform.system()
    if selected in {"Darwin", "Linux", "Windows"}:
        return RoutingServiceProvider(
            settings,
            system=selected,
            runner=runner,
            paths=paths,
        )
    return UnsupportedProvider(selected)
