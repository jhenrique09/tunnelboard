"""The host side of the seam: who creates the TUN and installs the routes.

`NativeServiceManager` already owns the sing-box process lifecycle, but the premise
that a TUN exists *in the host network namespace* was spread across `services.py`,
`route_apply.py` and the macOS helper rather than stated anywhere. Naming it turns
three platform situations into implementations instead of exceptions, and gives the
UI something to render that is not a platform check.

This contract is deliberately not called a driver. A tunnel driver wants maximum
isolation; a host TUN provider must have none. Naming them alike would hide the one
asymmetry that matters: a defect in a driver costs one client, a defect here costs
every application on the machine.
"""

from __future__ import annotations

import platform
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from .errors import TunnelBoardError
from .services import (
    LINUX_SERVICE_NAME,
    WINDOWS_SERVICE_NAME,
    NativeServiceInspection,
    ServiceSettings,
    native_service_manager,
)


@dataclass(frozen=True)
class HostTunCapabilities:
    """The two flags that each change something observable today.

    Nothing speculative is declared here. A flag earns its place when a provider
    would answer it differently *and* something depends on the answer; until then
    it is speculation encoded as schema and another branch to carry forever.
    """

    manages_system_resolver: bool
    requires_administrator_once: bool

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


@dataclass(frozen=True)
class HostTunProviderInfo:
    """What the API renders without knowing the platform."""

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
        code_kind = self.kind.replace("-", "_")
        return {
            "kind": self.kind,
            "label_code": f"host_tun.{code_kind}.label",
            "state": self.state,
            "message_code": f"host_tun.{code_kind}.{self.state}",
            "message_arguments": {},
            "fallback": self.message,
            "remediation_code": (
                f"host_tun.{code_kind}.remediation" if self.remediation else None
            ),
            "remediation_fallback": self.remediation,
            "ready": self.ready,
            "intercepts_host_applications": self.intercepts_host_applications,
            "capabilities": self.capabilities.to_dict(),
            "details": self.details,
        }


class HostTunProvider(Protocol):
    """Creates the TUN in the namespace of the applications to be intercepted.

    A provider is valid only if it satisfies both halves of the loopback locality
    clause at once: the TUN it creates is in the same network namespace as those
    applications, *and* it can reach the published driver endpoints on 127.0.0.1
    from that same namespace. Both, not either. That single clause is what rejects
    running sing-box inside the Docker Desktop or OrbStack VM, which would satisfy
    the second and intercept the VM rather than the host.
    """

    kind: str
    label: str
    capabilities: HostTunCapabilities
    intercepts_host_applications: bool

    def inspect(self) -> HostTunProviderInfo: ...

    def activate(self) -> None: ...

    def deactivate(self) -> None: ...


class _ServiceBackedProvider:
    """Shared body for the three providers that wrap a native service manager."""

    kind = "unknown"
    label = "Host routing"
    capabilities = HostTunCapabilities(False, False)
    intercepts_host_applications = True

    def __init__(self, settings: ServiceSettings, *, runner=None) -> None:
        self.settings = settings
        self._manager = (
            native_service_manager(settings, runner=runner)
            if runner is not None
            else native_service_manager(settings)
        )

    def inspect(self) -> HostTunProviderInfo:
        try:
            inspection = self._manager.inspect()
        except TunnelBoardError as error:
            return self._info(
                NativeServiceInspection("failed", str(error), None, {})
            )
        return self._info(inspection)

    def _info(self, inspection: NativeServiceInspection) -> HostTunProviderInfo:
        details = dict(inspection.details)
        if not self.capabilities.manages_system_resolver:
            # Stated rather than left to fail silently: the resolver is a separate
            # control plane from the packet path, so a provider that cannot manage
            # it means tunnel-only names will not resolve even when routing works.
            details["resolver_warning_code"] = "host_tun.resolver.unmanaged"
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

    def activate(self) -> None:
        self._manager.restart()

    def deactivate(self) -> None:
        self._manager.stop()


class MacOSHelperProvider(_ServiceBackedProvider):
    """The current restricted root helper, expressed as a provider unchanged.

    The `/etc/resolver` handling it already does becomes a declared capability here
    rather than a macOS special case in shared code.
    """

    kind = "macos-privileged-helper"
    label = "macOS privileged routing helper"
    capabilities = HostTunCapabilities(
        manages_system_resolver=True, requires_administrator_once=True
    )


class LinuxSystemdProvider(_ServiceBackedProvider):
    kind = "linux-systemd"
    label = f"systemd unit {LINUX_SERVICE_NAME}"
    capabilities = HostTunCapabilities(
        manages_system_resolver=False,
        # The unit is provisioned by the operator outside TunnelBoard, so there is no
        # elevation flow for the setup screen to explain.
        requires_administrator_once=False,
    )


class WindowsServiceProvider(_ServiceBackedProvider):
    kind = "windows-service"
    label = f"Windows service {WINDOWS_SERVICE_NAME}"
    capabilities = HostTunCapabilities(
        manages_system_resolver=False, requires_administrator_once=True
    )


class UnsupportedProvider:
    """No provider exists here, and the UI should say so rather than guess."""

    kind = "unsupported"
    label = "Unsupported platform"
    capabilities = HostTunCapabilities(False, False)
    intercepts_host_applications = False

    def __init__(self, system: str) -> None:
        self.system = system

    def inspect(self) -> HostTunProviderInfo:
        return HostTunProviderInfo(
            kind=self.kind,
            label=self.label,
            state="unsupported",
            message=f"TunnelBoard has no host TUN provider for {self.system}",
            remediation="Use macOS, Linux, or Windows.",
            intercepts_host_applications=False,
            capabilities=self.capabilities,
            details={"platform": self.system},
        )

    def activate(self) -> None:
        raise TunnelBoardError(f"no host TUN provider exists for {self.system}")

    def deactivate(self) -> None:
        raise TunnelBoardError(f"no host TUN provider exists for {self.system}")


def host_tun_provider(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    runner=None,
) -> HostTunProvider:
    selected = system or platform.system()
    if selected == "Darwin":
        return MacOSHelperProvider(settings, runner=runner)
    if selected == "Linux":
        return LinuxSystemdProvider(settings, runner=runner)
    if selected == "Windows":
        return WindowsServiceProvider(settings, runner=runner)
    return UnsupportedProvider(selected)
