# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read-only prerequisite diagnostics."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from .core import (
    Settings,
    load_settings,
    interface_networks_inspectable,
    local_interface_networks,
)
from .app_paths import ApplicationPaths, DEFAULT_PATHS, RuntimeEnvironment
from .credentials import CredentialStore, CredentialStoreReadiness, create_credential_store
from .errors import TunnelBoardError
from .preferences import unavailable_page_enabled as read_unavailable_page_preference
from .localization import effective_locale, localize, message
from .runtime import RuntimeAdapter, inspect_runtime_availability, resolve_runtime
from .routing_service import verify_resources
from .services import native_service_logs, native_service_manager


@dataclass(frozen=True)
class CheckResult:
    id: str
    status: str
    required: bool
    message: str
    remediation: str | None = None
    detected_version: str | None = None
    expected_version: str | None = None
    details: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        arguments = {
            key: value
            for key, value in (
                ("detected_version", self.detected_version),
                ("expected_version", self.expected_version),
            )
            if value is not None
        }
        return {
            "id": self.id,
            "status": self.status,
            "required": self.required,
            "message_code": f"prerequisite.check.{self.id}.{self.status}",
            "message_arguments": arguments,
            "fallback": self.message,
            "remediation_code": (
                f"prerequisite.check.{self.id}.remediation"
                if self.remediation
                else None
            ),
            "remediation_fallback": self.remediation,
            "detected_version": self.detected_version,
            "expected_version": self.expected_version,
            "details": self.details,
        }


@dataclass(frozen=True)
class PrerequisiteReport:
    platform: str
    architecture: str
    checks: tuple[CheckResult, ...]
    runtime: dict[str, object] | None = None

    @property
    def ready(self) -> bool:
        blocking = {"stopped", "missing", "incompatible", "not_checked"}
        return not any(check.required and check.status in blocking for check in self.checks)

    @property
    def exit_code(self) -> int:
        return 0 if self.ready else 1

    def to_dict(self) -> dict[str, object]:
        return {
            "platform": self.platform,
            "architecture": self.architecture,
            "ready": self.ready,
            "runtime": self.runtime,
            "checks": [check.to_dict() for check in self.checks],
        }


CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
RuntimeResolver = Callable[[str], RuntimeAdapter]


def command_runner(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(arguments, 127, stdout="", stderr=str(error))


def _port_available(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as stream:
        if os.name != "nt":
            # A port whose last connection is in TIME_WAIT is free for a listener,
            # which sets this option too. Linux refuses the bind without it. On
            # Windows the option would let the bind take a port in use.
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            stream.bind((host, port))
            return True
        except OSError:
            return False


def _container_publishes_port(
    runtime: RuntimeAdapter,
    container: str,
    host_port: int,
    runner: CommandRunner,
) -> bool:
    expected_project = container
    labels_result = runner(runtime.container_labels_command(container))
    if labels_result.returncode != 0:
        return False
    try:
        labels = json.loads(labels_result.stdout)
    except json.JSONDecodeError:
        return False
    if not isinstance(labels, dict) or not any(
        labels.get(key) == expected_project
        for key in (
            "com.docker.compose.project",
            "io.podman.compose.project",
        )
    ):
        return False
    result = runner(runtime.published_port_command(container, 1080))
    if result.returncode != 0:
        return False
    return any(
        match and int(match.group(1)) == host_port
        for line in result.stdout.splitlines()
        if (match := re.search(r":(\d+)\s*$", line))
    )


def _runtime_metadata(runtime: RuntimeAdapter) -> dict[str, object]:
    return {
        "kind": runtime.kind,
        "provider": runtime.provider,
        "executable": runtime.executable,
        "client_version": runtime.client_version,
        "server_version": runtime.server_version,
        "compose_version": runtime.compose_version,
    }


def check_prerequisites(
    config_path: Path,
    runtime_preference: str = "auto",
    runner: CommandRunner = command_runner,
    runtime_resolver: RuntimeResolver | None = None,
    credential_store: CredentialStore | None = None,
    paths: ApplicationPaths | None = None,
    unavailable_page_enabled: bool | None = None,
) -> PrerequisiteReport:
    checks: list[CheckResult] = []
    project_root = config_path.resolve().parent
    selected_paths = paths or ApplicationPaths(
        RuntimeEnvironment.CHECKOUT,
        DEFAULT_PATHS.resources_root,
        project_root,
    )
    system = platform.system()
    architecture = platform.machine()

    vault = credential_store or create_credential_store()
    vault_state = vault.readiness()
    vault_ready = vault_state is CredentialStoreReadiness.AVAILABLE
    checks.append(
        CheckResult(
            "credential_vault",
            "ready" if vault_ready else "missing",
            True,
            (
                "Operating-system credential vault is available"
                if vault_ready
                else f"Secure credential storage is unavailable ({vault_state.value})"
            ),
            (
                None
                if vault_ready
                else "Install the credentials dependency and make the current user's "
                "native credential service available; TunnelBoard will not install or start it."
            ),
            details={"state": vault_state.value},
        )
    )

    if system in {"Darwin", "Linux", "Windows"}:
        checks.append(CheckResult("platform", "ready", True, f"Supported platform: {system}"))
    else:
        checks.append(
            CheckResult(
                "platform",
                "incompatible",
                True,
                f"Unsupported platform: {system}",
                "Use macOS, Linux, or Windows.",
            )
        )

    python_version = ".".join(str(part) for part in sys.version_info[:3])
    python_ready = sys.version_info >= (3, 11)
    checks.append(
        CheckResult(
            "python",
            "ready" if python_ready else "incompatible",
            True,
            f"Python {python_version} detected",
            None if python_ready else "Install Python 3.11 or newer.",
            detected_version=python_version,
            expected_version=">=3.11",
        )
    )

    writable = os.access(project_root, os.R_OK | os.W_OK) and os.access(
        project_root / "clients", os.R_OK | os.W_OK
    )
    checks.append(
        CheckResult(
            "local_storage",
            "ready" if writable else "incompatible",
            True,
            "Local TunnelBoard storage is writable" if writable else "Local TunnelBoard storage is not writable",
            None if writable else f"Grant read/write access to {project_root}.",
        )
    )
    free = shutil.disk_usage(project_root).free
    disk_ready = free >= 1024 * 1024 * 1024
    checks.append(
        CheckResult(
            "disk_space",
            "ready" if disk_ready else "warning",
            False,
            f"{free // (1024 * 1024)} MiB available",
            None if disk_ready else "Free at least 1 GiB before pulling container images.",
            details={"free_bytes": free},
        )
    )

    try:
        settings = load_settings(config_path)
        checks.append(CheckResult("configuration", "ready", True, "clients.json is valid"))
    except TunnelBoardError as error:
        checks.append(
            CheckResult("configuration", "incompatible", True, str(error), "Fix clients.json and run check again.")
        )
        settings = None

    runtime: RuntimeAdapter | None = None
    resolver = runtime_resolver or (lambda preference: resolve_runtime(preference))
    runtime_preference = (
        runtime_preference
        if runtime_preference != "auto"
        else (settings.container_runtime if settings else "auto")
    )
    availability, runtime = inspect_runtime_availability(
        runtime_preference, resolver
    )
    if runtime is not None:
        checks.append(
            CheckResult(
                "container_runtime",
                "ready",
                True,
                f"{runtime.provider} is ready through {runtime.kind}",
                detected_version=runtime.server_version or runtime.client_version,
                details=_runtime_metadata(runtime),
            )
        )
    else:
        checks.append(
            CheckResult(
                "container_runtime",
                availability.state,
                True,
                availability.message,
                availability.remediation,
                details=availability.to_dict(),
            )
        )

    try:
        resource_catalogue = verify_resources(selected_paths)
    except TunnelBoardError as error:
        checks.append(
            CheckResult(
                "routing_service_resources",
                "missing",
                True,
                str(error),
                "Use a complete TunnelBoard desktop build for this platform.",
            )
        )
    else:
        checks.append(
            CheckResult(
                "routing_service_resources",
                "ready",
                True,
                "Bundled routing service and sing-box resources are verified",
                details={
                    "service_version": resource_catalogue["routing_service"]["version"],
                    "sing_box_version": resource_catalogue["sing_box"]["version"],
                },
            )
        )

    native_service_running = False
    if settings:
        try:
            service = native_service_manager(
                settings,
                system=system,
                runner=runner,
                paths=selected_paths,
            ).inspect()
            native_service_running = service.status == "ready"
            last_error = native_service_logs(settings, paths=selected_paths).last_error
            checks.append(
                CheckResult(
                    "sing_box_service",
                    (
                        "incompatible"
                        if service.status in {"stopped", "failed", "outdated"}
                        else service.status
                    ),
                    True,
                    service.message,
                    service.remediation,
                    details={
                        **service.details,
                        "service_state": {
                            "ready": "running",
                            "missing": "not_configured",
                            "stopped": "stopped",
                            "failed": "failed",
                            "outdated": "outdated",
                        }[service.status],
                        "config": str(settings.install_path),
                        **({"last_error": last_error} if last_error else {}),
                    },
                )
            )
        except TunnelBoardError as error:
            checks.append(
                CheckResult(
                    "sing_box_service",
                    "incompatible",
                    True,
                    str(error),
                    "Use a supported native service platform.",
                    details={"service_state": "failed"},
                )
            )

    if settings:
        host, port_text = settings.clash_api.rsplit(":", 1)
        ports = [("clash_api", host, int(port_text), None)]
        ports.extend(
            (
                f"socks_{client.name}",
                "127.0.0.1",
                client.socks_port,
                f"tunnelboard-{client.name}",
            )
            for client in settings.clients
        )
        unavailable: list[str] = []
        managed: list[str] = []
        for name, port_host, port, container in ports:
            binding = f"{name}={port_host}:{port}"
            if _port_available(port_host, port):
                continue
            if name == "clash_api" and native_service_running:
                managed.append(binding)
            elif (
                runtime is not None
                and container is not None
                and _container_publishes_port(runtime, container, port, runner)
            ):
                managed.append(binding)
            else:
                unavailable.append(binding)
        checks.append(
            CheckResult(
                "local_ports",
                "ready" if not unavailable else "incompatible",
                True,
                (
                    "Required loopback ports are available"
                    if not managed and not unavailable
                    else "TunnelBoard already owns: " + ", ".join(managed)
                    if not unavailable
                    else "Ports already in use: " + ", ".join(unavailable)
                ),
                None if not unavailable else "Stop the conflicting process or change the configured port/index.",
                details={
                    "managed_bindings": managed,
                    "conflicts": unavailable,
                },
            )
        )
        if unavailable_page_enabled is None:
            unavailable_page_enabled = read_unavailable_page_preference(
                selected_paths.preferences
            )
        if settings.clients and unavailable_page_enabled:
            # The page is a courtesy, so its port is a warning and never blocks:
            # without it routed websites keep their previous behavior.
            page_host, page_port_text = settings.unavailable_page.rsplit(":", 1)
            page_port = int(page_port_text)
            page_free = _port_available(page_host, page_port) or native_service_running
            checks.append(
                CheckResult(
                    "unavailable_page_port",
                    "ready" if page_free else "warning",
                    False,
                    (
                        f"The unavailable page port {page_port} is available"
                        if page_free
                        else f"The unavailable page port {page_port} is already in use"
                    ),
                    None
                    if page_free
                    else "Stop the conflicting process, set sing_box.unavailable_page "
                    "to a free port, or turn the unavailable page off in Settings.",
                    details={"binding": settings.unavailable_page},
                )
            )
        if not interface_networks_inspectable():
            # Windows (and a host without the listing tool) cannot be inspected
            # here. Saying "ready" would claim a check that never ran.
            for check_id, subject in (
                ("tun_network", f"TUN network {settings.tun_address.network}"),
                ("vpn_route_networks", "VPN routes"),
            ):
                checks.append(
                    CheckResult(
                        check_id,
                        "not_checked",
                        False,
                        f"{subject} could not be compared with this host's networks",
                        "Confirm that no local network overlaps it.",
                    )
                )
        else:
            interface_networks = local_interface_networks()
            overlaps = []
            for network in interface_networks:
                if (
                    network.version == settings.tun_address.network.version
                    and network.overlaps(settings.tun_address.network)
                ):
                    if (
                        system == "Darwin"
                        and native_service_running
                        and network.subnet_of(settings.tun_address.network)
                    ):
                        continue
                    overlaps.append(str(network))
            checks.append(
                CheckResult(
                    "tun_network",
                    "ready" if not overlaps else "incompatible",
                    True,
                    f"TUN network {settings.tun_address.network} is available" if not overlaps else f"TUN network overlaps {', '.join(overlaps)}",
                    None if not overlaps else "Choose a non-overlapping sing_box.tun_address.",
                )
            )
            route_overlaps = [
                {
                    "client": client.name,
                    "route": str(route),
                    "local_network": str(network),
                }
                for client in settings.clients
                for route in client.subnets
                for network in interface_networks
                if route.version == network.version and route.overlaps(network)
            ]
            overlapping_route_count = len(
                {(overlap["client"], overlap["route"]) for overlap in route_overlaps}
            )
            if overlapping_route_count == 1:
                route_overlap_message = (
                    "1 VPN route overlaps a network attached to this host"
                )
            elif overlapping_route_count:
                route_overlap_message = (
                    f"{overlapping_route_count} VPN routes overlap networks attached "
                    "to this host"
                )
            else:
                route_overlap_message = (
                    "VPN routes do not overlap networks attached to this host"
                )
            checks.append(
                CheckResult(
                    "vpn_route_networks",
                    "warning" if route_overlaps else "ready",
                    False,
                    route_overlap_message,
                    (
                        "Use a local DNS alias for an exact TCP destination, or a domain "
                        "route when available. Direct IP ranges cannot be disambiguated."
                        if route_overlaps
                        else None
                    ),
                    details={
                        "local_networks": sorted({str(network) for network in interface_networks}),
                        "overlaps": route_overlaps,
                    },
                )
            )


    return PrerequisiteReport(
        platform=system,
        architecture=architecture,
        checks=tuple(checks),
        runtime=_runtime_metadata(runtime) if runtime else None,
    )


def human_report(report: PrerequisiteReport, locale: str = "system") -> str:
    selected_locale = effective_locale(locale)
    text = lambda code, **arguments: localize(message(code, **arguments), selected_locale)
    labels = {
        status: text(f"prerequisite.status.{status}")
        for status in (
            "ready",
            "stopped",
            "warning",
            "missing",
            "incompatible",
            "not_checked",
        )
    }
    lines = [text("prerequisite.report_title", platform=report.platform, architecture=report.architecture)]
    for check in report.checks:
        lines.append(
            f"[{labels[check.status]:7}] "
            + text(
                "prerequisite.report_check",
                check=check.id,
                status=text(f"prerequisite.status.{check.status}"),
            )
        )
        if check.remediation and check.status != "ready":
            lines.append("          " + text("prerequisite.report_review"))
    lines.append(
        text(
            "prerequisite.report_overall_ready"
            if report.ready
            else "prerequisite.report_overall_not_ready"
        )
    )
    return "\n".join(lines)


def json_report(report: PrerequisiteReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
