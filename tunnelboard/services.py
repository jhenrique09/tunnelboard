"""Native service management for the pinned sing-box runtime."""

from __future__ import annotations

import platform
import re
import subprocess
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Literal, Protocol, Sequence

from .errors import TunnelBoardError
from .macos_helper import (
    HELPER_VERSION,
    MacOSHelperClient,
    helper_marker_path,
    install_macos_privileged_helper,
    uninstall_macos_privileged_helper,
)


LINUX_SERVICE_NAME = "tunnelboard-sing-box.service"
WINDOWS_SERVICE_NAME = "TunnelBoardSingBox"
DEFAULT_SERVICE_LOG_TAIL = 500
MAX_SERVICE_LOG_TAIL = 2000
MAX_SERVICE_LOG_CHARACTERS = 512 * 1024
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# sing-box writes every level to stderr and leaves stdout empty, so one file holds
# the whole stream in real chronological order on every platform.
SERVICE_LOG_NAME = "sing-box.log"


@dataclass(frozen=True)
class NativeServiceInspection:
    status: Literal["ready", "missing", "stopped", "failed", "outdated"]
    message: str
    remediation: str | None
    details: dict[str, str]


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


def _read_log_tail(path: Path, tail: int) -> str:
    try:
        if path.is_symlink():
            raise TunnelBoardError(f"refusing to read symlinked service log: {path}")
        with path.open(encoding="utf-8", errors="replace") as stream:
            lines = deque(stream, maxlen=tail)
    except FileNotFoundError:
        return ""
    output = "\n".join(
        ANSI_ESCAPE_RE.sub("", line.rstrip("\r\n")) for line in lines
    )
    if len(output) > MAX_SERVICE_LOG_CHARACTERS:
        output = (
            "[Earlier native service log output omitted by TunnelBoard]\n"
            + output[-MAX_SERVICE_LOG_CHARACTERS:]
        )
    return output


def native_service_logs(
    settings: ServiceSettings,
    tail: int = DEFAULT_SERVICE_LOG_TAIL,
) -> NativeServiceLogs:
    if not 1 <= tail <= MAX_SERVICE_LOG_TAIL:
        raise TunnelBoardError(
            f"service log tail must be between 1 and {MAX_SERVICE_LOG_TAIL}"
        )
    if platform.system() == "Darwin":
        client = MacOSHelperClient(settings)
        try:
            if client.available():
                logs = client.logs(tail)
                return NativeServiceLogs(
                    tail,
                    str(logs.get("output") or ""),
                    str(logs["last_error"]) if logs.get("last_error") else None,
                )
        except TunnelBoardError as error:
            if helper_marker_path(settings).is_file():
                return NativeServiceLogs(tail, "", str(error))
        if helper_marker_path(settings).is_file():
            return NativeServiceLogs(
                tail,
                "",
                "the macOS privileged routing helper is not available",
            )
    # Elsewhere an operator-provisioned unit owns the redirection and is expected to
    # send both streams to this one file.
    output = _read_log_tail(
        settings.source.parent / "data/logs" / SERVICE_LOG_NAME, tail
    )
    last_error = next(
        (
            line
            for line in reversed(
                [line.strip() for line in output.splitlines() if line.strip()]
            )
            if "FATAL" in line.upper() or "ERROR" in line.upper()
        ),
        None,
    )
    return NativeServiceLogs(tail, output, last_error)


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
        return subprocess.CompletedProcess(arguments, 127, stdout="", stderr=str(error))


def _checked(runner: Runner, arguments: Sequence[str], action: str) -> None:
    result = runner(arguments)
    if result.returncode == 0:
        return
    detail = (result.stderr or result.stdout or "unknown service error").strip()
    raise TunnelBoardError(f"{action} failed: {detail}")


class NativeServiceManager(Protocol):
    def restart(self) -> None: ...

    def stop(self) -> None: ...

    def state(self) -> str: ...

    def inspect(self) -> NativeServiceInspection: ...


class MacOSPrivilegedService:
    def __init__(
        self,
        settings: ServiceSettings,
        *,
        runner: Runner = _run,
        client: MacOSHelperClient | None = None,
        installer=install_macos_privileged_helper,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.client = client or MacOSHelperClient(settings)
        self.installer = installer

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
            self.client = self.installer(self.settings, runner=self.runner)
        self.client.apply(self.settings.install_path.read_text(encoding="utf-8"))

    def stop(self) -> None:
        if self.client.available():
            self.client.stop()

    def state(self) -> str:
        return self.inspect().message

    def inspect(self) -> NativeServiceInspection:
        marker_exists = helper_marker_path(self.settings).is_file()
        if not self.client.available():
            installed = self.client.installed_version()
            if installed is not None:
                # It answers, just not with the version this build speaks. That is
                # a reinstall, not a repair, and the operator should see why.
                return NativeServiceInspection(
                    "outdated",
                    f"The privileged routing helper is version {installed}, but this "
                    f"TunnelBoard build requires version {HELPER_VERSION}",
                    "Set up the routing service again to update the privileged helper.",
                    {
                        "kind": "privileged_helper",
                        "name": "com.tunnelboard.helper",
                        "helper_required": "true",
                        "authorization": "administrator_once",
                        "helper_version": installed,
                        "expected_helper_version": HELPER_VERSION,
                    },
                )
            return NativeServiceInspection(
                "failed" if marker_exists else "missing",
                (
                    "The TunnelBoard privileged routing helper is unavailable"
                    if marker_exists
                    else "The TunnelBoard privileged routing helper is not installed"
                ),
                (
                    "Set up the routing service again to repair the privileged helper."
                    if marker_exists
                    else "Set up the routing service and approve the macOS administrator prompt."
                ),
                {
                    "kind": "privileged_helper",
                    "name": "com.tunnelboard.helper",
                    "helper_required": "true",
                    "authorization": "administrator_once",
                },
            )
        try:
            status = self.client.status()
        except TunnelBoardError as error:
            return NativeServiceInspection(
                "failed",
                f"The TunnelBoard privileged routing helper could not report status: {error}",
                "Set up the routing service again to repair the privileged helper.",
                {
                    "kind": "privileged_helper",
                    "name": "com.tunnelboard.helper",
                    "helper_required": "true",
                    "authorization": "administrator_once",
                },
            )
        details = {
            "kind": "privileged_helper",
            "name": "com.tunnelboard.helper",
            "helper_required": "true",
            "authorization": "administrator_once",
            "helper_version": str(status.get("helper_version") or "unknown"),
            "expected_helper_version": HELPER_VERSION,
        }
        if status.get("running") is True:
            return NativeServiceInspection(
                "ready",
                "The privileged routing helper is running",
                None,
                details,
            )
        last_exit = status.get("last_exit_code")
        if status.get("enabled") is True and last_exit not in {None, 0}:
            return NativeServiceInspection(
                "failed",
                f"Privileged sing-box exited with code {last_exit}",
                "Review the current service logs, then retry routing service setup.",
                details,
            )
        return NativeServiceInspection(
            "stopped",
            "The privileged routing helper is installed but sing-box is stopped",
            "Start the routing service by applying the current routes.",
            details,
        )


class LinuxSystemdService:
    def __init__(self, settings: ServiceSettings, *, runner: Runner = _run) -> None:
        self.settings = settings
        self.runner = runner

    def restart(self) -> None:
        present = self.runner(["systemctl", "cat", LINUX_SERVICE_NAME])
        if present.returncode != 0:
            raise TunnelBoardError(
                f"managed systemd unit {LINUX_SERVICE_NAME} is not installed; "
                "Linux service provisioning is not automated yet"
            )
        _checked(
            self.runner,
            ["systemctl", "restart", LINUX_SERVICE_NAME],
            "restarting the TunnelBoard sing-box systemd service",
        )

    def state(self) -> str:
        return self.inspect().message

    def inspect(self) -> NativeServiceInspection:
        active = self.runner(["systemctl", "is-active", LINUX_SERVICE_NAME])
        if active.returncode == 0:
            return NativeServiceInspection(
                "ready",
                f"systemd unit {LINUX_SERVICE_NAME} is active",
                None,
                {"kind": "systemd", "name": LINUX_SERVICE_NAME},
            )
        present = self.runner(["systemctl", "cat", LINUX_SERVICE_NAME])
        if present.returncode == 0:
            failed = self.runner(["systemctl", "is-failed", LINUX_SERVICE_NAME])
            if failed.returncode == 0:
                return NativeServiceInspection(
                    "failed",
                    f"systemd unit {LINUX_SERVICE_NAME} is in a failed state",
                    f"Review journalctl logs for {LINUX_SERVICE_NAME}, then restart it.",
                    {"kind": "systemd", "name": LINUX_SERVICE_NAME},
                )
            return NativeServiceInspection(
                "stopped",
                f"systemd unit {LINUX_SERVICE_NAME} is installed but inactive",
                f"Start {LINUX_SERVICE_NAME} with the required privileges.",
                {"kind": "systemd", "name": LINUX_SERVICE_NAME},
            )
        return NativeServiceInspection(
            "missing",
            f"systemd unit {LINUX_SERVICE_NAME} is not provisioned",
            "Provision the TunnelBoard systemd unit before activating routes.",
            {"kind": "systemd", "name": LINUX_SERVICE_NAME},
        )

    def stop(self) -> None:
        _checked(
            self.runner,
            ["systemctl", "stop", LINUX_SERVICE_NAME],
            "stopping the TunnelBoard sing-box systemd service",
        )


class WindowsService:
    def __init__(self, settings: ServiceSettings, *, runner: Runner = _run) -> None:
        self.settings = settings
        self.runner = runner

    def restart(self) -> None:
        present = self.runner(["sc.exe", "query", WINDOWS_SERVICE_NAME])
        if present.returncode != 0:
            raise TunnelBoardError(
                f"managed Windows service {WINDOWS_SERVICE_NAME} is not installed; "
                "Windows service provisioning requires a dedicated service wrapper"
            )
        self.runner(["sc.exe", "stop", WINDOWS_SERVICE_NAME])
        _checked(
            self.runner,
            ["sc.exe", "start", WINDOWS_SERVICE_NAME],
            "restarting the TunnelBoard sing-box Windows service",
        )

    def state(self) -> str:
        return self.inspect().message

    def inspect(self) -> NativeServiceInspection:
        result = self.runner(["sc.exe", "query", WINDOWS_SERVICE_NAME])
        details = {"kind": "windows_service", "name": WINDOWS_SERVICE_NAME}
        if result.returncode != 0:
            return NativeServiceInspection(
                "missing",
                f"Windows service {WINDOWS_SERVICE_NAME} is not provisioned",
                "Provision the TunnelBoard Windows service with a service wrapper.",
                details,
            )
        if "RUNNING" in result.stdout.upper():
            return NativeServiceInspection(
                "ready",
                f"Windows service {WINDOWS_SERVICE_NAME} is running",
                None,
                details,
            )
        exit_codes = re.findall(
            r"(?:WIN32|SERVICE)_EXIT_CODE\s*:\s*(\d+)", result.stdout.upper()
        )
        failed = any(code != "0" for code in exit_codes)
        return NativeServiceInspection(
            "failed" if failed else "stopped",
            (
                f"Windows service {WINDOWS_SERVICE_NAME} reported a failure"
                if failed
                else f"Windows service {WINDOWS_SERVICE_NAME} is installed but stopped"
            ),
            (
                f"Review Windows service logs, then restart {WINDOWS_SERVICE_NAME}."
                if failed
                else f"Start the {WINDOWS_SERVICE_NAME} service."
            ),
            details,
        )

    def stop(self) -> None:
        _checked(
            self.runner,
            ["sc.exe", "stop", WINDOWS_SERVICE_NAME],
            "stopping the TunnelBoard sing-box Windows service",
        )


def native_service_manager(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    runner: Runner = _run,
) -> NativeServiceManager:
    selected = system or platform.system()
    if selected == "Darwin":
        return MacOSPrivilegedService(settings, runner=runner)
    if selected == "Linux":
        return LinuxSystemdService(settings, runner=runner)
    if selected == "Windows":
        return WindowsService(settings, runner=runner)
    raise TunnelBoardError(f"unsupported native service platform: {selected}")


def uninstall_native_service(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    uninstaller=uninstall_macos_privileged_helper,
) -> None:
    """Remove the privileged routing backend this platform installed.

    Only macOS installs one. Linux and Windows restart units that the operator
    provisioned outside TunnelBoard, so removing them is not ours to do.
    """
    selected = system or platform.system()
    if selected != "Darwin":
        raise TunnelBoardError(
            "only macOS installs a privileged routing helper that TunnelBoard can remove"
        )
    uninstaller(settings)
