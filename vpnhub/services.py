"""Native service management for the pinned sing-box runtime."""

from __future__ import annotations

import os
import platform
import plistlib
import re
import subprocess
import tempfile
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Literal, Protocol, Sequence

from .errors import VpnHubError
from .singbox import managed_binary_path


MACOS_SERVICE_LABEL = "io.vpnhub.sing-box"
LINUX_SERVICE_NAME = "vpnhub-sing-box.service"
WINDOWS_SERVICE_NAME = "VPNHubSingBox"
DEFAULT_SERVICE_LOG_TAIL = 500
MAX_SERVICE_LOG_TAIL = 2000
MAX_SERVICE_LOG_CHARACTERS = 512 * 1024
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


@dataclass(frozen=True)
class NativeServiceInspection:
    status: Literal["ready", "missing", "stopped", "failed"]
    message: str
    remediation: str | None
    details: dict[str, str]


@dataclass(frozen=True)
class NativeServiceLogs:
    tail: int
    stdout: str
    stderr: str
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
            raise VpnHubError(f"refusing to read symlinked service log: {path}")
        with path.open(encoding="utf-8", errors="replace") as stream:
            lines = deque(stream, maxlen=tail)
    except FileNotFoundError:
        return ""
    output = "\n".join(
        ANSI_ESCAPE_RE.sub("", line.rstrip("\r\n")) for line in lines
    )
    if len(output) > MAX_SERVICE_LOG_CHARACTERS:
        output = (
            "[Earlier native service log output omitted by VPN Hub]\n"
            + output[-MAX_SERVICE_LOG_CHARACTERS:]
        )
    return output


def native_service_logs(
    settings: ServiceSettings,
    tail: int = DEFAULT_SERVICE_LOG_TAIL,
) -> NativeServiceLogs:
    if not 1 <= tail <= MAX_SERVICE_LOG_TAIL:
        raise VpnHubError(
            f"service log tail must be between 1 and {MAX_SERVICE_LOG_TAIL}"
        )
    log_directory = settings.source.parent / "data/logs"
    stdout = _read_log_tail(log_directory / "sing-box.log", tail)
    stderr = _read_log_tail(log_directory / "sing-box.error.log", tail)
    error_lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    last_error = next(
        (
            line
            for line in reversed(error_lines)
            if "FATAL" in line.upper() or "ERROR" in line.upper()
        ),
        error_lines[-1] if error_lines else None,
    )
    return NativeServiceLogs(tail, stdout, stderr, last_error)


def clear_native_service_logs(settings: ServiceSettings) -> None:
    log_directory = settings.source.parent / "data/logs"
    if log_directory.is_symlink():
        raise VpnHubError(
            f"refusing to use symlinked service log directory: {log_directory}"
        )
    log_directory.mkdir(parents=True, exist_ok=True)
    if not log_directory.is_dir():
        raise VpnHubError(f"service log path is not a directory: {log_directory}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    for filename in ("sing-box.log", "sing-box.error.log"):
        path = log_directory / filename
        if path.is_symlink():
            raise VpnHubError(f"refusing to clear symlinked service log: {path}")
        if path.exists() and not path.is_file():
            raise VpnHubError(f"service log path is not a file: {path}")
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as error:
            raise VpnHubError(f"could not clear service log {path}: {error}") from error
        try:
            os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)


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
    raise VpnHubError(f"{action} failed: {detail}")


class NativeServiceManager(Protocol):
    def restart(self) -> None: ...

    def stop(self) -> None: ...

    def state(self) -> str: ...

    def inspect(self) -> NativeServiceInspection: ...


class MacOSLaunchAgent:
    def __init__(
        self,
        settings: ServiceSettings,
        *,
        runner: Runner = _run,
        home: Path | None = None,
        uid: int | None = None,
    ) -> None:
        self.settings = settings
        self.runner = runner
        self.home = (home or Path.home()).resolve()
        self.uid = os.getuid() if uid is None else uid
        self.label = MACOS_SERVICE_LABEL
        self.domain = f"gui/{self.uid}"
        self.target = f"{self.domain}/{self.label}"
        self.plist_path = self.home / "Library/LaunchAgents" / f"{self.label}.plist"

    def restart(self) -> None:
        binary = managed_binary_path(
            self.settings.source.parent, self.settings.sing_box_version
        )
        if not binary.is_file():
            raise VpnHubError(
                "the pinned sing-box binary is missing; run bootstrap.py install-sing-box"
            )
        if not self.settings.install_path.is_file():
            raise VpnHubError(
                f"sing-box configuration is not installed at {self.settings.install_path}"
            )
        changed = self._write_plist(binary)
        loaded = self._is_loaded()
        if loaded and changed:
            _checked(
                self.runner,
                ["launchctl", "bootout", self.target],
                "unloading the previous VPN Hub sing-box service",
            )
            loaded = False
        clear_native_service_logs(self.settings)
        if not loaded:
            _checked(
                self.runner,
                ["launchctl", "bootstrap", self.domain, str(self.plist_path)],
                "registering the VPN Hub sing-box service",
            )
        _checked(
            self.runner,
            ["launchctl", "kickstart", "-k", self.target],
            "restarting the VPN Hub sing-box service",
        )

    def state(self) -> str:
        return self.inspect().message

    def inspect(self) -> NativeServiceInspection:
        if not self.plist_path.is_file():
            return NativeServiceInspection(
                "missing",
                "The VPN Hub LaunchAgent is not configured",
                "Set up the routing service to register it for this user.",
                {
                    "kind": "launch_agent",
                    "name": self.label,
                    "path": str(self.plist_path),
                },
            )
        inspection = self.runner(["launchctl", "print", self.target])
        if inspection.returncode == 0:
            output = inspection.stdout.lower()
            exit_match = re.search(r"last exit code\s*=\s*(-?\d+)", output)
            running = "state = running" in output or not output.strip()
            if not running and exit_match and exit_match.group(1) != "0":
                return NativeServiceInspection(
                    "failed",
                    f"LaunchAgent {self.label} exited with code {exit_match.group(1)}",
                    "Review the sing-box service logs, then retry service setup.",
                    {
                        "kind": "launch_agent",
                        "name": self.label,
                        "path": str(self.plist_path),
                    },
                )
            if not running:
                return NativeServiceInspection(
                    "stopped",
                    f"LaunchAgent {self.label} is loaded but sing-box is not running",
                    "Start the routing service again.",
                    {
                        "kind": "launch_agent",
                        "name": self.label,
                        "path": str(self.plist_path),
                    },
                )
            return NativeServiceInspection(
                "ready",
                f"LaunchAgent {self.label} is registered with launchd",
                None,
                {
                    "kind": "launch_agent",
                    "name": self.label,
                    "path": str(self.plist_path),
                },
            )
        return NativeServiceInspection(
            "stopped",
            "The VPN Hub LaunchAgent exists but is not loaded",
            "Set up the routing service again to load it.",
            {
                "kind": "launch_agent",
                "name": self.label,
                "path": str(self.plist_path),
            },
        )

    def stop(self) -> None:
        if not self._is_loaded():
            return
        _checked(
            self.runner,
            ["launchctl", "bootout", self.target],
            "stopping the VPN Hub sing-box service",
        )

    def _is_loaded(self) -> bool:
        return self.runner(["launchctl", "print", self.target]).returncode == 0

    def _write_plist(self, binary: Path) -> bool:
        runtime_directory = self.settings.source.parent / "data/runtime/sing-box"
        log_directory = self.settings.source.parent / "data/logs"
        runtime_directory.mkdir(parents=True, exist_ok=True)
        log_directory.mkdir(parents=True, exist_ok=True)
        document = {
            "Label": self.label,
            "ProgramArguments": [
                str(binary.resolve()),
                "run",
                "--config",
                str(self.settings.install_path.resolve()),
                "--directory",
                str(runtime_directory.resolve()),
            ],
            "WorkingDirectory": str(runtime_directory.resolve()),
            "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False},
            "ThrottleInterval": 10,
            "ProcessType": "Background",
            "StandardOutPath": str((log_directory / "sing-box.log").resolve()),
            "StandardErrorPath": str((log_directory / "sing-box.error.log").resolve()),
        }
        rendered = plistlib.dumps(document, sort_keys=False)
        current = self.plist_path.read_bytes() if self.plist_path.is_file() else None
        if current == rendered:
            return False
        self.plist_path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.plist_path.name}.", dir=self.plist_path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(rendered)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(0o600)
            os.replace(temporary, self.plist_path)
        finally:
            temporary.unlink(missing_ok=True)
        return True


class LinuxSystemdService:
    def __init__(self, settings: ServiceSettings, *, runner: Runner = _run) -> None:
        self.settings = settings
        self.runner = runner

    def restart(self) -> None:
        present = self.runner(["systemctl", "cat", LINUX_SERVICE_NAME])
        if present.returncode != 0:
            raise VpnHubError(
                f"managed systemd unit {LINUX_SERVICE_NAME} is not installed; "
                "Linux service provisioning is not available in this POC yet"
            )
        _checked(
            self.runner,
            ["systemctl", "restart", LINUX_SERVICE_NAME],
            "restarting the VPN Hub sing-box systemd service",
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
            "Provision the VPN Hub systemd unit before activating routes.",
            {"kind": "systemd", "name": LINUX_SERVICE_NAME},
        )

    def stop(self) -> None:
        _checked(
            self.runner,
            ["systemctl", "stop", LINUX_SERVICE_NAME],
            "stopping the VPN Hub sing-box systemd service",
        )


class WindowsService:
    def __init__(self, settings: ServiceSettings, *, runner: Runner = _run) -> None:
        self.settings = settings
        self.runner = runner

    def restart(self) -> None:
        present = self.runner(["sc.exe", "query", WINDOWS_SERVICE_NAME])
        if present.returncode != 0:
            raise VpnHubError(
                f"managed Windows service {WINDOWS_SERVICE_NAME} is not installed; "
                "Windows service provisioning requires a dedicated service wrapper"
            )
        self.runner(["sc.exe", "stop", WINDOWS_SERVICE_NAME])
        _checked(
            self.runner,
            ["sc.exe", "start", WINDOWS_SERVICE_NAME],
            "restarting the VPN Hub sing-box Windows service",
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
                "Provision the VPN Hub Windows service with a service wrapper.",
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
            "stopping the VPN Hub sing-box Windows service",
        )


def native_service_manager(
    settings: ServiceSettings,
    *,
    system: str | None = None,
    runner: Runner = _run,
) -> NativeServiceManager:
    selected = system or platform.system()
    if selected == "Darwin":
        return MacOSLaunchAgent(settings, runner=runner)
    if selected == "Linux":
        return LinuxSystemdService(settings, runner=runner)
    if selected == "Windows":
        return WindowsService(settings, runner=runner)
    raise VpnHubError(f"unsupported native service platform: {selected}")
