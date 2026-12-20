# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""User-session tray for the compiled local TunnelBoard application."""

from __future__ import annotations

import argparse
import functools
import os
import platform
import plistlib
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal, Mapping
from urllib.parse import urlparse

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .containers import ContainerService, run_command
from .core import DEFAULT_CONFIG, ROOT, load_settings
from .errors import TunnelBoardError
from .host_tun import host_tun_provider
from .localization import effective_locale, localize, message
from .runtime import RuntimeUnavailableError


AUTOSTART_MARKER = "TunnelBoardManaged"
AUTOSTART_LABEL = "app.tunnelboard.tray"
# launchd appends the login job's output to tray.log for ever; the startup
# reconcile keeps one previous generation once the file passes this size.
MAX_LOGIN_LOG_BYTES = 5 * 1024 * 1024
MACOS_LOGIN_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
EXIT_ANIMATION_INTERVAL_SECONDS = 0.24
EXIT_ANIMATION_MINIMUM_SECONDS = 2.0
EXIT_CLEANUP_COMMAND_TIMEOUT_SECONDS = 30.0
TrayStatus = Literal["standby", "connected", "attention"]


@dataclass(frozen=True)
class TrayConnectionMenuItem:
    name: str
    status: str
    favorite: bool = False
    group: str | None = None
    actions: tuple[str, ...] = ()
    needs_sign_in: bool = False
TRAY_STATUS_COLORS: dict[TrayStatus, tuple[int, int, int]] = {
    "standby": (134, 140, 148),
    "connected": (47, 173, 107),
    "attention": (214, 154, 45),
}


def tray_status(states: Mapping[str, Any]) -> TrayStatus:
    """Summarize connection health without treating intentional standby as a fault."""
    statuses = [
        getattr(state, "status", None)
        for state in states.values()
        if getattr(state, "status", None) != "stopped"
    ]
    if not statuses:
        return "standby"
    if all(status == "connected" for status in statuses):
        return "connected"
    return "attention"


def tray_is_connecting(states: Mapping[str, Any]) -> bool:
    """Report whether any expected connection is connecting or recovering."""
    return any(
        getattr(state, "status", None) == "connecting"
        or (
            getattr(state, "status", None) == "degraded"
            and getattr(state, "driver_message_code", None)
            == "driver.state.reconnecting"
        )
        for state in states.values()
    )


def safe_browser_action_url(value: str | None) -> str | None:
    """Accept only ordinary browser URLs for a desktop-notification action."""
    if not value:
        return None
    try:
        parsed = urlparse(value)
    except ValueError:
        return None
    return value if parsed.scheme in {"http", "https"} and parsed.hostname else None


def notification_content_icon_path(paths: ApplicationPaths) -> Path | None:
    """Add branding only when the notification sender is an unbundled runtime."""
    if bool(getattr(sys, "frozen", False)):
        return None
    return application_icon_path(paths)


def desktop_exec(arguments: list[str]) -> str:
    """Quote an argv for the Desktop Entry Exec grammar, not for a shell."""
    quoted = []
    for argument in arguments:
        escaped = (
            argument.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("`", "\\`")
            .replace("$", "\\$")
        )
        quoted.append(f'"{escaped}"')
    return " ".join(quoted)


class LifecycleController:
    """Apply only the lifecycle action explicitly selected from the tray."""

    def __init__(
        self,
        config_path: Path,
        *,
        settings_loader=load_settings,
        container_service_factory=None,
        provider_factory=host_tun_provider,
        diagnostic_sink: Callable[[str], None] | None = None,
    ) -> None:
        self.config_path = config_path
        self.settings_loader = settings_loader
        self.container_service_factory = container_service_factory
        if self.container_service_factory is None:
            self.container_service_factory = lambda: ContainerService(
                runner=functools.partial(
                    run_command,
                    timeout=EXIT_CLEANUP_COMMAND_TIMEOUT_SECONDS,
                )
            )
        self.provider_factory = provider_factory
        self.diagnostic_sink = diagnostic_sink or (
            lambda detail: print(f"[tray cleanup] {detail}", file=sys.stderr, flush=True)
        )

    def _diagnose(self, detail: str) -> None:
        try:
            self.diagnostic_sink(detail)
        except Exception:
            pass

    @staticmethod
    def _raise_failures(failures: list[str]) -> None:
        if failures:
            raise TunnelBoardError("; ".join(failures))

    def _stop_containers(
        self, settings: Any, containers: Any | None = None
    ) -> tuple[int, list[str]]:
        selected_containers = (
            containers if containers is not None else self.container_service_factory()
        )
        failures: list[str] = []
        for client in settings.clients:
            try:
                selected_containers.stop(settings, client)
            except (OSError, TunnelBoardError) as error:
                failures.append(f"{client.name}: {error}")
        return len(settings.clients), failures

    def stop_containers(self) -> str:
        settings = self.settings_loader(self.config_path)
        count, failures = self._stop_containers(settings)
        self._raise_failures(failures)
        return f"Stopped {count} configured VPN container(s)."

    def stop_sing_box(self) -> str:
        settings = self.settings_loader(self.config_path)
        self.provider_factory(settings).deactivate()
        return "Stopped the native sing-box routing service."

    def _running_clients(self, settings: Any, containers: Any) -> list[Any]:
        """Select the connections whose container is running now.

        Stopping a configured name that was never started fails in the runtime, so
        only running containers are stopped. A runtime that is not available runs
        no container; a connection whose state cannot be read is stopped anyway.
        """
        running: list[Any] = []
        for client in settings.clients:
            try:
                if containers.is_running(settings, client):
                    running.append(client)
            except RuntimeUnavailableError:
                self._diagnose("The container runtime is unavailable; no VPN container runs.")
                return []
            except (OSError, TunnelBoardError):
                running.append(client)
        return running

    def stop_all(self) -> str:
        """Stop every running connection, then host routing."""
        settings = self.settings_loader(self.config_path)
        containers = self.container_service_factory()
        running = self._running_clients(settings, containers)
        count = len(running)
        failures: list[str] = []
        if running:
            self._diagnose(f"Stopping {count} running VPN container(s).")
            try:
                containers.stop_named_many(settings, running)
                self._diagnose("The VPN container stop command completed.")
            except (OSError, TunnelBoardError) as error:
                failures.append(f"container stop: {error}")
                self._diagnose(f"The VPN container stop command failed: {error}")
            containers_stopped = True
            try:
                containers.wait_stopped(settings, running)
            except (OSError, TunnelBoardError) as error:
                containers_stopped = False
                failures.append(f"container verification: {error}")
                self._diagnose(f"VPN container shutdown verification failed: {error}")
            if containers_stopped:
                self._diagnose("All running VPN containers are stopped.")
        else:
            self._diagnose("No VPN container is running.")
        try:
            self._diagnose("Stopping the native sing-box routing service.")
            self.provider_factory(settings).deactivate()
            self._diagnose("The native sing-box routing service is stopped.")
        except (OSError, TunnelBoardError) as error:
            failures.append(f"sing-box: {error}")
            self._diagnose(f"The native sing-box routing service did not stop: {error}")
        self._raise_failures(failures)
        self._diagnose("Network cleanup completed.")
        return f"Stopped {count} running VPN container(s) and sing-box."


class AutostartManager:
    """Own one per-user graphical-login entry without touching system services."""

    def __init__(
        self,
        config_path: Path,
        *,
        port: int,
        system: str | None = None,
        home: Path | None = None,
        python_executable: Path | None = None,
        project_root: Path = ROOT,
        installed_executable: Path | None = None,
        launchctl_runner: Callable[
            ..., subprocess.CompletedProcess[str]
        ] = subprocess.run,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.config_path = config_path.resolve()
        self.environ = os.environ if environ is None else environ
        self.port = port
        self.system = system or platform.system()
        self.home = (home or Path.home()).resolve()
        # A virtual environment's Python is commonly a symlink to the base
        # interpreter. Keep that path intact: resolving it would make a login entry
        # bypass the environment and lose the dependencies installed there.
        self.python_executable = Path(
            os.path.abspath(python_executable or sys.executable)
        )
        self.project_root = project_root.resolve()
        self.installed_executable = installed_executable
        self.launchctl_runner = launchctl_runner

    @property
    def path(self) -> Path:
        if self.system == "Darwin":
            return self.home / "Library/LaunchAgents" / f"{AUTOSTART_LABEL}.plist"
        if self.system == "Linux":
            return self.home / ".config/autostart/tunnelboard-tray.desktop"
        if self.system == "Windows":
            return (
                self.home
                / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
                / "TunnelBoard Tray.cmd"
            )
        raise TunnelBoardError(f"tray autostart is not supported on {self.system}")

    @property
    def arguments(self) -> list[str]:
        if self.installed_executable is not None:
            return [str(self.installed_executable), "--tray-only"]
        return [
            str(self.python_executable),
            "-m",
            "tunnelboard.desktop",
            "--tray-only",
            "--config",
            str(self.config_path),
        ]

    @property
    def login_log_path(self) -> Path:
        return self.home / "Library/Logs/TunnelBoard/tray.log"

    def rotate_login_log(self, max_bytes: int = MAX_LOGIN_LOG_BYTES) -> bool:
        """Move an oversized macOS login log aside, keeping one generation.

        A running job keeps appending to the moved file until it exits, so the
        log stays bounded to about two sessions.
        """
        if self.system != "Darwin":
            return False
        path = self.login_log_path
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size <= max_bytes:
                return False
            os.replace(path, path.with_name(f"{path.name}.1"))
        except OSError:
            return False
        return True

    def _content(self) -> bytes:
        if self.system == "Darwin":
            log_path = self.login_log_path
            document = {
                "Label": AUTOSTART_LABEL,
                "ProgramArguments": self.arguments,
                "RunAtLoad": True,
                "KeepAlive": False,
                "WorkingDirectory": str(self.project_root),
                "EnvironmentVariables": {"PATH": MACOS_LOGIN_PATH},
                "StandardOutPath": str(log_path),
                "StandardErrorPath": str(log_path),
                AUTOSTART_MARKER: True,
            }
            return plistlib.dumps(document, sort_keys=True)
        if self.system == "Linux":
            command = desktop_exec(self.arguments)
            return (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=TunnelBoard\n"
                f"Exec={command}\n"
                "Terminal=false\n"
                f"X-{AUTOSTART_MARKER}=true\n"
            ).encode()
        if self.system == "Windows":
            command = subprocess_list2cmdline(self.arguments)
            return (
                "@echo off\r\n"
                f"rem {AUTOSTART_MARKER}\r\n"
                f"start \"\" /b {command}\r\n"
            ).encode()
        raise TunnelBoardError(f"tray autostart is not supported on {self.system}")

    def _is_owned(self) -> bool:
        path = self.path
        if path.is_symlink() or not path.is_file():
            return False
        try:
            return AUTOSTART_MARKER.encode() in path.read_bytes()[:64 * 1024]
        except OSError:
            return False

    def enabled(self) -> bool:
        return self._is_owned()

    @property
    def _launchd_domain(self) -> str:
        return f"gui/{os.getuid()}"

    @property
    def _launchd_service(self) -> str:
        return f"{self._launchd_domain}/{AUTOSTART_LABEL}"

    def _launchctl(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return self.launchctl_runner(
            ["launchctl", *arguments],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    @property
    def _runs_as_login_job(self) -> bool:
        """Whether this process is the launchd job the entry registers.

        launchd names the job in ``XPC_SERVICE_NAME``. Booting that job out
        kills this process before its exit cleanup, so the running login job
        only rewrites or removes its plist; launchd reads it at the next login.
        """
        return (
            self.system == "Darwin"
            and self.environ.get("XPC_SERVICE_NAME") == AUTOSTART_LABEL
        )

    def _loaded_macos_arguments(self) -> list[str] | None:
        result = self._launchctl("print", self._launchd_service)
        if result.returncode != 0:
            return None
        lines = result.stdout.splitlines()
        try:
            start = next(
                index
                for index, line in enumerate(lines)
                if line.strip() == "arguments = {"
            )
        except StopIteration:
            return None
        loaded: list[str] = []
        for line in lines[start + 1 :]:
            value = line.strip()
            if value == "}":
                return loaded
            if value:
                loaded.append(value)
        return None

    def _reload_macos_agent(self) -> None:
        if self._runs_as_login_job:
            return
        self._launchctl("bootout", self._launchd_service)
        loaded = None
        for attempt in range(20):
            loaded = self._launchctl(
                "bootstrap",
                self._launchd_domain,
                str(self.path),
            )
            if loaded.returncode == 0:
                return
            if attempt < 19:
                time.sleep(0.1)
        detail = (loaded.stderr or loaded.stdout or "launchctl failed").strip()
        raise TunnelBoardError(f"could not register login startup: {detail}")

    def _unload_macos_agent(self) -> None:
        if self._runs_as_login_job:
            return
        result = self._launchctl("bootout", self._launchd_service)
        if result.returncode == 0:
            return
        detail = (result.stderr or result.stdout or "").strip()
        if "No such process" in detail or "Could not find service" in detail:
            return
        raise TunnelBoardError(
            f"could not unregister login startup: {detail or 'launchctl failed'}"
        )

    def reconcile(self) -> bool:
        self.rotate_login_log()
        path = self.path
        if not path.exists() and not path.is_symlink():
            self.enable()
            return True
        if not self._is_owned():
            raise TunnelBoardError(f"refusing to replace an unmanaged autostart entry: {path}")
        try:
            current = path.read_bytes()
        except OSError as error:
            raise TunnelBoardError(f"could not read the autostart entry: {path}") from error
        if current != self._content():
            self.enable()
            return True
        if (
            self.system == "Darwin"
            and not self._runs_as_login_job
            and self._loaded_macos_arguments() != self.arguments
        ):
            self._reload_macos_agent()
            return True
        return False

    def enable(self) -> None:
        path = self.path
        if path.is_symlink() or (path.exists() and not self._is_owned()):
            raise TunnelBoardError(f"refusing to replace an unmanaged autostart entry: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        if self.system == "Darwin":
            (self.home / "Library/Logs/TunnelBoard").mkdir(
                parents=True,
                exist_ok=True,
            )
        temporary = path.with_name(
            f".{path.name}.tunnelboard-{os.getpid()}-{secrets.token_hex(4)}"
        )
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(self._content())
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        if self.system == "Darwin":
            self._reload_macos_agent()

    def disable(self) -> None:
        path = self.path
        if not path.exists() and not path.is_symlink():
            return
        if not self._is_owned():
            raise TunnelBoardError(f"refusing to remove an unmanaged autostart entry: {path}")
        if self.system == "Darwin":
            self._unload_macos_agent()
        path.unlink()


def subprocess_list2cmdline(arguments: list[str]) -> str:
    """Use the standard Windows quoting implementation without importing a shell."""
    return subprocess.list2cmdline(arguments)


def icon_directory(paths: ApplicationPaths = DEFAULT_PATHS) -> Path:
    """Resolve immutable icon assets in a checkout or packaged application."""
    if paths.bundled:
        return paths.icons
    return paths.resources_root / "packaging/icons"


def application_icon_path(
    paths: ApplicationPaths = DEFAULT_PATHS,
    *,
    system: str | None = None,
) -> Path:
    selected_system = system or platform.system()
    name = {
        "Darwin": "tunnelboard.icns",
        "Windows": "tunnelboard.ico",
        "Linux": "tunnelboard.png",
    }.get(selected_system, "tunnelboard.png")
    path = icon_directory(paths) / name
    if path.is_symlink() or not path.is_file():
        raise TunnelBoardError(f"application icon is missing or unsafe: {path}")
    return path


def _uses_dark_interface(
    *, system: str, appkit: Any | None = None, environment: dict[str, str] | None = None
) -> bool:
    if system == "Darwin":
        if appkit is None:
            try:
                import AppKit as appkit
            except ImportError:
                return False
        application = appkit.NSApplication.sharedApplication()
        appearance = application.effectiveAppearance()
        match = appearance.bestMatchFromAppearancesWithNames_(
            [appkit.NSAppearanceNameDarkAqua, appkit.NSAppearanceNameAqua]
        )
        return match == appkit.NSAppearanceNameDarkAqua
    if system == "Windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as key:
                light_theme, _kind = winreg.QueryValueEx(key, "SystemUsesLightTheme")
            return light_theme == 0
        except (ImportError, OSError):
            return False
    variables = os.environ if environment is None else environment
    theme = " ".join(
        variables.get(name, "") for name in ("GTK_THEME", "XDG_CURRENT_DESKTOP")
    )
    return "dark" in theme.lower()


def tray_icon(
    paths: ApplicationPaths = DEFAULT_PATHS,
    *,
    dark_interface: bool | None = None,
    system: str | None = None,
    appkit: Any | None = None,
    environment: dict[str, str] | None = None,
    status: TrayStatus = "standby",
) -> Any:
    """Overlay a status indicator without altering the reviewed tray mark."""
    try:
        from PIL import Image, ImageDraw
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise TunnelBoardError(
            "tray image support is missing; install the project dependencies"
        ) from error
    selected_system = system or platform.system()
    dark = (
        _uses_dark_interface(
            system=selected_system,
            appkit=appkit,
            environment=environment,
        )
        if dark_interface is None
        else dark_interface
    )
    name = "tray-white.png" if dark else "tray-dark.png"
    path = icon_directory(paths) / name
    if path.is_symlink() or not path.is_file():
        raise TunnelBoardError(f"tray icon is missing or unsafe: {path}")
    try:
        with Image.open(path) as image:
            source = image.convert("RGBA")
            rendered = source.copy()
            width, height = rendered.size
            radius = max(8, min(width, height) // 5)
            margin = max(1, min(width, height) // 32)
            center = (width - radius - margin, height - radius - margin)
            outline = (27, 30, 34) if dark else (248, 249, 250)
            ImageDraw.Draw(rendered).ellipse(
                (
                    center[0] - radius,
                    center[1] - radius,
                    center[0] + radius,
                    center[1] + radius,
                ),
                fill=(*TRAY_STATUS_COLORS[status], 255),
                outline=(*outline, 255),
                width=max(3, min(width, height) // 24),
            )
            return rendered
    except (OSError, ValueError) as error:
        raise TunnelBoardError(f"tray icon is invalid: {path}") from error


def tray_exit_frames(image: Any) -> tuple[Any, Any, Any]:
    """Overlay a three-dot progress cycle while keeping the reviewed icon visible."""
    try:
        from PIL import ImageDraw
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise TunnelBoardError(
            "tray image support is missing; install the project dependencies"
        ) from error

    original = image.convert("RGBA")
    visible_pixels = [
        pixel
        for pixel in original.get_flattened_data()
        if len(pixel) == 4 and pixel[3] >= 200
    ]
    if not visible_pixels:
        raise TunnelBoardError("tray icon has no visible foreground")
    foreground = visible_pixels[0][:3]
    background = original.copy()
    background.putalpha(
        original.getchannel("A").point(lambda opacity: round(opacity * 0.38))
    )

    width, height = original.size
    radius = max(4, min(width, height) // 12)
    spacing = radius * 2 + 2
    center_x = width // 2
    center_y = height // 2 + height // 4
    centers = (center_x - spacing, center_x, center_x + spacing)
    frames = []
    for active in range(3):
        frame = background.copy()
        draw = ImageDraw.Draw(frame)
        draw.rounded_rectangle(
            (
                centers[0] - radius - 2,
                center_y - radius - 2,
                centers[-1] + radius + 2,
                center_y + radius + 2,
            ),
            radius=radius + 2,
            fill=(0, 0, 0, 0),
        )
        for index, x in enumerate(centers):
            opacity = 255 if index == active else 128
            draw.ellipse(
                (x - radius, center_y - radius, x + radius, center_y + radius),
                fill=(*foreground, opacity),
            )
        frames.append(frame)
    return frames[0], frames[1], frames[2]


class TrayExitAnimation:
    """Cycle loading frames through pystray while an operation is in progress."""

    def __init__(
        self,
        image: Any,
        *,
        interval: float = EXIT_ANIMATION_INTERVAL_SECONDS,
        scheduler: Callable[[Callable[[], None]], None] | None = None,
    ) -> None:
        self.original = image
        self.frames = tray_exit_frames(image)
        self.interval = interval
        self.scheduler = scheduler or (lambda callback: callback())
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._icon: Any | None = None
        self._lock = threading.Lock()
        self._generation = 0

    def start(self, icon: Any) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._icon = icon
            self._generation += 1
            generation = self._generation
            self._thread = threading.Thread(
                target=self._run,
                args=(icon, generation, 1),
                name="tunnelboard-tray-loading-animation",
                daemon=True,
            )
            thread = self._thread
        self._schedule_frame(icon, self.frames[0], generation)
        thread.start()

    def _run(self, icon: Any, generation: int, index: int) -> None:
        while not self._stop.is_set():
            if self._stop.wait(self.interval):
                return
            self._schedule_frame(icon, self.frames[index], generation)
            index = (index + 1) % len(self.frames)

    def _schedule_frame(self, icon: Any, frame: Any, generation: int) -> None:
        self.scheduler(lambda: self._apply_frame(icon, frame, generation))

    def _apply_frame(self, icon: Any, frame: Any, generation: int) -> None:
        with self._lock:
            if (
                self._stop.is_set()
                or self._icon is not icon
                or self._generation != generation
            ):
                return
            try:
                icon.icon = frame
            except Exception:
                return

    def stop(self, *, restore: bool = False) -> None:
        with self._lock:
            thread = self._thread
            icon = self._icon
            self._thread = None
            self._icon = None
            self._stop.set()
            self._generation += 1
            generation = self._generation
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(1.0, self.interval * 2))
        if restore and icon is not None:
            self.scheduler(lambda: self._restore(icon, generation))

    def _restore(self, icon: Any, generation: int) -> None:
        with self._lock:
            if self._icon is not None or self._generation != generation:
                return
            try:
                icon.icon = self.original
            except Exception:
                return


def load_tray_backend() -> Any:
    try:
        import pystray
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise TunnelBoardError(
            "system tray support is missing; install the project dependencies"
        ) from error
    return pystray


def configure_macos_application(
    *, accessory: bool, system: str | None = None, appkit: Any | None = None
) -> Any | None:
    """Select whether the macOS application participates in the Dock."""
    if (system or platform.system()) != "Darwin":
        return None
    if appkit is None:
        try:
            import AppKit as appkit
        except ImportError as error:  # pragma: no cover - dependency installation
            raise TunnelBoardError(
                "macOS tray support is missing; install the project dependencies"
            ) from error
    application = appkit.NSApplication.sharedApplication()
    policy = (
        appkit.NSApplicationActivationPolicyAccessory
        if accessory
        else appkit.NSApplicationActivationPolicyRegular
    )
    current_policy = getattr(application, "activationPolicy", lambda: None)()
    if current_policy == policy:
        return application
    accepted = application.setActivationPolicy_(policy)
    resulting_policy = getattr(application, "activationPolicy", lambda: None)()
    if accepted is False and resulting_policy != policy:
        raise TunnelBoardError("macOS refused the requested application activation policy")
    return application


def set_macos_application_icon(
    application: Any | None,
    path: Path,
    *,
    system: str | None = None,
    appkit: Any | None = None,
) -> None:
    """Reapply the reviewed icon after restoring an application to the Dock."""
    if (system or platform.system()) != "Darwin" or application is None:
        return
    if path.is_symlink() or not path.is_file():
        raise TunnelBoardError(f"application icon is missing or unsafe: {path}")
    if appkit is None:
        try:
            import AppKit as appkit
        except ImportError as error:  # pragma: no cover - dependency installation
            raise TunnelBoardError(
                "macOS application support is missing; install the project dependencies"
            ) from error
    image = appkit.NSImage.alloc().initByReferencingFile_(str(path))
    if image is None:
        raise TunnelBoardError(f"application icon is invalid: {path}")
    application.setApplicationIconImage_(image)


def configure_macos_accessory_application(
    *, system: str | None = None, appkit: Any | None = None
) -> Any | None:
    """Keep the legacy tray in the menu bar and out of the macOS Dock."""
    return configure_macos_application(
        accessory=True,
        system=system,
        appkit=appkit,
    )


def install_macos_termination_handler(
    on_quit: Callable[[], None],
    on_reopen: Callable[[], None] | None = None,
    *,
    on_terminate_later: Callable[[Callable[[bool], None]], None] | None = None,
    system: str | None = None,
    appkit: Any | None = None,
    foundation: Any | None = None,
) -> Any | None:
    """Let an explicit macOS Quit terminate the app instead of hiding its window.

    With ``on_terminate_later`` AppKit waits (``NSTerminateLater``) until that
    callback replies, so work such as stopping the network finishes first.
    """
    if (system or platform.system()) != "Darwin":
        return None
    if appkit is None or foundation is None:
        try:
            import AppKit as appkit
            import Foundation as foundation
        except ImportError as error:  # pragma: no cover - dependency installation
            raise TunnelBoardError(
                "macOS application support is missing; install the project dependencies"
            ) from error

    class ApplicationDelegate(appkit.NSObject):
        def applicationShouldTerminate_(self, application):
            on_quit()
            if on_terminate_later is None:
                return foundation.YES
            on_terminate_later(
                lambda allowed: application.replyToApplicationShouldTerminate_(
                    bool(allowed)
                )
            )
            return getattr(appkit, "NSTerminateLater", 2)

        def applicationShouldHandleReopen_hasVisibleWindows_(
            self, _application, has_visible_windows
        ):
            if not has_visible_windows and on_reopen is not None:
                on_reopen()
            return foundation.YES

        def applicationSupportsSecureRestorableState_(self, _application):
            return foundation.YES

    delegate = ApplicationDelegate.alloc().init()
    appkit.NSApplication.sharedApplication().setDelegate_(delegate)
    return delegate


class MacOSActionNotificationCenter:
    """Deliver branded notifications with an optional bounded sign-in action."""

    def __init__(
        self,
        browser_opener: Callable[[str], Any],
        icon_path: Path | None = None,
        appkit: Any | None = None,
        scheduler: Callable[..., Any] | None = None,
        locale_preference: str = "system",
    ):
        if appkit is None:
            try:
                import AppKit as appkit
            except ImportError as error:  # pragma: no cover - packaging failure
                raise TunnelBoardError("macOS notification support is missing") from error
        if scheduler is None:
            try:
                from PyObjCTools.AppHelper import callAfter as scheduler
            except ImportError as error:  # pragma: no cover - packaging failure
                raise TunnelBoardError("macOS notification scheduler is missing") from error

        opener = browser_opener

        class NotificationDelegate(appkit.NSObject):
            def userNotificationCenter_shouldPresentNotification_(
                self, _center, _notification
            ):
                return True

            def userNotificationCenter_didActivateNotification_(
                self, center, notification
            ):
                activation = notification.activationType()
                if activation in {
                    appkit.NSUserNotificationActivationTypeActionButtonClicked,
                    appkit.NSUserNotificationActivationTypeContentsClicked,
                }:
                    action_url = (notification.userInfo() or {}).get("action_url")
                    if action_url:
                        opener(str(action_url))
                center.removeDeliveredNotification_(notification)

        self.appkit = appkit
        self.center = appkit.NSUserNotificationCenter.defaultUserNotificationCenter()
        self.delegate = NotificationDelegate.alloc().init()
        self.center.setDelegate_(self.delegate)
        self.scheduler = scheduler
        self.locale_preference = locale_preference
        self.content_image = None
        if icon_path is not None:
            if icon_path.is_symlink() or not icon_path.is_file():
                raise TunnelBoardError(
                    f"application icon is missing or unsafe: {icon_path}"
                )
            self.content_image = appkit.NSImage.alloc().initByReferencingFile_(
                str(icon_path)
            )
            if self.content_image is None:
                raise TunnelBoardError(f"application icon is invalid: {icon_path}")

    def set_locale(self, preference: str) -> None:
        self.locale_preference = preference

    def notify(self, title: str, body: str, action_url: str | None = None) -> None:
        self.scheduler(self._deliver, title, body, action_url)

    def _deliver(self, title: str, body: str, action_url: str | None) -> None:
        notification = self.appkit.NSUserNotification.alloc().init()
        notification.setTitle_(title)
        notification.setInformativeText_(body)
        if self.content_image is not None:
            notification.setContentImage_(self.content_image)
        if action_url is not None:
            notification.setHasActionButton_(True)
            notification.setActionButtonTitle_(
                localize(
                    message("notification.open_sign_in"),
                    effective_locale(self.locale_preference),
                )
            )
            notification.setUserInfo_({"action_url": action_url})
        self.center.deliverNotification_(notification)


def show_cleanup_failure_dialog(
    technical_detail: str, *, locale_preference: str = "system"
) -> str:
    """Ask whether a failed network cleanup should be retried or bypassed."""

    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError as error:  # pragma: no cover - platform packaging failure
        raise TunnelBoardError(
            "the cleanup failed and the retry dialog is unavailable"
        ) from error

    try:
        locale = effective_locale(locale_preference)
        text = lambda code: localize(message(code), locale)
        root = tk.Tk()
        root.title(text("dialog.cleanup.title"))
        root.resizable(False, False)
        root.attributes("-topmost", True)
        result = {"action": "cancel"}

        frame = ttk.Frame(root, padding=20)
        frame.grid()
        ttk.Label(
            frame,
            text=text("dialog.cleanup.heading"),
            font=("TkDefaultFont", 13, "bold"),
        ).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(
            frame,
            text=technical_detail,
            wraplength=460,
            justify="left",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(10, 8))
        ttk.Label(
            frame,
            text=text("dialog.cleanup.description"),
            wraplength=460,
            justify="left",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(0, 18))

        def choose(action: str) -> None:
            result["action"] = action
            root.destroy()

        ttk.Button(
            frame, text=text("dialog.cleanup.retry"), command=lambda: choose("retry")
        ).grid(row=3, column=0, sticky="e", padx=(0, 8))
        ttk.Button(
            frame,
            text=text("dialog.cleanup.force_exit"),
            command=lambda: choose("force_exit"),
        ).grid(row=3, column=1, sticky="w")
        root.protocol("WM_DELETE_WINDOW", root.destroy)
        root.update_idletasks()
        root.eval("tk::PlaceWindow . center")
        root.mainloop()
        return result["action"]
    except tk.TclError as error:  # pragma: no cover - requires a broken GUI session
        raise TunnelBoardError(
            "the cleanup failed and the retry dialog could not be displayed"
        ) from error


class DesktopTrayLifecycleAdapter:
    """Adapt the shared tray presentation to the pywebview process lifecycle."""

    def __init__(
        self,
        *,
        on_open: Callable[[], None],
        on_quit: Callable[[], None],
        on_quit_started: Callable[[], None],
        lifecycle: LifecycleController,
        scheduler: Callable[[Callable[[], None]], None],
        cleanup_failure_sink: Callable[[str], None],
    ) -> None:
        self.on_open = on_open
        self.on_quit = on_quit
        self.on_quit_started = on_quit_started
        self.lifecycle = lifecycle
        self.scheduler = scheduler
        self.cleanup_failure_sink = cleanup_failure_sink

    def open(self) -> None:
        self.on_open()

    def exit_started(self) -> None:
        self.on_quit_started()

    def stop_all(self) -> str:
        return self.lifecycle.stop_all()

    def resolve_cleanup_failure(self, message: str) -> str:
        self.cleanup_failure_sink(message)
        return "force_exit"

    def schedule(self, callback: Callable[[], None]) -> None:
        self.scheduler(callback)

    def run_exit(self, callback: Callable[[], None]) -> None:
        threading.Thread(
            target=callback,
            name="tunnelboard-tray-exit-delay",
            daemon=True,
        ).start()

    def quit(self) -> None:
        self.on_quit()


class BrowserTrayLifecycleAdapter:
    """Adapt the shared tray presentation to the legacy HTTP server lifecycle."""

    def __init__(
        self,
        *,
        url: str,
        server: Any,
        lifecycle: LifecycleController,
        browser_opener: Callable[[str], Any],
        cleanup_failure_dialog: Callable[[str], str],
    ) -> None:
        self.url = url
        self.server = server
        self.lifecycle = lifecycle
        self.browser_opener = browser_opener
        self.cleanup_failure_dialog = cleanup_failure_dialog

    def open(self) -> None:
        self.browser_opener(self.url)

    def exit_started(self) -> None:
        pass

    def stop_all(self) -> str:
        return self.lifecycle.stop_all()

    def resolve_cleanup_failure(self, message: str) -> str:
        return self.cleanup_failure_dialog(message)

    @staticmethod
    def schedule(callback: Callable[[], None]) -> None:
        callback()

    @staticmethod
    def run_exit(callback: Callable[[], None]) -> None:
        callback()

    def quit(self) -> None:
        self.server.should_exit = True


class TrayPresentationController:
    """Own the tray visuals independently from its host process lifecycle."""

    def __init__(
        self,
        *,
        lifecycle_adapter: DesktopTrayLifecycleAdapter | BrowserTrayLifecycleAdapter,
        autostart: AutostartManager,
        paths: ApplicationPaths = DEFAULT_PATHS,
        browser_opener: Callable[[str], Any] = webbrowser.open,
        action_notification_factory=MacOSActionNotificationCenter,
        exit_delay: float = EXIT_ANIMATION_MINIMUM_SECONDS,
        locale_preference: str = "system",
        autostart_setter: Callable[[bool], None] | None = None,
    ) -> None:
        self.lifecycle_adapter = lifecycle_adapter
        self.autostart = autostart
        # The desktop routes the toggle through its saved preferences; writing
        # the entry directly would be reverted by the next startup reconcile.
        self.autostart_setter = autostart_setter
        self.paths = paths
        self.browser_opener = browser_opener
        self.action_notification_factory = action_notification_factory
        self.exit_delay = exit_delay
        self.locale_preference = locale_preference
        self.action_notifications: MacOSActionNotificationCenter | None = None
        self.icon: Any | None = None
        self.menu: Any | None = None
        self.exit_animation: TrayExitAnimation | None = None
        self.status_animation: TrayExitAnimation | None = None
        self._busy = False
        self._busy_lock = threading.Lock()
        self._connection_status: TrayStatus = "standby"
        self._loading = False
        self._connections: tuple[TrayConnectionMenuItem, ...] = ()
        self._connection_action: Callable[[str, str], None] | None = None
        self._open_details: Callable[[str], None] | None = None

    def set_connections(
        self,
        connections: tuple[TrayConnectionMenuItem, ...],
        *,
        on_action: Callable[[str, str], None],
        on_open_details: Callable[[str], None],
    ) -> None:
        # Callers pass bound methods, which are new objects on every access:
        # compare them by equality so an unchanged status poll does not rebuild
        # (and, on some backends, destroy) an open menu.
        if (
            connections == self._connections
            and on_action == self._connection_action
            and on_open_details == self._open_details
        ):
            return
        self._connections = connections
        self._connection_action = on_action
        self._open_details = on_open_details
        if self.icon is not None:
            self.lifecycle_adapter.schedule(self._rebuild_menu)

    def _rebuild_menu(self) -> None:
        if self.icon is None:
            return
        if not self.is_idle():
            # The exit flow hides the menu; _cancel_exit restores a fresh one.
            return
        self.create_menu()
        self.icon.menu = self.menu
        update_menu = getattr(self.icon, "update_menu", None)
        if update_menu is not None:
            update_menu()

    def _schedule_open_details(self, name: str) -> None:
        if self._open_details is not None:
            self.lifecycle_adapter.schedule(lambda: self._open_details and self._open_details(name))

    def _schedule_connection_action(self, target: str, action: str) -> None:
        if self._connection_action is not None:
            self.lifecycle_adapter.schedule(
                lambda: self._connection_action and self._connection_action(target, action)
            )

    def _connection_menu(self, pystray: Any, item: TrayConnectionMenuItem) -> Any:
        entries = [
            pystray.MenuItem(
                f"{item.name} · {self.text('tray.status.' + item.status)}",
                lambda *_args, name=item.name: self._schedule_open_details(name),
            )
        ]
        for action in item.actions:
            entries.append(
                pystray.MenuItem(
                    self.text(f"tray.action.{action}"),
                    lambda *_args, name=item.name, selected=action: self._schedule_connection_action(
                        name, selected
                    ),
                    enabled=self.is_idle,
                )
            )
        if item.needs_sign_in:
            entries.append(
                pystray.MenuItem(
                    self.text("tray.open_sign_in"),
                    lambda *_args, name=item.name: self._schedule_open_details(name),
                )
            )
        return pystray.Menu(*entries)

    def _organization_menu_entries(self, pystray: Any) -> list[Any]:
        entries: list[Any] = []
        favorites = [item for item in self._connections if item.favorite]
        if favorites:
            entries.append(pystray.MenuItem(
                self.text("tray.favorites"),
                pystray.Menu(*(pystray.MenuItem(item.name, self._connection_menu(pystray, item)) for item in favorites)),
            ))
        groups: dict[str, list[TrayConnectionMenuItem]] = {}
        for item in self._connections:
            if item.group:
                groups.setdefault(item.group, []).append(item)
        for name in sorted(groups, key=str.casefold):
            members = groups[name]
            submenu = [pystray.MenuItem(item.name, self._connection_menu(pystray, item)) for item in members]
            for action in ("start", "stop"):
                submenu.append(pystray.MenuItem(
                    self.text(f"tray.group.{action}"),
                    lambda *_args, group=name, selected=action: self._schedule_connection_action(
                        f"group:{group}", selected
                    ),
                    enabled=self.is_idle,
                ))
            entries.append(pystray.MenuItem(name, pystray.Menu(*submenu)))
        ungrouped = [item for item in self._connections if not item.group]
        if ungrouped:
            entries.append(pystray.MenuItem(
                self.text("tray.ungrouped"),
                pystray.Menu(*(pystray.MenuItem(item.name, self._connection_menu(pystray, item)) for item in ungrouped)),
            ))
        return entries

    def text(self, code: str) -> str:
        return localize(message(code), effective_locale(self.locale_preference))

    def set_locale(self, preference: str) -> None:
        self.locale_preference = preference
        if self.action_notifications is not None:
            set_locale = getattr(self.action_notifications, "set_locale", None)
            if set_locale is not None:
                set_locale(preference)
        if self.icon is not None:
            self.create_menu()
            self.icon.menu = self.menu
            update_menu = getattr(self.icon, "update_menu", None)
            if update_menu is not None:
                update_menu()

    def set_status(self, status: TrayStatus, *, loading: bool = False) -> None:
        if status == self._connection_status and loading == self._loading:
            return
        self._connection_status = status
        self._loading = loading
        self.lifecycle_adapter.schedule(self._refresh_icon)

    def _refresh_icon(self) -> None:
        if self.icon is None or not self.is_idle():
            return
        if self.status_animation is not None:
            self.status_animation.stop()
            self.status_animation = None
        image = tray_icon(self.paths, status=self._connection_status)
        self.icon.icon = image
        self.exit_animation = TrayExitAnimation(
            image,
            scheduler=self.lifecycle_adapter.schedule,
        )
        if self._loading:
            self.status_animation = TrayExitAnimation(
                image,
                scheduler=self.lifecycle_adapter.schedule,
            )
            self.status_animation.start(self.icon)

    def create_menu(self) -> None:
        pystray = load_tray_backend()
        self.menu = pystray.Menu(
            pystray.MenuItem(
                self.text("tray.open"),
                lambda *_args: self.lifecycle_adapter.open(),
                default=True,
            ),
            *self._organization_menu_entries(pystray),
            *( [pystray.Menu.SEPARATOR] if self._connections else [] ),
            pystray.MenuItem(
                self.text("tray.start_at_login"),
                self.toggle_autostart,
                checked=lambda _item: self.autostart.enabled(),
            ),
            pystray.Menu.SEPARATOR,
            # Quitting always stops every running connection and host routing, so
            # no VPN route outlives the application that explains it.
            pystray.MenuItem(
                self.text("tray.stop_all_quit"),
                self.stop_all_connections_and_quit,
                enabled=self.is_idle,
            ),
        )

    def create(self, *, macos_application: Any | None = None) -> None:
        if self.icon is not None:
            return
        if macos_application is not None:
            try:
                self.action_notifications = self.action_notification_factory(
                    self.browser_opener,
                    icon_path=notification_content_icon_path(self.paths),
                    locale_preference=self.locale_preference,
                )
            except (OSError, TunnelBoardError):
                self.action_notifications = None
        self.create_menu()
        pystray = load_tray_backend()
        options = (
            {"darwin_nsapplication": macos_application}
            if macos_application is not None
            else {}
        )
        image = tray_icon(self.paths, status=self._connection_status)
        self.exit_animation = TrayExitAnimation(
            image,
            scheduler=self.lifecycle_adapter.schedule,
        )
        self.icon = pystray.Icon("tunnelboard", image, "TunnelBoard", self.menu, **options)
        if self._loading:
            self.status_animation = TrayExitAnimation(
                image,
                scheduler=self.lifecycle_adapter.schedule,
            )
            self.status_animation.start(self.icon)

    def start(self, *, macos_application: Any | None = None) -> None:
        self.create(macos_application=macos_application)
        self.icon.run_detached()

    def run(self) -> None:
        if self.icon is None:
            raise TunnelBoardError("the tray presentation has not been created")
        self.icon.run()

    def set_visible(self, visible: bool) -> None:
        """Show or hide the status item without stopping the native event loop."""
        if self.icon is not None:
            self.icon.visible = visible

    def stop(self) -> None:
        if self.status_animation is not None:
            self.status_animation.stop()
            self.status_animation = None
        if self.exit_animation is not None:
            self.exit_animation.stop()
        stop_icon = getattr(self.icon, "stop", None)
        if stop_icon is not None:
            stop_icon()

    def notify(self, title: str, message: str, action_url: str | None = None) -> None:
        safe_action = safe_browser_action_url(action_url)
        if self.action_notifications is not None:
            try:
                self.action_notifications.notify(title, message, safe_action)
                return
            except Exception:
                pass
        if self.icon is not None and getattr(self.icon, "HAS_NOTIFICATION", False):
            try:
                self.icon.notify(message, title)
            except Exception:
                pass

    def _set_busy(self, value: bool) -> None:
        with self._busy_lock:
            self._busy = value
        update_menu = getattr(self.icon, "update_menu", None)
        if update_menu is not None:
            update_menu()

    def is_idle(self, _item: Any = None) -> bool:
        with self._busy_lock:
            return not self._busy

    def toggle_autostart(self, *_args: Any) -> None:
        try:
            enable = not self.autostart.enabled()
            if self.autostart_setter is not None:
                self.autostart_setter(enable)
            elif enable:
                self.autostart.enable()
            else:
                self.autostart.disable()
            body = self.text(
                "notification.autostart_enabled"
                if enable
                else "notification.autostart_disabled"
            )
            self.notify(self.text("app.name"), body)
        except (OSError, TunnelBoardError) as error:
            self.notify(self.text("notification.autostart_failed.title"), str(error))
        if self.icon is not None:
            self.icon.update_menu()

    def quit(self, icon: Any | None = None, *_args: Any) -> None:
        self._begin_exit(icon=icon)

    def stop_all_connections_and_quit(
        self, icon: Any | None = None, *_args: Any
    ) -> None:
        self._begin_exit(icon=icon, cleanup=True)

    def _begin_exit(self, *, icon: Any | None = None, cleanup: bool = False) -> None:
        if not self.is_idle():
            self.notify(self.text("app.name"), self.text("notification.tray_busy"))
            return
        with self._busy_lock:
            self._busy = True
        selected = icon or self.icon
        started = time.monotonic()
        if self.status_animation is not None:
            self.status_animation.stop(restore=True)
            self.status_animation = None
        if selected is not None:
            selected.menu = None
            if self.exit_animation is not None:
                self.exit_animation.start(selected)
        self.lifecycle_adapter.schedule(self.lifecycle_adapter.exit_started)

        def finish() -> None:
            if cleanup and not self._complete_cleanup(selected):
                return
            remaining = self.exit_delay - (time.monotonic() - started)
            if remaining > 0:
                time.sleep(remaining)
            self.lifecycle_adapter.schedule(lambda: self._finish_quit(selected))

        self.lifecycle_adapter.run_exit(finish)

    def _complete_cleanup(self, selected: Any | None) -> bool:
        while True:
            try:
                self.lifecycle_adapter.stop_all()
                return True
            except (OSError, TunnelBoardError) as error:
                try:
                    decision = self.lifecycle_adapter.resolve_cleanup_failure(str(error))
                except (OSError, TunnelBoardError) as dialog_error:
                    self.notify(
                        self.text("notification.cleanup_failed.title"),
                        f"{error}; {dialog_error}",
                    )
                    self.lifecycle_adapter.schedule(
                        lambda: self._cancel_exit(selected)
                    )
                    return False
                if decision == "retry":
                    continue
                if decision == "force_exit":
                    return True
                self.lifecycle_adapter.schedule(lambda: self._cancel_exit(selected))
                return False

    def _cancel_exit(self, selected: Any | None) -> None:
        if self.exit_animation is not None:
            self.exit_animation.stop(restore=True)
        if selected is not None:
            self.create_menu()
            selected.menu = self.menu
        self._set_busy(False)
        self._refresh_icon()

    def _finish_quit(self, selected: Any | None) -> None:
        try:
            self.lifecycle_adapter.quit()
            if selected is not None and selected is not self.icon:
                selected.stop()
            self.stop()
        except Exception:
            self._cancel_exit(selected)
            raise


class DesktopTrayController:
    """Connect the shared tray presentation to the pywebview lifecycle."""

    def __init__(
        self,
        *,
        on_open: Callable[[], None],
        on_quit: Callable[[], None],
        on_quit_started: Callable[[], None] | None = None,
        lifecycle: LifecycleController,
        autostart: AutostartManager,
        paths: ApplicationPaths = DEFAULT_PATHS,
        browser_opener: Callable[[str], Any] = webbrowser.open,
        exit_delay: float = EXIT_ANIMATION_MINIMUM_SECONDS,
        quit_scheduler: Callable[[Callable[[], None]], None] | None = None,
        locale_preference: str = "system",
        autostart_setter: Callable[[bool], None] | None = None,
    ) -> None:
        scheduler = quit_scheduler or (lambda callback: callback())
        self.lifecycle_adapter = DesktopTrayLifecycleAdapter(
            on_open=on_open,
            on_quit=on_quit,
            on_quit_started=on_quit_started or (lambda: None),
            lifecycle=lifecycle,
            scheduler=scheduler,
            cleanup_failure_sink=lambda message: self.notify(
                self.presentation.text("notification.cleanup_failed.title"), message
            ),
        )
        self.presentation = TrayPresentationController(
            lifecycle_adapter=self.lifecycle_adapter,
            autostart=autostart,
            paths=paths,
            browser_opener=browser_opener,
            exit_delay=exit_delay,
            locale_preference=locale_preference,
            autostart_setter=autostart_setter,
        )

    @property
    def icon(self) -> Any | None:
        return self.presentation.icon

    @icon.setter
    def icon(self, value: Any | None) -> None:
        self.presentation.icon = value

    @property
    def exit_animation(self) -> TrayExitAnimation | None:
        return self.presentation.exit_animation

    @exit_animation.setter
    def exit_animation(self, value: TrayExitAnimation | None) -> None:
        self.presentation.exit_animation = value

    @property
    def action_notifications(self) -> MacOSActionNotificationCenter | None:
        return self.presentation.action_notifications

    @action_notifications.setter
    def action_notifications(
        self, value: MacOSActionNotificationCenter | None
    ) -> None:
        self.presentation.action_notifications = value

    def start(self, *, macos_application: Any | None = None) -> None:
        self.presentation.start(macos_application=macos_application)

    @property
    def started(self) -> bool:
        return self.presentation.icon is not None

    def hide(self) -> None:
        """Hide the icon; ``stop`` would end the shared macOS application."""
        self.presentation.set_visible(False)

    def show(self) -> None:
        self.presentation.set_visible(True)

    def stop(self) -> None:
        """Stop the icon. On macOS this stops NSApplication: call only on quit."""
        self.presentation.stop()

    def notify(self, title: str, message: str, action_url: str | None = None) -> None:
        self.presentation.notify(title, message, action_url)

    def set_locale(self, preference: str) -> None:
        self.presentation.set_locale(preference)

    def set_status(self, status: TrayStatus, *, loading: bool = False) -> None:
        self.presentation.set_status(status, loading=loading)

    def set_connections(
        self,
        connections: tuple[TrayConnectionMenuItem, ...],
        *,
        on_action: Callable[[str, str], None],
        on_open_details: Callable[[str], None],
    ) -> None:
        self.presentation.set_connections(
            connections, on_action=on_action, on_open_details=on_open_details
        )

    def _idle(self, item: Any = None) -> bool:
        return self.presentation.is_idle(item)

    def _toggle_autostart(self, *args: Any) -> None:
        self.presentation.toggle_autostart(*args)

    def _quit(self, icon: Any | None = None, *args: Any) -> None:
        self.presentation.quit(icon, *args)

    def _stop_all_and_quit(self, icon: Any | None = None, *args: Any) -> None:
        self.presentation.stop_all_connections_and_quit(icon, *args)


class TrayApplication:
    def __init__(
        self,
        config_path: Path,
        *,
        port: int = 8844,
        open_browser: bool = False,
        controller: LifecycleController | None = None,
        autostart: AutostartManager | None = None,
        server_factory=None,
        browser_opener: Callable[[str], Any] = webbrowser.open,
        cleanup_failure_dialog: Callable[[str], str] = show_cleanup_failure_dialog,
        action_notification_factory=MacOSActionNotificationCenter,
        paths: ApplicationPaths = DEFAULT_PATHS,
        exit_delay: float = EXIT_ANIMATION_MINIMUM_SECONDS,
    ) -> None:
        self.config_path = config_path
        self.port = port
        self.url = f"http://127.0.0.1:{port}/"
        self.open_browser_on_start = open_browser
        self.controller = controller or LifecycleController(config_path)
        self.autostart = autostart or AutostartManager(config_path, port=port)
        if server_factory is None:
            from .web import create_server

            server_factory = create_server
        self.server = server_factory(
            config_path,
            port=port,
            notification_sink=lambda title, message, action_url=None: self._notify(
                message, title=title, action_url=action_url
            ),
            status_sink=self._update_tray_status,
            activity_sink=self._update_tray_activity,
        )
        self.browser_opener = browser_opener
        self.cleanup_failure_dialog = cleanup_failure_dialog
        self.action_notification_factory = action_notification_factory
        self.paths = paths
        self.exit_delay = exit_delay
        self.lifecycle_adapter = BrowserTrayLifecycleAdapter(
            url=self.url,
            server=self.server,
            lifecycle=self.controller,
            browser_opener=self.browser_opener,
            cleanup_failure_dialog=self.cleanup_failure_dialog,
        )
        self.presentation = TrayPresentationController(
            lifecycle_adapter=self.lifecycle_adapter,
            autostart=self.autostart,
            paths=self.paths,
            browser_opener=self.browser_opener,
            action_notification_factory=self.action_notification_factory,
            exit_delay=self.exit_delay,
        )
        self.server_thread: threading.Thread | None = None
        self._tray_status: TrayStatus = "standby"
        self._connection_loading = False
        self._operation_loading = False

    @property
    def action_notifications(self) -> MacOSActionNotificationCenter | None:
        return self.presentation.action_notifications

    @action_notifications.setter
    def action_notifications(
        self, value: MacOSActionNotificationCenter | None
    ) -> None:
        self.presentation.action_notifications = value

    @property
    def icon(self) -> Any | None:
        return self.presentation.icon

    @icon.setter
    def icon(self, value: Any | None) -> None:
        self.presentation.icon = value

    @property
    def menu(self) -> Any | None:
        return self.presentation.menu

    @menu.setter
    def menu(self, value: Any | None) -> None:
        self.presentation.menu = value

    @property
    def exit_animation(self) -> TrayExitAnimation | None:
        return self.presentation.exit_animation

    @exit_animation.setter
    def exit_animation(self, value: TrayExitAnimation | None) -> None:
        self.presentation.exit_animation = value

    def _notify(
        self,
        message: str,
        *,
        title: str = "TunnelBoard",
        action_url: str | None = None,
    ) -> None:
        self.presentation.notify(title, message, action_url)

    def _update_tray_status(self, states: Mapping[str, Any]) -> None:
        self._tray_status = tray_status(states)
        self._connection_loading = tray_is_connecting(states)
        self._apply_tray_status()

    def _update_tray_activity(self, active: bool) -> None:
        self._operation_loading = active
        self._apply_tray_status()

    def _apply_tray_status(self) -> None:
        self.presentation.set_status(
            self._tray_status,
            loading=self._connection_loading or self._operation_loading,
        )

    def open_web_ui(self, *_args: Any) -> None:
        self.lifecycle_adapter.open()

    def stop_all_connections_and_exit(
        self, icon: Any | None = None, *_args: Any
    ) -> None:
        self.presentation.stop_all_connections_and_quit(icon, *_args)

    def _serve(self) -> None:
        self.server.run()
        if self.icon is not None:
            self.icon.stop()

    def _wait_for_server(self, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if getattr(self.server, "started", False):
                return
            if self.server_thread is not None and not self.server_thread.is_alive():
                break
            time.sleep(0.05)
        raise TunnelBoardError(f"the loopback web server did not start at {self.url}")

    def run(self) -> int:
        macos_application = configure_macos_accessory_application()
        self.presentation.create(macos_application=macos_application)
        self.server_thread = threading.Thread(
            target=self._serve, name="tunnelboard-web", daemon=True
        )
        self.server_thread.start()
        try:
            self._wait_for_server()
            if self.open_browser_on_start:
                self.open_web_ui()
            self.presentation.run()
        finally:
            self.server.should_exit = True
            self.presentation.stop()
            self.server_thread.join(timeout=10)
            if self.server_thread.is_alive():
                self.server.force_exit = True
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=localize(
            message("tray.description"), effective_locale("system")
        )
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--port", type=int, default=8844)
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help=localize(message("tray.open_browser_help"), effective_locale("system")),
    )
    return parser


def main(arguments: list[str] | None = None) -> int:
    options = build_parser().parse_args(arguments)
    try:
        return TrayApplication(
            options.config,
            port=options.port,
            open_browser=options.open_browser,
        ).run()
    except (OSError, TunnelBoardError) as error:
        print(
            localize(
                message("cli.error", detail=str(error)), effective_locale("system")
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
