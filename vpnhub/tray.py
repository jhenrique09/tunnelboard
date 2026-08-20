"""User-session tray for the compiled local VPN Hub application."""

from __future__ import annotations

import argparse
import os
import platform
import plistlib
import secrets
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .containers import ContainerService
from .core import DEFAULT_CONFIG, ROOT, load_settings
from .errors import VpnHubError
from .host_tun import host_tun_provider


AUTOSTART_MARKER = "VPNHubManaged"
AUTOSTART_LABEL = "io.vpnhub.tray"
EXIT_ANIMATION_INTERVAL_SECONDS = 0.24
EXIT_ANIMATION_MINIMUM_SECONDS = 2.0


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
        container_service_factory=ContainerService,
        provider_factory=host_tun_provider,
    ) -> None:
        self.config_path = config_path
        self.settings_loader = settings_loader
        self.container_service_factory = container_service_factory
        self.provider_factory = provider_factory

    @staticmethod
    def _raise_failures(failures: list[str]) -> None:
        if failures:
            raise VpnHubError("; ".join(failures))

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
            except (OSError, VpnHubError) as error:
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

    def stop_all(self) -> str:
        settings = self.settings_loader(self.config_path)
        containers = self.container_service_factory()
        count, failures = self._stop_containers(settings, containers)
        try:
            containers.wait_stopped(settings, settings.clients)
        except (OSError, VpnHubError) as error:
            failures.append(f"container verification: {error}")
            self._raise_failures(failures)
        try:
            self.provider_factory(settings).deactivate()
        except (OSError, VpnHubError) as error:
            failures.append(f"sing-box: {error}")
        self._raise_failures(failures)
        return f"Stopped {count} configured VPN container(s) and sing-box."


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
    ) -> None:
        self.config_path = config_path.resolve()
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

    @property
    def path(self) -> Path:
        if self.system == "Darwin":
            return self.home / "Library/LaunchAgents" / f"{AUTOSTART_LABEL}.plist"
        if self.system == "Linux":
            return self.home / ".config/autostart/vpnhub-tray.desktop"
        if self.system == "Windows":
            return (
                self.home
                / "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
                / "VPN Hub Tray.cmd"
            )
        raise VpnHubError(f"tray autostart is not supported on {self.system}")

    @property
    def arguments(self) -> list[str]:
        if self.installed_executable is not None:
            return [str(self.installed_executable), "--tray-only"]
        return [
            str(self.python_executable),
            "-m",
            "vpnhub.desktop",
            "--tray-only",
            "--config",
            str(self.config_path),
        ]

    def _content(self) -> bytes:
        if self.system == "Darwin":
            logs = self.project_root / "data/logs"
            document = {
                "Label": AUTOSTART_LABEL,
                "ProgramArguments": self.arguments,
                "RunAtLoad": True,
                "KeepAlive": False,
                "WorkingDirectory": str(self.project_root),
                "StandardOutPath": str(logs / "tray.log"),
                "StandardErrorPath": str(logs / "tray.log"),
                AUTOSTART_MARKER: True,
            }
            return plistlib.dumps(document, sort_keys=True)
        if self.system == "Linux":
            command = desktop_exec(self.arguments)
            return (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=VPN Hub\n"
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
        raise VpnHubError(f"tray autostart is not supported on {self.system}")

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

    def reconcile(self) -> bool:
        path = self.path
        if not path.exists() and not path.is_symlink():
            self.enable()
            return True
        if not self._is_owned():
            raise VpnHubError(f"refusing to replace an unmanaged autostart entry: {path}")
        try:
            current = path.read_bytes()
        except OSError as error:
            raise VpnHubError(f"could not read the autostart entry: {path}") from error
        if current == self._content():
            return False
        self.enable()
        return True

    def enable(self) -> None:
        path = self.path
        if path.is_symlink() or (path.exists() and not self._is_owned()):
            raise VpnHubError(f"refusing to replace an unmanaged autostart entry: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        if self.system == "Darwin":
            (self.project_root / "data/logs").mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(
            f".{path.name}.vpnhub-{os.getpid()}-{secrets.token_hex(4)}"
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

    def disable(self) -> None:
        path = self.path
        if not path.exists() and not path.is_symlink():
            return
        if not self._is_owned():
            raise VpnHubError(f"refusing to remove an unmanaged autostart entry: {path}")
        path.unlink()


def subprocess_list2cmdline(arguments: list[str]) -> str:
    """Use the standard Windows quoting implementation without importing a shell."""
    import subprocess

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
        "Darwin": "vpnhub.icns",
        "Windows": "vpnhub.ico",
        "Linux": "vpnhub.png",
    }.get(selected_system, "vpnhub.png")
    path = icon_directory(paths) / name
    if path.is_symlink() or not path.is_file():
        raise VpnHubError(f"application icon is missing or unsafe: {path}")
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
) -> Any:
    """Load the reviewed monochrome tray variant for the current interface."""
    try:
        from PIL import Image
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise VpnHubError(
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
        raise VpnHubError(f"tray icon is missing or unsafe: {path}")
    try:
        with Image.open(path) as image:
            return image.convert("RGBA").copy()
    except (OSError, ValueError) as error:
        raise VpnHubError(f"tray icon is invalid: {path}") from error


def tray_exit_frames(image: Any) -> tuple[Any, Any, Any]:
    """Overlay a three-dot progress cycle while keeping the reviewed icon visible."""
    try:
        from PIL import ImageDraw
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise VpnHubError(
            "tray image support is missing; install the project dependencies"
        ) from error

    original = image.convert("RGBA")
    visible_pixels = [
        pixel
        for pixel in original.get_flattened_data()
        if len(pixel) == 4 and pixel[3] >= 200
    ]
    if not visible_pixels:
        raise VpnHubError("tray icon has no visible foreground")
    foreground = visible_pixels[0][:3]
    background = original.copy()
    background.putalpha(
        original.getchannel("A").point(lambda opacity: round(opacity * 0.38))
    )

    width, height = original.size
    radius = max(2, min(width, height) // 24)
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
    """Cycle exit frames through pystray until presentation shutdown completes."""

    def __init__(
        self,
        image: Any,
        *,
        interval: float = EXIT_ANIMATION_INTERVAL_SECONDS,
    ) -> None:
        self.original = image
        self.frames = tray_exit_frames(image)
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._icon: Any | None = None
        self._lock = threading.Lock()

    def start(self, icon: Any) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._icon = icon
            icon.icon = self.frames[0]
            self._thread = threading.Thread(
                target=self._run,
                args=(icon, 1),
                name="vpnhub-tray-exit-animation",
                daemon=True,
            )
            thread = self._thread
        thread.start()

    def _run(self, icon: Any, index: int) -> None:
        while not self._stop.is_set():
            if self._stop.wait(self.interval):
                return
            try:
                icon.icon = self.frames[index]
            except Exception:
                return
            index = (index + 1) % len(self.frames)

    def stop(self, *, restore: bool = False) -> None:
        with self._lock:
            thread = self._thread
            icon = self._icon
            self._thread = None
            self._icon = None
            self._stop.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(1.0, self.interval * 2))
        if restore and icon is not None:
            try:
                icon.icon = self.original
            except Exception:
                pass


def load_tray_backend() -> Any:
    try:
        import pystray
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise VpnHubError(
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
            raise VpnHubError(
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
        raise VpnHubError("macOS refused the requested application activation policy")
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
        raise VpnHubError(f"application icon is missing or unsafe: {path}")
    if appkit is None:
        try:
            import AppKit as appkit
        except ImportError as error:  # pragma: no cover - dependency installation
            raise VpnHubError(
                "macOS application support is missing; install the project dependencies"
            ) from error
    image = appkit.NSImage.alloc().initByReferencingFile_(str(path))
    if image is None:
        raise VpnHubError(f"application icon is invalid: {path}")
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
    *,
    system: str | None = None,
    appkit: Any | None = None,
    foundation: Any | None = None,
) -> Any | None:
    """Let an explicit macOS Quit terminate the app instead of hiding its window."""
    if (system or platform.system()) != "Darwin":
        return None
    if appkit is None or foundation is None:
        try:
            import AppKit as appkit
            import Foundation as foundation
        except ImportError as error:  # pragma: no cover - dependency installation
            raise VpnHubError(
                "macOS application support is missing; install the project dependencies"
            ) from error

    class ApplicationDelegate(appkit.NSObject):
        def applicationShouldTerminate_(self, _application):
            on_quit()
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
    ):
        if appkit is None:
            try:
                import AppKit as appkit
            except ImportError as error:  # pragma: no cover - packaging failure
                raise VpnHubError("macOS notification support is missing") from error
        if scheduler is None:
            try:
                from PyObjCTools.AppHelper import callAfter as scheduler
            except ImportError as error:  # pragma: no cover - packaging failure
                raise VpnHubError("macOS notification scheduler is missing") from error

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
        self.content_image = None
        if icon_path is not None:
            if icon_path.is_symlink() or not icon_path.is_file():
                raise VpnHubError(
                    f"application icon is missing or unsafe: {icon_path}"
                )
            self.content_image = appkit.NSImage.alloc().initByReferencingFile_(
                str(icon_path)
            )
            if self.content_image is None:
                raise VpnHubError(f"application icon is invalid: {icon_path}")

    def notify(self, title: str, message: str, action_url: str | None = None) -> None:
        self.scheduler(self._deliver, title, message, action_url)

    def _deliver(self, title: str, message: str, action_url: str | None) -> None:
        notification = self.appkit.NSUserNotification.alloc().init()
        notification.setTitle_(title)
        notification.setInformativeText_(message)
        if self.content_image is not None:
            notification.setContentImage_(self.content_image)
        if action_url is not None:
            notification.setHasActionButton_(True)
            notification.setActionButtonTitle_("Open sign-in")
            notification.setUserInfo_({"action_url": action_url})
        self.center.deliverNotification_(notification)


def show_cleanup_failure_dialog(message: str) -> str:
    """Ask whether a failed network cleanup should be retried or bypassed."""

    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError as error:  # pragma: no cover - platform packaging failure
        raise VpnHubError(
            "the cleanup failed and the retry dialog is unavailable"
        ) from error

    try:
        root = tk.Tk()
        root.title("VPN Hub cleanup failed")
        root.resizable(False, False)
        root.attributes("-topmost", True)
        result = {"action": "cancel"}

        frame = ttk.Frame(root, padding=20)
        frame.grid()
        ttk.Label(
            frame,
            text="VPN Hub could not stop every connection.",
            font=("TkDefaultFont", 13, "bold"),
        ).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(
            frame,
            text=message,
            wraplength=460,
            justify="left",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(10, 8))
        ttk.Label(
            frame,
            text=(
                "Routes or VPN containers may still be active. Try cleanup again, "
                "or force exit and leave their current state unchanged."
            ),
            wraplength=460,
            justify="left",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(0, 18))

        def choose(action: str) -> None:
            result["action"] = action
            root.destroy()

        ttk.Button(
            frame, text="Try Again", command=lambda: choose("retry")
        ).grid(row=3, column=0, sticky="e", padx=(0, 8))
        ttk.Button(
            frame, text="Force Exit", command=lambda: choose("force_exit")
        ).grid(row=3, column=1, sticky="w")
        root.protocol("WM_DELETE_WINDOW", root.destroy)
        root.update_idletasks()
        root.eval("tk::PlaceWindow . center")
        root.mainloop()
        return result["action"]
    except tk.TclError as error:  # pragma: no cover - requires a broken GUI session
        raise VpnHubError(
            "the cleanup failed and the retry dialog could not be displayed"
        ) from error


class DesktopTrayController:
    """Desktop tray presentation with no web server and no implicit network stop."""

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
    ) -> None:
        self.on_open = on_open
        self.on_quit = on_quit
        self.on_quit_started = on_quit_started or (lambda: None)
        self.lifecycle = lifecycle
        self.autostart = autostart
        self.paths = paths
        self.browser_opener = browser_opener
        self.exit_delay = exit_delay
        self.quit_scheduler = quit_scheduler or (lambda callback: callback())
        self.icon: Any | None = None
        self.exit_animation: TrayExitAnimation | None = None
        self.action_notifications: MacOSActionNotificationCenter | None = None
        self._busy = False
        self._lock = threading.Lock()

    def start(self, *, macos_application: Any | None = None) -> None:
        pystray = load_tray_backend()
        if macos_application is not None:
            try:
                self.action_notifications = MacOSActionNotificationCenter(
                    self.browser_opener,
                    icon_path=notification_content_icon_path(self.paths),
                )
            except (OSError, VpnHubError):
                self.action_notifications = None
        menu = pystray.Menu(
            pystray.MenuItem("Open VPN Hub", lambda *_args: self.on_open(), default=True),
            pystray.MenuItem(
                "Start automatically at login",
                self._toggle_autostart,
                checked=lambda _item: self.autostart.enabled(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Stop all containers and quit",
                self._stop_all_and_quit,
                enabled=self._idle,
            ),
            pystray.MenuItem("Quit", self._quit, enabled=self._idle),
        )
        options = (
            {"darwin_nsapplication": macos_application}
            if macos_application is not None
            else {}
        )
        image = tray_icon(self.paths)
        self.exit_animation = TrayExitAnimation(image)
        self.icon = pystray.Icon("vpnhub", image, "VPN Hub", menu, **options)
        self.icon.run_detached()

    def stop(self) -> None:
        if self.exit_animation is not None:
            self.exit_animation.stop()
        if self.icon is not None:
            self.icon.stop()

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
                return
            except Exception:
                pass

    def _idle(self, _item: Any = None) -> bool:
        with self._lock:
            return not self._busy

    def _background(self, action: Callable[[], str], success: str) -> None:
        if not self._idle():
            return
        with self._lock:
            self._busy = True

        def work() -> None:
            try:
                action()
                self.notify("VPN Hub", success)
            except (OSError, VpnHubError) as error:
                self.notify("VPN Hub — action failed", str(error))
            finally:
                with self._lock:
                    self._busy = False
                if self.icon is not None:
                    self.icon.update_menu()

        threading.Thread(target=work, name="vpnhub-tray-action", daemon=True).start()

    def _toggle_autostart(self, *_args: Any) -> None:
        try:
            if self.autostart.enabled():
                self.autostart.disable()
            else:
                self.autostart.enable()
        except (OSError, VpnHubError) as error:
            self.notify("VPN Hub — autostart failed", str(error))
        if self.icon is not None:
            self.icon.update_menu()

    def _quit(self, *_args: Any) -> None:
        self._begin_exit()

    def _stop_all_and_quit(self, *_args: Any) -> None:
        self._begin_exit(cleanup=self.lifecycle.stop_all)

    def _begin_exit(self, cleanup: Callable[[], str] | None = None) -> None:
        if not self._idle():
            return
        with self._lock:
            self._busy = True
        started = time.monotonic()
        if self.icon is not None:
            self.icon.menu = None
            if self.exit_animation is not None:
                self.exit_animation.start(self.icon)
        self.quit_scheduler(self.on_quit_started)

        def finish() -> None:
            if cleanup is not None:
                try:
                    cleanup()
                except (OSError, VpnHubError) as error:
                    self.notify("VPN Hub — cleanup failed", str(error))
            remaining = self.exit_delay - (time.monotonic() - started)
            if remaining > 0:
                time.sleep(remaining)
            self.quit_scheduler(self._finish_quit)

        threading.Thread(
            target=finish,
            name="vpnhub-tray-exit-delay",
            daemon=True,
        ).start()

    def _finish_quit(self) -> None:
        try:
            self.on_quit()
        except Exception:
            if self.exit_animation is not None:
                self.exit_animation.stop(restore=True)
            with self._lock:
                self._busy = False
            if self.icon is not None:
                self.icon.update_menu()
            raise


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
        )
        self.browser_opener = browser_opener
        self.cleanup_failure_dialog = cleanup_failure_dialog
        self.action_notification_factory = action_notification_factory
        self.paths = paths
        self.exit_delay = exit_delay
        self.action_notifications: MacOSActionNotificationCenter | None = None
        self.icon: Any | None = None
        self.menu: Any | None = None
        self.exit_animation: TrayExitAnimation | None = None
        self.server_thread: threading.Thread | None = None
        self._busy = False
        self._busy_lock = threading.Lock()

    def _notify(
        self,
        message: str,
        *,
        title: str = "VPN Hub",
        action_url: str | None = None,
    ) -> None:
        safe_action = safe_browser_action_url(action_url)
        if self.action_notifications is not None:
            try:
                self.action_notifications.notify(title, message, safe_action)
                return
            except Exception:
                pass
        icon = self.icon
        if icon is not None and getattr(icon, "HAS_NOTIFICATION", False):
            try:
                icon.notify(message, title)
                return
            except Exception:
                pass

    def open_web_ui(self, *_args: Any) -> None:
        self.browser_opener(self.url)

    def _set_busy(self, value: bool) -> None:
        with self._busy_lock:
            self._busy = value
        if self.icon is not None:
            self.icon.update_menu()

    def _is_idle(self, _item: Any = None) -> bool:
        with self._busy_lock:
            return not self._busy

    def stop_all_connections_and_exit(
        self, icon: Any | None = None, *_args: Any
    ) -> None:
        if not self._is_idle():
            self._notify("Another tray action is still running.")
            return
        self._set_busy(True)
        selected = icon or self.icon
        started = time.monotonic()
        if selected is not None:
            selected.menu = None
            if self.exit_animation is not None:
                self.exit_animation.start(selected)
        while True:
            try:
                self.controller.stop_all()
            except (OSError, VpnHubError) as error:
                try:
                    decision = self.cleanup_failure_dialog(str(error))
                except (OSError, VpnHubError) as dialog_error:
                    self._notify(
                        f"{error}; {dialog_error}",
                        title="VPN Hub — cleanup failed",
                    )
                    if self.exit_animation is not None:
                        self.exit_animation.stop(restore=True)
                    if selected is not None:
                        selected.menu = self.menu
                    self._set_busy(False)
                    return
                if decision == "retry":
                    continue
                if decision == "force_exit":
                    self._quit_after_minimum_delay(selected, started)
                    return
                if self.exit_animation is not None:
                    self.exit_animation.stop(restore=True)
                if selected is not None:
                    selected.menu = self.menu
                self._set_busy(False)
                return
            self._quit_after_minimum_delay(selected, started)
            return

    def _quit_after_minimum_delay(self, icon: Any | None, started: float) -> None:
        remaining = self.exit_delay - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)
        self._quit(icon)

    def toggle_autostart(self, *_args: Any) -> None:
        try:
            if self.autostart.enabled():
                self.autostart.disable()
                message = "Automatic start at graphical login was disabled."
            else:
                self.autostart.enable()
                message = "Automatic start at graphical login was enabled."
            self._notify(message)
        except (OSError, VpnHubError) as error:
            self._notify(str(error), title="VPN Hub — autostart failed")
        if self.icon is not None:
            self.icon.update_menu()

    def _quit(self, icon: Any | None = None) -> None:
        self.server.should_exit = True
        selected = icon or self.icon
        if selected is not None:
            selected.stop()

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
        raise VpnHubError(f"the loopback web server did not start at {self.url}")

    def run(self) -> int:
        macos_application = configure_macos_accessory_application()
        if macos_application is not None:
            try:
                self.action_notifications = self.action_notification_factory(
                    self.browser_opener,
                    icon_path=notification_content_icon_path(self.paths),
                )
            except (OSError, VpnHubError):
                self.action_notifications = None
        pystray = load_tray_backend()
        menu = pystray.Menu(
            pystray.MenuItem("Open Web UI", self.open_web_ui, default=True),
            pystray.MenuItem(
                "Start automatically at login",
                self.toggle_autostart,
                checked=lambda _item: self.autostart.enabled(),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Stop all containers and quit",
                self.stop_all_connections_and_exit,
                enabled=self._is_idle,
            ),
        )
        self.menu = menu
        icon_options = (
            {"darwin_nsapplication": macos_application}
            if macos_application is not None
            else {}
        )
        image = tray_icon(self.paths)
        self.exit_animation = TrayExitAnimation(image)
        self.icon = pystray.Icon("vpnhub", image, "VPN Hub", menu, **icon_options)
        self.server_thread = threading.Thread(
            target=self._serve, name="vpnhub-web", daemon=True
        )
        self.server_thread.start()
        try:
            self._wait_for_server()
            if self.open_browser_on_start:
                self.open_web_ui()
            self.icon.run()
        finally:
            self.server.should_exit = True
            if self.exit_animation is not None:
                self.exit_animation.stop()
            self.icon.stop()
            self.server_thread.join(timeout=10)
            if self.server_thread.is_alive():
                self.server.force_exit = True
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the VPN Hub tray and loopback-only compiled web UI."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--port", type=int, default=8844)
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="open the web UI after the tray server starts",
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
    except (OSError, VpnHubError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
