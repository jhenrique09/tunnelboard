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

from .containers import ContainerService
from .core import DEFAULT_CONFIG, ROOT, load_settings
from .errors import VpnHubError
from .host_tun import host_tun_provider
from .web import create_server


AUTOSTART_MARKER = "VPNHubManaged"
AUTOSTART_LABEL = "io.vpnhub.tray"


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

    def _stop_containers(self, settings: Any) -> tuple[int, list[str]]:
        containers = self.container_service_factory()
        failures: list[str] = []
        for client in settings.clients:
            try:
                containers.stop(settings, client)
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
        count, failures = self._stop_containers(settings)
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
        return [
            str(self.python_executable),
            "-m",
            "vpnhub.tray",
            "--config",
            str(self.config_path),
            "--port",
            str(self.port),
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


def generic_icon() -> Any:
    """Draw a dependency-light placeholder until the product icon is selected."""
    try:
        from PIL import Image, ImageDraw
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise VpnHubError(
            "tray image support is missing; install the project dependencies"
        ) from error
    image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((4, 4, 60, 60), radius=14, fill=(31, 96, 180, 255))
    draw.line((19, 22, 32, 32, 45, 22), fill="white", width=5, joint="curve")
    draw.line((32, 32, 32, 47), fill="white", width=5)
    for x, y in ((19, 22), (45, 22), (32, 47)):
        draw.ellipse((x - 6, y - 6, x + 6, y + 6), fill="white")
    return image


def load_tray_backend() -> Any:
    try:
        import pystray
    except ImportError as error:  # pragma: no cover - exercised by an installation
        raise VpnHubError(
            "system tray support is missing; install the project dependencies"
        ) from error
    return pystray


def configure_macos_accessory_application(
    *, system: str | None = None, appkit: Any | None = None
) -> Any | None:
    """Keep the unbundled tray in the menu bar and out of the macOS Dock."""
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
    accepted = application.setActivationPolicy_(
        appkit.NSApplicationActivationPolicyAccessory
    )
    if accepted is False:
        raise VpnHubError("macOS refused the tray accessory activation policy")
    return application


class TrayApplication:
    def __init__(
        self,
        config_path: Path,
        *,
        port: int = 8844,
        open_browser: bool = False,
        controller: LifecycleController | None = None,
        autostart: AutostartManager | None = None,
        server_factory=create_server,
        browser_opener: Callable[[str], Any] = webbrowser.open,
    ) -> None:
        self.config_path = config_path
        self.port = port
        self.url = f"http://127.0.0.1:{port}/"
        self.open_browser_on_start = open_browser
        self.controller = controller or LifecycleController(config_path)
        self.autostart = autostart or AutostartManager(config_path, port=port)
        self.server = server_factory(config_path, port=port)
        self.browser_opener = browser_opener
        self.icon: Any | None = None
        self.server_thread: threading.Thread | None = None
        self._busy = False
        self._busy_lock = threading.Lock()

    def _notify(self, message: str, *, title: str = "VPN Hub") -> None:
        icon = self.icon
        if icon is not None and getattr(icon, "HAS_NOTIFICATION", False):
            try:
                icon.notify(message, title)
                return
            except Exception:
                pass
        print(f"{title}: {message}", file=sys.stderr)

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

    def _dispatch(self, label: str, action: Callable[[], str]) -> None:
        if not self._is_idle():
            self._notify("Another tray action is still running.")
            return
        self._set_busy(True)

        def work() -> None:
            try:
                self._notify(action())
            except (OSError, VpnHubError) as error:
                self._notify(str(error), title=f"VPN Hub — {label} failed")
            finally:
                self._set_busy(False)

        threading.Thread(target=work, name=f"vpnhub-{label}", daemon=True).start()

    def stop_all(self, *_args: Any) -> None:
        self._dispatch("stop-all", self.controller.stop_all)

    def stop_sing_box(self, *_args: Any) -> None:
        self._dispatch("stop-sing-box", self.controller.stop_sing_box)

    def stop_containers(self, *_args: Any) -> None:
        self._dispatch("stop-containers", self.controller.stop_containers)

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

    def quit(self, icon: Any | None = None, *_args: Any) -> None:
        """Stop only the unprivileged tray and web server process."""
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
                "Stop",
                pystray.Menu(
                    pystray.MenuItem("Everything", self.stop_all, enabled=self._is_idle),
                    pystray.MenuItem(
                        "Only sing-box", self.stop_sing_box, enabled=self._is_idle
                    ),
                    pystray.MenuItem(
                        "Only VPN containers",
                        self.stop_containers,
                        enabled=self._is_idle,
                    ),
                ),
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit VPN Hub UI", self.quit),
        )
        icon_options = (
            {"darwin_nsapplication": macos_application}
            if macos_application is not None
            else {}
        )
        self.icon = pystray.Icon(
            "vpnhub", generic_icon(), "VPN Hub", menu, **icon_options
        )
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
