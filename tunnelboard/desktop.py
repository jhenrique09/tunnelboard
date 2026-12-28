# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""pywebview desktop entry point with no HTTP application listener."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, unquote, urlparse

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .application import CONNECTION_MONITOR_INTERVAL_SECONDS, TunnelBoardApplication
from .desktop_bridge import DesktopBridge
from .desktop_clipboard import read_desktop_clipboard
from .desktop_linux import LinuxDesktopWindow, linux_web_engine_version
from .desktop_logging import desktop_output
from .core import load_settings
from .errors import TunnelBoardError, operator_message_of
from .localization import (
    effective_locale,
    localize,
    localize_text,
    message,
    system_locale,
)
from .process import restore_library_path
from .single_instance import SingleInstance
from .tray import (
    AutostartManager,
    DesktopTrayController,
    LifecycleController,
    TrayStatus,
    TrayConnectionMenuItem,
    application_icon_path,
    configure_macos_application,
    install_macos_termination_handler,
    set_macos_application_icon,
    tray_is_connecting,
    tray_status,
)


DESKTOP_FRAGMENT = "tunnelboard_transport=pywebview"
FRONTEND_LOAD_CHECK_DELAY_SECONDS = 0.5
WINDOW_SIZE = (1280, 820)
MINIMUM_WINDOW_SIZE = (900, 620)


def save_desktop_file(
    window: Any,
    dialog_type: Any,
    filename: str,
    content: str,
) -> bool:
    """Save one generated archive through an explicit native destination dialog."""
    if window is None:
        raise TunnelBoardError("desktop window is unavailable")
    selected = window.create_file_dialog(
        dialog_type,
        save_filename=filename,
        file_types=("JSON files (*.json)",),
    )
    if not selected:
        return False
    selected_path = selected[0] if isinstance(selected, (list, tuple)) else selected
    destination = Path(selected_path)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return True


def load_webview() -> Any:
    try:
        import webview
    except ImportError as error:
        raise TunnelBoardError(
            "desktop support is missing; install the desktop dependency group"
        ) from error
    return webview


def install_macos_context_menu(
    *, system: str | None = None, webkit_host: Any = None, objc: Any = None
) -> None:
    """Preserve WebKit's native editing menu with pywebview debug disabled.

    Call on the Cocoa thread after the backend has created its view. The pinned
    pywebview backend otherwise removes every menu item in willOpenMenu:withEvent:.
    This replaces only that suppression; WebKit still owns selection, clipboard
    actions, localization and which commands apply to the clicked element.
    """
    if (system or platform.system()) != "Darwin":
        return
    if webkit_host is None:
        from webview.platforms.cocoa import BrowserView

        webkit_host = BrowserView.WebKitHost
    if objc is None:
        import objc

    def preserve_menu(_view, _menu, _event):
        return None

    objc.classAddMethods(webkit_host, [
        objc.selector(
            preserve_menu,
            selector=b"willOpenMenu:withEvent:",
            signature=b"v@:@@",
        )
    ])


def desktop_backend(system: str | None = None) -> str:
    selected = system or platform.system()
    try:
        return {"Darwin": "cocoa", "Windows": "edgechromium", "Linux": "gtk"}[selected]
    except KeyError as error:
        raise TunnelBoardError(f"desktop mode is not supported on {selected}") from error


def desktop_window_platform(system: str | None = None) -> str:
    """Return the stable frontend name for the active native window backend."""
    selected = system or platform.system()
    try:
        return {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}[selected]
    except KeyError as error:
        raise TunnelBoardError(f"desktop mode is not supported on {selected}") from error


def schedule_desktop_callback(callback: Callable[[], None]) -> None:
    """Run Cocoa work on its main thread and other backends immediately."""
    if platform.system() != "Darwin":
        callback()
        return
    try:
        from PyObjCTools.AppHelper import callAfter
    except ImportError as error:  # pragma: no cover - installation failure
        raise TunnelBoardError("macOS desktop scheduler is missing") from error
    callAfter(callback)


def start_desktop_tray(start: Callable[[], None]) -> None:
    """Start the tray where its backend expects it: on Linux, the GTK thread."""
    if platform.system() != "Linux":
        start()
        return
    from .desktop_linux import start_tray_on_gtk_thread

    start_tray_on_gtk_thread(start)


def maximize_desktop_window(
    window: Any,
    *,
    system: str | None = None,
    scheduler: Callable[[Callable[[], None]], None] = schedule_desktop_callback,
) -> None:
    """Maximize without covering the macOS menu bar or Dock."""
    if (system or platform.system()) != "Darwin":
        window.maximize()
        return
    native_window = getattr(window, "native", None)
    if native_window is None:
        window.maximize()
        return

    def maximize_visible_frame() -> None:
        screen = native_window.screen()
        if screen is None:
            window.maximize()
            return
        native_window.setFrame_display_(screen.visibleFrame(), True)

    scheduler(maximize_visible_frame)


STATUS_NOTIFIER_PROBE_TIMEOUT_SECONDS = 2


def linux_status_notifier_available(
    *,
    system: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    which: Callable[[str], str | None] = shutil.which,
) -> bool:
    """Report whether the desktop session can show a tray icon.

    pystray on Linux needs a StatusNotifier host; stock GNOME has none without
    an AppIndicator extension, so an icon created there is invisible. Other
    platforms always have a notification area. An unanswerable probe counts as
    no host, which keeps the window reachable.
    """
    if (system or platform.system()) != "Linux":
        return True
    gdbus = which("gdbus")
    if gdbus is None:
        return False
    try:
        result = runner(
            [
                gdbus, "call", "--session",
                "--dest", "org.freedesktop.DBus",
                "--object-path", "/org/freedesktop/DBus",
                "--method", "org.freedesktop.DBus.NameHasOwner",
                "org.kde.StatusNotifierWatcher",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=STATUS_NOTIFIER_PROBE_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and "true" in result.stdout.lower()


def run_desktop_startup_task(callback: Callable[[], None]) -> None:
    """Run startup reconciliation without blocking the desktop event loop."""
    threading.Thread(
        target=callback,
        name="tunnelboard-routing-startup",
        daemon=True,
    ).start()


def run_desktop_background_task(callback: Callable[[], None]) -> None:
    """Run tray-selected lifecycle work away from the native GUI thread."""
    threading.Thread(
        target=callback,
        name="tunnelboard-tray-action",
        daemon=True,
    ).start()


def run_desktop_exit_task(callback: Callable[[], None]) -> None:
    """Stop the network for an AppKit termination without blocking its event loop."""
    threading.Thread(
        target=callback,
        name="tunnelboard-exit-cleanup",
        daemon=True,
    ).start()


class ExitNetworkCleanup:
    """Stop every running connection and host routing once when the app quits.

    Every way out of the desktop application ends here: the tray's quit item,
    AppKit's Quit, and closing the window when there is no tray. Leaving routes or
    tunnels behind a closed application makes a failing route impossible to
    explain, so quitting always stops them. The lock lets a late exit path wait for
    a stop already in progress instead of running a second one.
    """

    def __init__(
        self, lifecycle: Any, *, before_stop: Callable[[], None] | None = None
    ) -> None:
        self.lifecycle = lifecycle
        # Stops connection monitoring first: a poll observed mid-shutdown would
        # publish every connection as stopped and park it behind the
        # unavailable page, and notify about stops the user asked for.
        self.before_stop = before_stop
        self._lock = threading.Lock()
        self._attempted = False

    def _before_stop(self) -> None:
        if self.before_stop is None:
            return
        try:
            self.before_stop()
        except Exception:
            traceback.print_exc()

    def stop_all(self) -> str:
        """Stop now and raise a failure, for an exit path that can show it."""
        with self._lock:
            self._attempted = True
            self._before_stop()
            return self.lifecycle.stop_all()

    def ensure_stopped(self) -> None:
        """Stop unless an exit path already did, reporting a failure on stderr."""
        with self._lock:
            if self._attempted:
                return
            self._attempted = True
            self._before_stop()
            try:
                self.lifecycle.stop_all()
            except Exception:
                traceback.print_exc()


def run_delayed_desktop_task(callback: Callable[[], None]) -> None:
    """Schedule a short non-blocking check after the native page load event."""
    timer = threading.Timer(FRONTEND_LOAD_CHECK_DELAY_SECONDS, callback)
    timer.daemon = True
    timer.start()


class DesktopMonitor:
    """Run the shared status observation without an asyncio or HTTP server."""

    def __init__(
        self,
        application: TunnelBoardApplication,
        interval: float = CONNECTION_MONITOR_INTERVAL_SECONDS,
    ) -> None:
        self.application = application
        self.interval = interval
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        def run() -> None:
            last_failure: tuple[type[Exception], str] | None = None
            while not self.stop_event.is_set():
                try:
                    self.application.poll_connections()
                    last_failure = None
                except Exception as error:
                    failure = (type(error), str(error))
                    if failure != last_failure:
                        traceback.print_exc()
                        last_failure = failure
                self.stop_event.wait(self.interval)

        self.thread = threading.Thread(
            target=run,
            name="tunnelboard-desktop-monitor",
            daemon=True,
        )
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None


class DesktopApplication:
    """Coordinate pywebview, tray, single-instance activation and shared services."""

    def __init__(
        self,
        *,
        paths: ApplicationPaths = DEFAULT_PATHS,
        config_path: Path | None = None,
        tray_only: bool = False,
        dev_url: str | None = None,
        webview_loader: Callable[[], Any] = load_webview,
        application_factory=TunnelBoardApplication,
        tray_factory=DesktopTrayController,
        instance_factory=SingleInstance,
        macos_application_factory=configure_macos_application,
        macos_termination_handler=install_macos_termination_handler,
        macos_icon_setter=set_macos_application_icon,
        macos_context_menu_installer=install_macos_context_menu,
        desktop_scheduler=schedule_desktop_callback,
        routing_start_runner=run_desktop_startup_task,
        delayed_task_runner=run_delayed_desktop_task,
        lifecycle_factory=LifecycleController,
        exit_task_runner=run_desktop_exit_task,
        tray_host_probe: Callable[[], bool] = linux_status_notifier_available,
        tray_starter: Callable[[Callable[[], None]], None] = start_desktop_tray,
        tray_action_runner: Callable[[Callable[[], None]], None] = run_desktop_background_task,
        linux_window_factory: Callable[..., Any] | None = (
            LinuxDesktopWindow if platform.system() == "Linux" else None
        ),
    ) -> None:
        self.paths = paths
        self.config_path = config_path or paths.config
        self.tray_only = tray_only
        self.dev_url = self._validate_dev_url(dev_url) if dev_url else None
        # A persisted WebKit document can retain an earlier browser-only CSP.
        # Give each development process a fresh HTTP cache key, not just a fragment.
        self._dev_page_id = secrets.token_hex(12) if self.dev_url else None
        self.webview_loader = webview_loader
        self.application_factory = application_factory
        self.tray_factory = tray_factory
        self.instance = instance_factory(paths.runtime)
        self.macos_application_factory = macos_application_factory
        self.macos_termination_handler = macos_termination_handler
        self.macos_icon_setter = macos_icon_setter
        self.macos_context_menu_installer = macos_context_menu_installer
        self.desktop_scheduler = desktop_scheduler
        self.routing_start_runner = routing_start_runner
        self.delayed_task_runner = delayed_task_runner
        self.lifecycle_factory = lifecycle_factory
        self.exit_task_runner = exit_task_runner
        self.tray_host_probe = tray_host_probe
        self.tray_starter = tray_starter
        self.tray_action_runner = tray_action_runner
        self.linux_window_factory = linux_window_factory
        self.linux_window: Any | None = None
        # A positive origin check holds for one document. pywebview fires
        # before_load for every new document before it exposes the bridge, and
        # _before_load starts a new generation, so a cached approval never
        # outlives its document. Negative answers are not cached.
        self._origin_lock = threading.Lock()
        self._origin_generation = 0
        self._origin_approved_generation: int | None = None
        # True only after the tray started and the session can display it.
        self._tray_visible = False
        self.exit_cleanup: ExitNetworkCleanup | None = None
        self.window: Any | None = None
        self.bridge: DesktopBridge | None = None
        self.application: TunnelBoardApplication | None = None
        self.tray: DesktopTrayController | None = None
        # A tray turned off in Settings stays registered but hidden: stopping a
        # pystray icon on macOS stops the NSApplication that pywebview shares.
        self._hidden_tray: DesktopTrayController | None = None
        self.monitor: DesktopMonitor | None = None
        self._quitting = False
        self._session_started = False
        self._quit_lock = threading.Lock()
        self._tray_start_lock = threading.Lock()
        self._tray_start_scheduled = False
        self._termination_handler_scheduled = False
        self._context_menu_scheduled = False
        self._dock_hidden = False
        self._frontend_load_confirmed = False
        self._frontend_load_recovery_attempted = False
        self._frontend_readiness: dict[str, object] | None = None
        self._tray_status: TrayStatus = "standby"
        self._tray_connection_loading = False
        self._tray_operation_loading = False
        self._tray_states: dict[str, object] = {}
        self._window_maximized = False
        self._window_geometry: tuple[int, int, int, int] | None = None
        # Serializes toggle_maximize: two bridge calls could otherwise both read
        # the same state and record the maximized frame as the restore geometry.
        self._window_lock = threading.Lock()
        self._approved_origin: tuple[str, str, int | None] | None = None
        self._macos_termination_delegate: Any | None = None

    @property
    def url(self) -> str:
        if self.dev_url is not None:
            return f"{self.dev_url}?tunnelboard_dev={self._dev_page_id}#{DESKTOP_FRAGMENT}"
        index = (self.paths.web / "index.html").resolve()
        if not index.is_file():
            raise TunnelBoardError(
                f"compiled web UI not found at {index}; run npm --prefix web run build"
            )
        # pywebview serves the bundle from a fixed loopback port, so the document
        # URL is identical across releases. Before its asset server sent
        # Cache-Control, WebKit reused a cached index.html after an update, which
        # loaded the previous release's scripts against the new host. A key
        # derived from the shipped document changes exactly when the UI does
        # whatever the server sends, and keeps the origin, and with it local
        # storage, stable.
        revision = hashlib.sha256(index.read_bytes()).hexdigest()[:16]
        return f"{index}?ui={revision}#{DESKTOP_FRAGMENT}"

    def _text(self, code: str) -> str:
        preference = "system"
        if self.application is not None:
            try:
                preference = str(
                    self.application.application_preferences().get("locale", "system")
                )
            except Exception:
                preference = "system"
        return localize(message(code), effective_locale(preference))

    def run(self) -> int:
        # Own the instance before preparing data: initialize_data clears the
        # staging directory, which a running instance may be uploading into.
        if not self.instance.acquire():
            if self.dev_url is not None:
                print(
                    "Desktop development cannot start while another TunnelBoard "
                    "instance uses the same data directory. Quit it from the "
                    "application or tray menu, then restart the development launcher. "
                    "Closing the window may only hide it in the tray.",
                    file=sys.stderr,
                )
                return 1
            self.instance.activate_existing()
            return 0
        try:
            if self.paths.bundled:
                self.paths.initialize_data()
            self.paths.webview_storage.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name != "nt":
                self.paths.webview_storage.chmod(0o700)
            webview = self.webview_loader()
            self.application = self.application_factory(
                self.config_path,
                paths=self.paths,
                notification_sink=self._notify,
                status_sink=self._update_tray_status,
                activity_sink=self._update_tray_activity,
                preference_sink=self._preferences_changed,
            )
            self.exit_cleanup = ExitNetworkCleanup(
                self.lifecycle_factory(self.config_path),
                before_stop=self._stop_monitor,
            )
            background_starter = getattr(
                self.application, "start_background_services", None
            )
            if background_starter is not None:
                background_starter()
            organization_sink_setter = getattr(
                self.application, "set_organization_sink", None
            )
            if organization_sink_setter is not None:
                organization_sink_setter(self._update_tray_organization)
            self.bridge = DesktopBridge(
                self.application,
                owner=secrets.token_urlsafe(24),
                origin_checker=self._origin_allowed,
                clipboard_reader=read_desktop_clipboard,
                archive_saver=lambda filename, content: save_desktop_file(
                    self.window,
                    webview.FileDialog.SAVE,
                    filename,
                    content,
                ),
                window_action=self._control_window,
                window_platform=desktop_window_platform(),
            )
            self.window = webview.create_window(
                "TunnelBoard",
                self.url,
                js_api=self.bridge.javascript_api(),
                width=WINDOW_SIZE[0],
                height=WINDOW_SIZE[1],
                min_size=MINIMUM_WINDOW_SIZE,
                # A Linux window manager maximizes and tiles only a resizable window.
                resizable=self.linux_window_factory is not None,
                frameless=True,
                easy_drag=False,
                text_select=True,
                hidden=self.tray_only,
                confirm_close=False,
                background_color="#071017",
            )
            if self.linux_window_factory is not None:
                self.linux_window = self.linux_window_factory(
                    self.window,
                    preferred_size=WINDOW_SIZE,
                    minimum_size=MINIMUM_WINDOW_SIZE,
                )
                self.window.events.before_show += self.linux_window.attach
            self.window.events.closing += self._on_closing
            self.window.events.closed += self._on_closed
            self.window.events.before_load += self._before_load
            self.window.events.shown += self._on_shown
            self.window.events.loaded += self._on_loaded
            webview.start(
                self._started,
                gui=desktop_backend(),
                debug=False,
                icon=str(application_icon_path(self.paths)),
                private_mode=False,
                storage_path=str(self.paths.webview_storage),
            )
            return 0
        finally:
            self._cleanup()

    def open_window(self) -> None:
        if self._dock_hidden:
            self.desktop_scheduler(self._show_window)
            return
        self._show_window()

    def _open_route_review(self, client: str) -> None:
        """A route-update notification action: show the window and open the review."""
        if self.application is not None:
            self.application.request_ui_action("route_review", client)
        self.open_window()

    def _show_window(self) -> None:
        if self.window is None:
            return
        if self._dock_hidden:
            try:
                macos_application = self.macos_application_factory(accessory=False)
                self.macos_icon_setter(
                    macos_application,
                    application_icon_path(self.paths),
                )
            except (OSError, TunnelBoardError):
                pass
            self._dock_hidden = False
        try:
            if self.linux_window is not None:
                self.linux_window.reveal()
                return
            # Keep the maximized state and its restore geometry: the window is
            # not resizable, so only toggle_maximize can bring it back.
            self.window.show()
            self.window.restore()
        except Exception:
            pass

    def _control_window(self, action: str) -> dict[str, object]:
        """Perform one allowlisted native window action for the trusted SPA."""
        window = self.window
        if window is None:
            raise TunnelBoardError("desktop window is unavailable")
        if action == "minimize":
            window.minimize()
        elif action == "start_drag" and self.linux_window is not None:
            self.linux_window.start_drag()
            return {"action": action, "maximized": self.linux_window.maximized}
        elif action == "toggle_maximize":
            if self.linux_window is not None:
                return {
                    "action": action,
                    "maximized": self.linux_window.toggle_maximize(),
                }
            with self._window_lock:
                return self._toggle_maximize(window)
        elif action == "close":
            self.desktop_scheduler(self._close_window)
        else:
            raise TunnelBoardError("desktop window action is invalid")
        return {
            "action": action,
            "maximized": (
                self._window_maximized
                if self.linux_window is None
                else self.linux_window.maximized
            ),
        }

    def _toggle_maximize(self, window: Any) -> dict[str, object]:
        if self._window_maximized:
            window.restore()
            if self._window_geometry is not None:
                x, y, width, height = self._window_geometry
                window.resize(width, height)
                window.move(x, y)
            self._window_maximized = False
            self._window_geometry = None
        else:
            self._window_geometry = (
                window.x,
                window.y,
                window.width,
                window.height,
            )
            maximize_desktop_window(window, scheduler=self.desktop_scheduler)
            self._window_maximized = True
        return {"action": "toggle_maximize", "maximized": self._window_maximized}

    def _close_window(self) -> None:
        if self.window is None:
            return
        if self._quitting or not self._tray_hosts_window():
            self.window.destroy()
            return
        self._hide_window_to_tray()

    def _hide_window_to_tray(self) -> None:
        if self.window is not None:
            self.window.hide()
        self._dock_hidden = True
        try:
            self.macos_application_factory(accessory=True)
        except (OSError, TunnelBoardError):
            pass

    def _begin_tray_quit(self) -> None:
        """Hide the desktop window as soon as tray exit begins."""
        if not self._begin_quit():
            return
        if self.window is not None:
            try:
                self.window.hide()
            except Exception:
                pass

    def _finish_tray_quit(self) -> None:
        """Destroy the hidden window after the tray exit presentation."""
        self._destroy_window()

    def _destroy_window(self) -> None:
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                pass

    def _begin_quit(self) -> bool:
        with self._quit_lock:
            if self._quitting:
                return False
            self._quitting = True
        with self._tray_start_lock:
            self._tray_start_scheduled = False
        return True

    @staticmethod
    def _startup_step(step: Callable[[], None]) -> None:
        """Run one startup step so its failure cannot skip the following ones."""
        try:
            step()
        except Exception:
            traceback.print_exc()

    def _started(self) -> None:
        application = self.application
        if application is None:
            return
        # From here the user can reach connections, so leaving the application
        # stops them. A startup that fails earlier leaves running tunnels alone.
        self._session_started = True
        # First, and on its own thread: nothing below may delay host routing.
        self._startup_step(
            lambda: self.routing_start_runner(self._reconcile_host_routing_at_startup)
        )
        try:
            application.reconcile_autostart_at_startup()
        except Exception:
            traceback.print_exc()
            self._notify(
                self._text("notification.autostart_repair.title"),
                self._text("notification.autostart_repair.body"),
            )
        self._startup_step(self._start_tray_from_preferences)
        self._startup_step(lambda: self.instance.watch(self.open_window))

        def start_monitor() -> None:
            self.monitor = DesktopMonitor(application)
            self.monitor.start()

        self._startup_step(start_monitor)
        if not self.tray_only or self.tray is None:
            self.open_window()

    def _tray_hosts_window(self) -> bool:
        """Whether hiding the window leaves a visible tray icon to reopen it."""
        return self.tray is not None and self._tray_visible

    def _start_tray_from_preferences(self) -> None:
        if self.application is None:
            return
        if not self.application.application_preferences()["show_in_tray"]:
            return
        self._create_tray()
        if self.window is not None and self.window.events.loaded.is_set():
            self._schedule_tray_start()

    def _reconcile_host_routing_at_startup(self) -> None:
        application = self.application
        if application is None:
            return
        try:
            application.reconcile_host_routing_at_startup()
        except Exception:
            traceback.print_exc()
            self._notify(
                self._text("notification.routing_startup.title"),
                self._text("notification.routing_startup.body"),
            )

    def _on_loaded(self) -> None:
        self._schedule_tray_start()
        if self.dev_url is not None:
            self.delayed_task_runner(
                lambda: self._capture_frontend_readiness(remaining_attempts=20)
            )
        if not self._frontend_load_confirmed:
            self.delayed_task_runner(self._check_frontend_load)

    def _capture_frontend_readiness(self, *, remaining_attempts: int = 0) -> None:
        """Record only bridge readiness flags, never page content or session tokens."""
        if self.window is None or self._quitting:
            return
        snapshot: dict[str, object] = {"processId": os.getpid()}
        temporary: str | None = None
        try:
            raw = self.window.run_js("""(() => {
              let dynamicCodeAllowed = false;
              let dynamicCodeError = null;
              try { dynamicCodeAllowed = new Function('return true')(); }
              catch (error) { dynamicCodeError = error.name; }
              return JSON.stringify({
                dynamicCodeAllowed,
                dynamicCodeError,
                createApiPresent: typeof window.pywebview?._createApi === 'function',
                apiMethodCount: Object.keys(window.pywebview?.api || {}).length,
                nativeBridgePresent: Boolean(window.webkit?.messageHandlers?.jsBridge),
                documentReady: document.readyState,
                desktopRequested: location.hash.includes('tunnelboard_transport=pywebview') ||
                    new URLSearchParams(location.search).get('tunnelboard_transport') === 'pywebview',
                bridgePresent: typeof window.pywebview === 'object',
                handshakePresent: typeof window.pywebview?.api?.handshake === 'function',
                invokePresent: typeof window.pywebview?.api?.invoke === 'function',
                sessionReady: Boolean(window.__TUNNELBOARD_DESKTOP__),
                randomUUIDPresent: typeof window.crypto?.randomUUID === 'function',
                dragRegions: document.querySelectorAll('.pywebview-drag-region').length
              });
            })()""")
            snapshot.update(json.loads(raw))
        except Exception as error:
            snapshot["probeError"] = type(error).__name__
        try:
            if snapshot == self._frontend_readiness:
                return
            self.paths.runtime.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.paths.runtime,
                prefix=".desktop-frontend-", delete=False,
            ) as output:
                temporary = output.name
                json.dump(snapshot, output)
            os.replace(output.name, self.paths.runtime / "desktop-frontend.json")
            self._frontend_readiness = snapshot
            print(f"[desktop-dev] Frontend readiness: {snapshot}", file=sys.stderr, flush=True)
        except Exception:
            traceback.print_exc()
        finally:
            if temporary is not None:
                Path(temporary).unlink(missing_ok=True)
            if remaining_attempts > 0 and not (
                snapshot.get("sessionReady") and snapshot.get("dragRegions")
            ):
                self.delayed_task_runner(
                    lambda: self._capture_frontend_readiness(remaining_attempts=remaining_attempts - 1)
                )

    def _check_frontend_load(self) -> None:
        window = self.window
        if window is None or self._frontend_load_confirmed or self._quitting:
            return
        try:
            title = window.evaluate_js("document.title")
        except Exception:
            return
        if title != "Internal Error":
            self._frontend_load_confirmed = True
            return
        if self._frontend_load_recovery_attempted:
            print(
                "Desktop frontend still reports Internal Error after one reload.",
                file=sys.stderr,
            )
            return
        self._frontend_load_recovery_attempted = True
        try:
            window.load_url(self.url)
        except Exception:
            traceback.print_exc()

    def _on_shown(self) -> None:
        if self.dev_url is not None:
            self.delayed_task_runner(self._capture_frontend_readiness)
        if not self._context_menu_scheduled:
            self._context_menu_scheduled = True
            self.desktop_scheduler(self.macos_context_menu_installer)
        self._schedule_termination_handler()

    def _schedule_termination_handler(self) -> None:
        if self._termination_handler_scheduled:
            return
        self._termination_handler_scheduled = True
        self.desktop_scheduler(self._install_termination_handler)

    def _install_termination_handler(self) -> None:
        if self._quitting:
            return
        self._macos_termination_delegate = self.macos_termination_handler(
            self._on_native_quit,
            self.open_window,
            on_terminate_later=self._on_native_terminate,
        )

    def _schedule_tray_start(self) -> None:
        if self.tray is None or self._quitting:
            return
        with self._tray_start_lock:
            if self._tray_start_scheduled:
                return
            self._tray_start_scheduled = True
        scheduled_tray = self.tray
        self.desktop_scheduler(lambda: self._start_tray(scheduled_tray))

    def _start_tray(self, scheduled_tray: DesktopTrayController | None) -> None:
        if scheduled_tray is None or scheduled_tray is not self.tray or self._quitting:
            return
        macos_application = self.macos_application_factory(accessory=self.tray_only)
        try:
            self.macos_icon_setter(
                macos_application,
                application_icon_path(self.paths),
            )
        except (OSError, TunnelBoardError):
            pass
        try:
            self.tray_starter(
                lambda: scheduled_tray.start(macos_application=macos_application)
            )
            self._tray_visible = bool(self.tray_host_probe())
        except Exception:
            traceback.print_exc()
            self._tray_visible = False
        if not self._tray_visible:
            # Without a visible icon a hidden window could never be reopened.
            self._dock_hidden = False
            if self.tray_only:
                self._show_window()
            return
        self._dock_hidden = self.tray_only

    def _create_tray(self) -> None:
        if self.tray is not None:
            return
        lifecycle = self.exit_cleanup or ExitNetworkCleanup(
            self.lifecycle_factory(self.config_path),
            before_stop=self._stop_monitor,
        )
        executable = Path(sys.executable) if bool(getattr(sys, "frozen", False)) else None
        autostart = AutostartManager(
            self.config_path,
            port=8844,
            project_root=self.paths.data_root,
            installed_executable=executable,
        )
        self.tray = self.tray_factory(
            on_open=self.open_window,
            on_quit=self._finish_tray_quit,
            on_quit_started=self._begin_tray_quit,
            lifecycle=lifecycle,
            autostart=autostart,
            paths=self.paths,
            quit_scheduler=self.desktop_scheduler,
            in_app_action_opener=self._open_route_review,
            autostart_setter=self._set_start_at_login,
            locale_preference=(
                str(self.application.application_preferences().get("locale", "system"))
                if self.application is not None
                else "system"
            ),
        )
        self.tray.set_status(
            self._tray_status,
            loading=self._tray_connection_loading or self._tray_operation_loading,
        )
        self._refresh_tray_presentation()

    def _set_start_at_login(self, enabled: bool) -> None:
        """Apply the tray toggle through the saved application preferences."""
        application = self.application
        if application is None:
            raise TunnelBoardError("the desktop application is not ready")
        preferences = application.application_preferences()
        application.update_application_preferences(
            show_in_tray=preferences["show_in_tray"] is True,
            start_at_login=enabled,
            locale=str(preferences.get("locale", "system")),
        )

    def _preferences_changed(self, preferences: dict[str, object]) -> None:
        show_in_tray = preferences["show_in_tray"] is True
        locale = (
            str(preferences["locale"])
            if isinstance(preferences.get("locale"), str)
            else None
        )
        self.desktop_scheduler(
            lambda: self._apply_desktop_preferences(show_in_tray, locale)
        )

    def _update_tray_status(self, states: Mapping[str, object]) -> None:
        status = tray_status(states)
        loading = tray_is_connecting(states)
        snapshot = dict(states)
        self.desktop_scheduler(
            lambda: self._apply_tray_status(
                status, connection_loading=loading, states=snapshot
            )
        )

    def _update_tray_activity(self, active: bool) -> None:
        self.desktop_scheduler(lambda: self._apply_tray_activity(active))

    def _update_tray_organization(self) -> None:
        self.desktop_scheduler(self._refresh_tray_presentation)

    def _apply_tray_activity(self, active: bool) -> None:
        self._tray_operation_loading = active
        self._refresh_tray_presentation()

    def _apply_tray_status(
        self,
        status: TrayStatus,
        *,
        connection_loading: bool = False,
        states: Mapping[str, object] | None = None,
    ) -> None:
        self._tray_status = status
        self._tray_connection_loading = connection_loading
        if states is not None:
            self._tray_states = dict(states)
        self._refresh_tray_presentation()

    def _refresh_tray_presentation(self) -> None:
        if self.tray is not None:
            self.tray.set_status(
                self._tray_status,
                loading=(
                    self._tray_connection_loading or self._tray_operation_loading
                ),
            )
            if self.application is not None and self.config_path.is_file():
                try:
                    settings = load_settings(self.config_path)
                except (OSError, TunnelBoardError) as error:
                    # An invalid clients.json must not break the tray or startup;
                    # the menu keeps its last connections until the file is valid.
                    print(f"Tray connections unavailable: {error}", file=sys.stderr)
                    return
                menu_items = []
                for client in settings.clients:
                    state = self._tray_states.get(client.name)
                    connection_status = str(getattr(state, "status", "stopped"))
                    running = connection_status not in {"stopped", "failed", "unknown"}
                    menu_items.append(TrayConnectionMenuItem(
                        client.name,
                        connection_status,
                        client.favorite,
                        client.group,
                        ("stop", "restart") if running else ("start",),
                        connection_status in {"auth_required", "untrusted"},
                        self._route_updates_available(client.name),
                    ))
                self.tray.set_connections(
                    tuple(menu_items),
                    on_action=self._run_tray_connection_action,
                    on_open_details=self._open_tray_connection,
                )

    def _route_updates_available(self, client: str) -> bool:
        if self.application is None:
            return False
        try:
            summary = self.application.route_sync.summary(client)
        except Exception:
            return False
        return summary.get("status") in {"changes_available", "first_sync"}

    def _run_tray_connection_action(self, target: str, action: str) -> None:
        """Run a tray-selected action on a worker; the tray calls on the GUI thread."""
        application = self.application
        if application is None:
            return

        def run() -> None:
            try:
                if target.startswith("group:"):
                    application.group_lifecycle(target[6:], action)
                    if action in {"start", "restart"}:
                        self.desktop_scheduler(self.open_window)
                else:
                    application.lifecycle(target, action)
                    if action in {"start", "restart"}:
                        self.desktop_scheduler(lambda: self._open_tray_connection(target))
            except (OSError, TunnelBoardError) as error:
                reason = operator_message_of(error)
                detail = (
                    self._text(reason.code)
                    if reason is not None and not reason.arguments
                    else str(error)
                )
                self.desktop_scheduler(lambda: self._notify(self._text("app.name"), detail))
            except Exception:
                traceback.print_exc()

        self.tray_action_runner(run)

    def _open_tray_connection(self, connection: str) -> None:
        self.open_window()
        if self.window is not None:
            try:
                self.window.evaluate_js(
                    "window.dispatchEvent(new CustomEvent('tunnelboard:open-connection', "
                    f"{{detail: {json.dumps(connection)}}}))"
                )
            except Exception:
                pass

    def _apply_desktop_preferences(
        self,
        show_in_tray: bool,
        locale: str | None,
    ) -> None:
        self._apply_tray_visibility(show_in_tray)
        if self.tray is not None and locale is not None:
            self.tray.set_locale(locale)

    def _apply_tray_visibility(self, show_in_tray: bool) -> None:
        if show_in_tray:
            hidden = self._hidden_tray
            if self.tray is None and hidden is not None:
                self._hidden_tray = None
                self.tray = hidden
                if hidden.started:
                    hidden.show()
                    self._refresh_tray_presentation()
                    return
            self._create_tray()
            if self.window is not None and self.window.events.loaded.is_set():
                self._schedule_tray_start()
            return
        tray = self.tray
        self.tray = None
        with self._tray_start_lock:
            self._tray_start_scheduled = False
        if tray is not None:
            # Hide, never stop: pystray's macOS stop ends the shared AppKit run
            # loop and with it the whole application. Stop only when quitting.
            tray.hide()
            self._hidden_tray = tray

    def _notify(self, title: str, message: str, action_url: str | None = None) -> None:
        if self.tray is not None:
            self.tray.notify(title, message, action_url)

    def _on_native_quit(self) -> None:
        """Allow AppKit to complete an explicit Dock/App-menu termination."""
        self._begin_quit()

    def _on_native_terminate(self, reply: Callable[[bool], None]) -> None:
        """Stop the network before AppKit ends the process.

        AppKit exits without returning to Python, so the stop runs before the
        reply. A stop already in progress from the tray is awaited, not repeated.
        """
        self._begin_quit()
        if self.window is not None:
            try:
                self.window.hide()
            except Exception:
                pass
        cleanup = self.exit_cleanup

        def stop_then_terminate() -> None:
            try:
                if cleanup is not None:
                    cleanup.ensure_stopped()
            finally:
                self.desktop_scheduler(lambda: reply(True))

        self.exit_task_runner(stop_then_terminate)

    def _on_closing(self) -> bool:
        if self._quitting:
            return True
        if not self._tray_hosts_window():
            return True
        self._hide_window_to_tray()
        return False

    def _on_closed(self) -> None:
        if self.bridge is not None:
            self.bridge.close()

    def _origin_allowed(self) -> bool:
        with self._origin_lock:
            generation = self._origin_generation
            if self._origin_approved_generation == generation:
                return True
        allowed = self._check_origin()
        if allowed:
            with self._origin_lock:
                if self._origin_generation == generation:
                    self._origin_approved_generation = generation
        return allowed

    def _check_origin(self) -> bool:
        if self.window is None:
            return False
        current = self.window.get_current_url()
        if not isinstance(current, str):
            return False
        parsed = urlparse(current)
        if self.dev_url is not None:
            expected = urlparse(self.dev_url)
            return (
                parsed.scheme == expected.scheme
                and parsed.hostname == expected.hostname
                and parsed.port == expected.port
                and parsed.username is None
                and parsed.password is None
            )
        if parsed.scheme == "file":
            return Path(unquote(parsed.path)).resolve() == (
                self.paths.web / "index.html"
            ).resolve()
        return (
            self._approved_origin is not None
            and (parsed.scheme, parsed.hostname or "", parsed.port)
            == self._approved_origin
        )

    def _before_load(self) -> None:
        with self._origin_lock:
            self._origin_generation += 1
            self._origin_approved_generation = None
        if self.window is None or self.dev_url is not None or self._approved_origin is not None:
            return
        # pywebview exposes the resolved asset-server URL before its native view
        # is ready. Calling get_current_url here waits for that same startup event
        # and deadlocks the bridge injection.
        current = getattr(self.window, "real_url", None)
        if not isinstance(current, str):
            return
        parsed = urlparse(current)
        if (
            parsed.scheme == "http"
            and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            and parsed.port is not None
            and parsed.path in {"/", "/index.html"}
        ):
            self._approved_origin = (parsed.scheme, parsed.hostname, parsed.port)

    def _stop_monitor(self) -> None:
        monitor = self.monitor
        self.monitor = None
        if monitor is not None:
            monitor.stop()

    def _cleanup(self) -> None:
        self._stop_monitor()
        if self.exit_cleanup is not None and self._session_started:
            self.exit_cleanup.ensure_stopped()
        if self.bridge is not None:
            self.bridge.close()
            self.bridge = None
        for tray in (self.tray, self._hidden_tray):
            if tray is not None:
                tray.stop()
        self.tray = None
        self._hidden_tray = None
        if self.application is not None:
            self.application.shutdown()
            self.application = None
        self.instance.close()
        self._macos_termination_delegate = None

    @staticmethod
    def _validate_dev_url(value: str) -> str:
        parsed = urlparse(value)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.port is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or parse_qs(parsed.query)
        ):
            raise TunnelBoardError("desktop dev URL must be a plain loopback HTTP origin")
        return value.rstrip("/") + "/"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=_desktop_text("desktop.description"))
    configuration = parser.add_mutually_exclusive_group()
    configuration.add_argument("--config", type=Path)
    configuration.add_argument(
        "--app-data",
        action="store_true",
        help="use platform AppData with resources from the source checkout",
    )
    parser.add_argument("--tray-only", action="store_true")
    parser.add_argument("--dev-url")
    parser.add_argument("--diagnose", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--diagnostic-output", type=Path, help=argparse.SUPPRESS)
    parser.add_argument(
        "--uninstall-cleanup-runtime", action="store_true", help=argparse.SUPPRESS
    )
    return parser


def _desktop_text(
    code: str, **arguments: str | int | float | bool | None
) -> str:
    return localize_text(code, arguments, system_locale())


def frozen_diagnostics(paths: ApplicationPaths) -> dict[str, object]:
    """Validate frozen resources and GUI imports without changing host state."""
    if not paths.bundled:
        raise TunnelBoardError("frozen diagnostics require a bundled application")
    required = {
        "web": paths.web / "index.html",
        "configuration_template": paths.config_template,
        "compose_template": paths.templates / "driver-compose.yaml.tmpl",
        "sing_box_template": paths.templates / "sing-box.json.tmpl",
        "driver_image_manifest": paths.driver_images_manifest,
        "documentation": paths.resources_root / "docs/QUICK_START.md",
    }
    missing = [name for name, path in required.items() if not path.is_file()]
    if missing:
        raise TunnelBoardError(f"bundled resources are missing: {', '.join(missing)}")
    import pystray  # noqa: F401
    import webview  # noqa: F401

    web_engine = linux_web_engine_version() if platform.system() == "Linux" else None

    from .embedded_images import (
        catalogue_archive,
        parse_catalogue,
        verify_archive,
        verify_manifest,
    )
    from .credentials import SystemCredentialStore
    from .routing_service import verify_resources

    from ._embedded_driver_catalogue import CATALOGUE

    entries = parse_catalogue()
    credential_store = SystemCredentialStore()
    credential_backend = credential_store.backend_identity()
    if credential_backend is None:
        raise TunnelBoardError("the approved native credential backend is missing")
    verify_manifest(paths, CATALOGUE)
    verify_archive(paths, catalogue_archive(entries))
    verify_resources(paths)
    forbidden_imports = sorted({"fastapi", "uvicorn"}.intersection(sys.modules))
    if forbidden_imports:
        raise TunnelBoardError("the desktop process imported an HTTP application server")
    return {
        "ok": True,
        "environment": paths.environment.value,
        "target": next(iter(entries.values())).host_target,
        "driver_images": sorted(entries),
        "api_listener": False,
        "forbidden_imports": forbidden_imports,
        "credential_backend": credential_backend,
        "credential_store": credential_store.readiness().value,
        **({"web_engine": web_engine} if web_engine is not None else {}),
    }


def main(arguments: list[str] | None = None) -> int:
    if platform.system() == "Linux":
        restore_library_path()
    options = build_parser().parse_args(arguments)
    if options.app_data and getattr(sys, "frozen", False):
        print(
            _desktop_text(
                "cli.error",
                detail="platform AppData development mode requires a source checkout",
            ),
            file=sys.stderr,
        )
        return 1
    paths = (
        ApplicationPaths.checkout_with_platform_data()
        if options.app_data
        else ApplicationPaths.detect()
    )
    if options.app_data and not paths.config.is_file():
        print(
            _desktop_text(
                "cli.error",
                detail=f"platform AppData configuration not found: {paths.config}",
            ),
            file=sys.stderr,
        )
        return 1
    if options.diagnose:
        try:
            result = frozen_diagnostics(paths)
            payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
            if options.diagnostic_output is not None:
                options.diagnostic_output.write_text(payload, encoding="utf-8")
            else:
                print(payload, end="")
            return 0
        except (OSError, TunnelBoardError) as error:
            print(_desktop_text("cli.error", detail=str(error)), file=sys.stderr)
            return 1
    if options.uninstall_cleanup_runtime:
        # A packaged application runs without a console during package removal
        # (the MSI ignores its status, owner decision D13), so its outcome goes to
        # the private daily log. AppData that does not exist is not created.
        output = (
            desktop_output(paths)
            if paths.bundled and paths.data_root.is_dir()
            else nullcontext()
        )
        with output:
            try:
                from .uninstall_cleanup import cleanup_managed_runtime, restore_user_path

                restore_user_path()
                result = cleanup_managed_runtime(
                    paths,
                    config_path=options.config,
                )
                print(json.dumps(result.to_dict(), sort_keys=True))
                if platform.system() == "Linux":
                    from .routing_service import installation_marker_path
                    from .unavailable_page_linux import forget_page_authorities

                    forget_page_authorities()
                    # The package removes the service next. A marker left behind
                    # would report it as failed after a reinstallation.
                    configuration = options.config or paths.config
                    if configuration.is_file():
                        installation_marker_path(load_settings(configuration)).unlink(
                            missing_ok=True
                        )
                for failure in result.failures:
                    print(_desktop_text("cli.error", detail=failure), file=sys.stderr)
                # Every removal was attempted; a non-zero status still tells the
                # package uninstaller that something was left behind.
                return 1 if result.failures else 0
            except (OSError, TunnelBoardError) as error:
                print(_desktop_text("cli.error", detail=str(error)), file=sys.stderr)
                return 1
    try:
        with desktop_output(paths):
            try:
                return DesktopApplication(
                    paths=paths,
                    config_path=options.config,
                    tray_only=options.tray_only,
                    dev_url=options.dev_url,
                ).run()
            except Exception:
                traceback.print_exc()
                return 1
    except (OSError, TunnelBoardError) as error:
        print(_desktop_text("cli.error", detail=str(error)), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
