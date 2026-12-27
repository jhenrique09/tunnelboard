# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Native window behaviour the GTK backend of pywebview does not provide.

pywebview makes a frameless window by turning decorations off. GTK then draws no
shadow, no rounded corners and no resize borders, and pywebview drags the window by
moving it to screen coordinates, which a Wayland compositor ignores. Here GTK draws
its own frame around an empty title bar instead, and the compositor performs the
drag, so both Wayland and X11 behave the same.

Every GTK call runs on the GTK thread. Other threads only read plain attributes.
"""

from __future__ import annotations

import json
import signal
import threading
from typing import Any, Callable

from .errors import TunnelBoardError


# The desktop entry's name without `.desktop`. Shells match a running window to its
# launcher, and therefore to its icon, by this identifier.
DESKTOP_ENTRY_ID = "app.tunnelboard"
WINDOW_STYLE_CLASS = "tunnelboard-window"
# Matches `.rounded-window` in web/src/styles.css, which clips the page itself.
CORNER_RADIUS_PX = 14
# Room left around the window on a screen smaller than its preferred size.
SCREEN_MARGIN_PX = 48
PRIMARY_BUTTON = 1
TRAY_START_TIMEOUT_SECONDS = 15.0
# Above every theme and above the providers pywebview installs.
STYLE_PRIORITY = 800

# GTK's class for a window whose frame it draws with a shadow around it. Under a window
# manager or X11 screen that cannot show one, GTK draws a solid square frame instead.
SHADOW_FRAME_CLASS = "csd"

# The shadow is set here because its size varies between themes, some of which cut it.
FRAME_STYLE = f"""
window.{WINDOW_STYLE_CLASS}.{SHADOW_FRAME_CLASS} decoration {{
  border-radius: {CORNER_RADIUS_PX}px;
  margin: 12px;
  box-shadow: 0 0 0 1px rgba(0, 0, 0, 0.2), 0 4px 16px rgba(0, 0, 0, 0.25);
}}
window.{WINDOW_STYLE_CLASS}.{SHADOW_FRAME_CLASS} decoration:backdrop {{
  box-shadow: 0 0 0 1px rgba(0, 0, 0, 0.16), 0 3px 12px rgba(0, 0, 0, 0.18);
}}
window.{WINDOW_STYLE_CLASS}.{SHADOW_FRAME_CLASS}.maximized decoration,
window.{WINDOW_STYLE_CLASS}.{SHADOW_FRAME_CLASS}.fullscreen decoration,
window.{WINDOW_STYLE_CLASS}.{SHADOW_FRAME_CLASS}.tiled decoration {{
  border-radius: 0;
  box-shadow: none;
}}
"""
TRANSPARENT_STYLE = "* { background-color: transparent; background-image: none; }"


def load_gtk() -> Any:
    """Return the GTK 3 and WebKitGTK modules the window needs."""
    import gi

    gi.require_version("Gdk", "3.0")
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gdk, GLib, Gtk
    from webview.platforms.gtk import webkit

    class Modules:
        pass

    modules = Modules()
    modules.Gdk, modules.GLib, modules.Gtk = Gdk, GLib, Gtk
    modules.WebKit = webkit
    return modules


def start_tray_on_gtk_thread(start: Callable[[], None], *, glib: Any | None = None) -> None:
    """Create the tray icon on the GTK thread and wait for it.

    pywebview reports a loaded page on a worker thread. An indicator created there
    races with the GTK thread for its D-Bus connection and is sometimes never
    registered, which leaves a hidden window without any icon to reopen it.
    """
    if glib is None:
        from gi.repository import GLib as glib
    finished = threading.Event()
    failures: list[Exception] = []

    def work() -> bool:
        interrupt = signal.getsignal(signal.SIGINT)
        try:
            start()
        except Exception as error:
            failures.append(error)
        finally:
            # pystray replaces this handler when it starts on the main thread.
            if interrupt and threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, interrupt)
            finished.set()
        return False

    if glib.MainContext.default().is_owner():
        work()
    else:
        glib.idle_add(work)
        if not finished.wait(TRAY_START_TIMEOUT_SECONDS):
            raise TunnelBoardError("the tray icon did not start in time")
    if failures:
        raise failures[0]


def linux_web_engine_version() -> str:
    """Load the system's WebKitGTK the way the window does and return its version.

    Importing pywebview alone does not load it, so a package whose libraries conflict
    with the distribution's would otherwise pass every check and never open.
    """
    try:
        from webview.platforms.gtk import webkit

        webkit.WebView()
        return ".".join(
            str(part())
            for part in (
                webkit.get_major_version,
                webkit.get_minor_version,
                webkit.get_micro_version,
            )
        )
    except Exception as error:
        raise TunnelBoardError(f"the system WebKitGTK cannot be loaded: {error}") from error


def initial_window_size(
    preferred: tuple[int, int], minimum: tuple[int, int], screen: tuple[int, int]
) -> tuple[int, int]:
    """Fit the preferred size on the screen without going below the minimum."""
    return tuple(  # type: ignore[return-value]
        max(least, min(wanted, available - SCREEN_MARGIN_PX))
        for wanted, least, available in zip(preferred, minimum, screen)
    )


def window_state_script(*, rounded: bool, maximized: bool) -> str:
    """Tell the page how to draw its corners and its maximize button."""
    return (
        "(() => { const root = document.documentElement;"
        f"root.classList.toggle('rounded-window', {json.dumps(rounded)});"
        f"root.dataset.windowMaximized = '{json.dumps(maximized)}';"
        "window.dispatchEvent(new CustomEvent('tunnelboard:window-state', "
        f"{{detail: {{maximized: {json.dumps(maximized)}}}}})); }})()"
    )


class LinuxDesktopWindow:
    """Frame, drag and observe the one GTK window of the application."""

    def __init__(
        self,
        window: Any,
        *,
        preferred_size: tuple[int, int],
        minimum_size: tuple[int, int],
        gtk_loader: Callable[[], Any] = load_gtk,
    ) -> None:
        self.window = window
        self.preferred_size = preferred_size
        self.minimum_size = minimum_size
        self.modules = gtk_loader()
        self.maximized = False
        self._square = False
        self._transparent = False
        # The primary button press a drag may start from; None once released.
        self._press: tuple[float, float, int] | None = None
        # Set before GTK opens the display, where it becomes the Wayland
        # application ID and the X11 window class.
        self.modules.GLib.set_prgname(DESKTOP_ENTRY_ID)
        self.modules.Gdk.set_program_class(DESKTOP_ENTRY_ID)

    def attach(self) -> None:
        """Configure the native window. pywebview calls this before showing it."""
        gtk = self.modules.Gtk
        native = self.window.native
        webview = native.webview
        screen = native.get_screen()
        native.get_style_context().add_class(WINDOW_STYLE_CLASS)
        style = gtk.CssProvider()
        style.load_from_data(FRAME_STYLE.encode())
        gtk.StyleContext.add_provider_for_screen(screen, style, STYLE_PRIORITY)

        # An empty, hidden title bar makes GTK draw the frame: shadow, corners and
        # resize borders. The page draws the visible title bar.
        title_bar = gtk.Box()
        title_bar.set_no_show_all(True)
        native.set_titlebar(title_bar)
        native.set_decorated(True)

        # The page comes from this process over loopback. With a proxy configured for the
        # session, WebKit would ask the proxy for it and the window would stay empty.
        webview.get_website_data_manager().set_network_proxy_settings(
            self.modules.WebKit.NetworkProxyMode.NO_PROXY, None
        )

        display = native.get_display()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        if monitor is not None:
            area = monitor.get_workarea()
            native.resize(
                *initial_window_size(
                    self.preferred_size, self.minimum_size, (area.width, area.height)
                )
            )

        native.connect("window-state-event", self._on_state)
        webview.connect("button-press-event", self._on_press)
        webview.connect("button-release-event", self._on_release)
        webview.connect("load-changed", self._on_load)

    def start_drag(self) -> None:
        self.modules.GLib.idle_add(self._begin_drag)

    def toggle_maximize(self) -> bool:
        """Ask for the opposite state and return it; the compositor has the last word."""
        maximize = not self.maximized
        native = self.window.native
        self.modules.GLib.idle_add(
            lambda: (native.maximize if maximize else native.unmaximize)() and False
        )
        return maximize

    def reveal(self) -> None:
        """Bring back a hidden or minimized window without changing its size."""
        self.window.show()
        self.modules.GLib.idle_add(lambda: self.window.native.deiconify() and False)

    def _begin_drag(self) -> bool:
        press, self._press = self._press, None
        # The page asks asynchronously: a button already released starts nothing.
        if press is not None:
            x, y, time = press
            self.window.native.begin_move_drag(PRIMARY_BUTTON, int(x), int(y), time)
        return False

    def _on_press(self, _webview: Any, event: Any) -> bool:
        if (
            event.button == PRIMARY_BUTTON
            and event.type == self.modules.Gdk.EventType.BUTTON_PRESS
        ):
            self._press = (event.x_root, event.y_root, event.time)
        return False

    def _on_release(self, _webview: Any, event: Any) -> bool:
        if event.button == PRIMARY_BUTTON:
            self._press = None
        return False

    def _on_state(self, _native: Any, event: Any) -> bool:
        states = self.modules.Gdk.WindowState
        state = event.new_window_state
        self.maximized = bool(state & states.MAXIMIZED)
        self._square = bool(
            state & (states.MAXIMIZED | states.FULLSCREEN | states.TILED)
        )
        self._publish_state()
        return False

    def _on_load(self, _webview: Any, event: Any) -> None:
        if event == self.modules.WebKit.LoadEvent.FINISHED:
            # Only now, so the window is never see-through while it has no page.
            self._make_corners_transparent()
            self._publish_state()

    def _make_corners_transparent(self) -> None:
        native = self.window.native
        if self._transparent or not native.get_style_context().has_class(
            SHADOW_FRAME_CLASS
        ):
            return
        self._transparent = True
        style = self.modules.Gtk.CssProvider()
        style.load_from_data(TRANSPARENT_STYLE.encode())
        # Every container up to the window paints a background of its own.
        widget = native.webview.get_parent()
        while widget is not None:
            widget.get_style_context().add_provider(style, STYLE_PRIORITY)
            widget = widget.get_parent()
        native.webview.set_background_color(self.modules.Gdk.RGBA(0, 0, 0, 0))

    def _publish_state(self) -> None:
        script = window_state_script(
            rounded=self._transparent and not self._square, maximized=self.maximized
        )
        self.window.native.webview.evaluate_javascript(
            script, -1, None, None, None, None, None
        )
