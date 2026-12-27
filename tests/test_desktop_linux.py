# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The native frame of the Linux desktop window, with GTK replaced by mocks."""

import signal
import threading
import unittest
from enum import IntFlag
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

from tunnelboard.desktop_linux import (
    start_tray_on_gtk_thread,
    CORNER_RADIUS_PX,
    DESKTOP_ENTRY_ID,
    LinuxDesktopWindow,
    initial_window_size,
    window_state_script,
)


class State(IntFlag):
    MAXIMIZED = 1
    FULLSCREEN = 2
    TILED = 4


def gtk_modules():
    modules = SimpleNamespace(Gdk=MagicMock(), GLib=Mock(), Gtk=MagicMock(), WebKit=Mock())
    modules.Gdk.WindowState = State
    modules.Gdk.EventType.BUTTON_PRESS = "press"
    modules.GLib.idle_add.side_effect = lambda callback: callback()
    return modules


def press(kind="press", button=1):
    return SimpleNamespace(button=button, type=kind, x_root=640.5, y_root=30.2, time=99)


class TrayStartThreadTestCase(unittest.TestCase):
    def glib(self, *, owner=False):
        """A main loop on its own thread, as pywebview's GTK loop is to its events."""
        self.loops = []

        def idle_add(callback):
            loop = threading.Thread(target=callback, name="gtk")
            self.loops.append(loop)
            loop.start()

        context = SimpleNamespace(is_owner=lambda: owner)
        return SimpleNamespace(
            MainContext=SimpleNamespace(default=lambda: context), idle_add=idle_add
        )

    def test_the_icon_is_created_on_the_gtk_thread_before_returning(self):
        threads = []
        start_tray_on_gtk_thread(
            lambda: threads.append(threading.current_thread().name), glib=self.glib()
        )
        self.assertEqual(threads, ["gtk"])

    def test_a_failure_reaches_the_caller(self):
        def fail():
            raise RuntimeError("no indicator")

        with self.assertRaisesRegex(RuntimeError, "no indicator"):
            start_tray_on_gtk_thread(fail, glib=self.glib())

    def test_the_gtk_thread_never_waits_for_itself_and_keeps_its_interrupt_handler(self):
        before = signal.getsignal(signal.SIGINT)
        self.addCleanup(signal.signal, signal.SIGINT, before)
        start_tray_on_gtk_thread(
            lambda: signal.signal(signal.SIGINT, signal.SIG_DFL), glib=self.glib(owner=True)
        )
        self.assertEqual(self.loops, [])
        self.assertIs(signal.getsignal(signal.SIGINT), before)


class LinuxDesktopWindowTestCase(unittest.TestCase):
    def setUp(self):
        self.modules = gtk_modules()
        self.window = MagicMock()
        self.native = self.window.native
        self.native.webview.get_parent.return_value.get_parent.return_value = None
        area = self.native.get_display.return_value.get_primary_monitor.return_value
        area.get_workarea.return_value = SimpleNamespace(width=1366, height=768)
        self.frame = LinuxDesktopWindow(
            self.window,
            preferred_size=(1280, 820),
            minimum_size=(900, 620),
            gtk_loader=lambda: self.modules,
        )

    def script(self):
        return self.native.webview.evaluate_javascript.call_args.args[0]

    def test_the_window_is_identified_by_its_desktop_entry(self):
        self.modules.GLib.set_prgname.assert_called_once_with(DESKTOP_ENTRY_ID)
        self.modules.Gdk.set_program_class.assert_called_once_with(DESKTOP_ENTRY_ID)

    def test_gtk_draws_the_frame_around_a_hidden_title_bar(self):
        self.frame.attach()
        self.native.set_titlebar.assert_called_once()
        self.modules.Gtk.Box.return_value.set_no_show_all.assert_called_once_with(True)
        self.native.set_decorated.assert_called_once_with(True)
        self.native.resize.assert_called_once_with(1280, 720)

    def test_the_preferred_size_yields_to_the_screen_but_not_below_the_minimum(self):
        self.assertEqual(
            initial_window_size((1280, 820), (900, 620), (1920, 1080)), (1280, 820)
        )
        self.assertEqual(
            initial_window_size((1280, 820), (900, 620), (800, 600)), (900, 620)
        )

    def test_a_drag_uses_the_press_that_is_still_held(self):
        self.frame._on_press(None, press())
        self.frame.start_drag()
        self.native.begin_move_drag.assert_called_once_with(1, 640, 30, 99)
        self.frame.start_drag()
        self.native.begin_move_drag.assert_called_once()

    def test_a_released_or_secondary_press_starts_no_drag(self):
        self.frame._on_press(None, press())
        self.frame._on_release(None, press())
        self.frame.start_drag()
        self.frame._on_press(None, press(button=3))
        self.frame.start_drag()
        self.native.begin_move_drag.assert_not_called()

    def test_the_local_page_never_goes_through_a_proxy(self):
        self.frame.attach()
        manager = self.native.webview.get_website_data_manager.return_value
        manager.set_network_proxy_settings.assert_called_once_with(
            self.modules.WebKit.NetworkProxyMode.NO_PROXY, None
        )

    def test_the_window_stays_opaque_until_its_page_is_loaded(self):
        self.frame.attach()
        self.frame._on_load(None, self.modules.WebKit.LoadEvent.COMMITTED)
        self.native.webview.set_background_color.assert_not_called()
        self.frame._on_load(None, self.modules.WebKit.LoadEvent.FINISHED)
        self.native.webview.set_background_color.assert_called_once()

    def test_the_page_follows_the_real_window_state(self):
        self.frame._on_load(None, self.modules.WebKit.LoadEvent.FINISHED)
        self.frame._on_state(None, SimpleNamespace(new_window_state=State(0)))
        self.assertEqual(self.script(), window_state_script(rounded=True, maximized=False))
        self.frame._on_state(None, SimpleNamespace(new_window_state=State.MAXIMIZED))
        self.assertTrue(self.frame.maximized)
        self.assertEqual(self.script(), window_state_script(rounded=False, maximized=True))
        self.frame._on_state(None, SimpleNamespace(new_window_state=State.TILED))
        self.assertEqual(self.script(), window_state_script(rounded=False, maximized=False))

    def test_corners_stay_square_when_gtk_cannot_draw_a_shadow(self):
        self.native.get_style_context.return_value.has_class.return_value = False
        self.frame._on_load(None, self.modules.WebKit.LoadEvent.FINISHED)
        self.native.webview.set_background_color.assert_not_called()
        self.frame._on_state(None, SimpleNamespace(new_window_state=State(0)))
        self.assertEqual(self.script(), window_state_script(rounded=False, maximized=False))

    def test_maximize_toggles_from_the_real_state(self):
        self.assertTrue(self.frame.toggle_maximize())
        self.native.maximize.assert_called_once_with()
        self.frame.maximized = True
        self.assertFalse(self.frame.toggle_maximize())
        self.native.unmaximize.assert_called_once_with()

    def test_revealing_keeps_the_window_size_and_state(self):
        self.frame.reveal()
        self.window.show.assert_called_once_with()
        self.native.deiconify.assert_called_once_with()
        self.window.restore.assert_not_called()

    def test_the_page_and_the_launcher_agree_with_the_native_window(self):
        root = Path(__file__).resolve().parent.parent
        styles = (root / "web/src/styles.css").read_text(encoding="utf-8")
        self.assertIn(f"clip-path: inset(0 round {CORNER_RADIUS_PX}px)", styles)
        # The dark theme paints the root too, with equal weight: the later rule wins.
        self.assertGreater(
            styles.index(":root.rounded-window, :root.rounded-window body {"),
            styles.index(":root[data-theme='dark'] {"),
        )
        entry = (root / f"packaging/linux/{DESKTOP_ENTRY_ID}.desktop").read_text(
            encoding="utf-8"
        )
        self.assertIn(f"StartupWMClass={DESKTOP_ENTRY_ID}\n", entry)


if __name__ == "__main__":
    unittest.main()
