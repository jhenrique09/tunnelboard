# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlparse

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.desktop import (
    DesktopApplication,
    DesktopMonitor,
    ExitNetworkCleanup,
    desktop_window_platform,
    frozen_diagnostics,
    maximize_desktop_window,
    install_macos_context_menu,
    save_desktop_file,
)
from tunnelboard.desktop_logging import desktop_output
from tunnelboard.errors import TunnelBoardError
from tunnelboard.localization import Message


class Event:
    def __init__(self):
        self.handlers = []
        self.emitted = False

    def __iadd__(self, handler):
        self.handlers.append(handler)
        return self

    def emit(self):
        self.emitted = True
        for handler in self.handlers:
            handler()

    def is_set(self):
        return self.emitted


class FakeWindow:
    def __init__(self, url):
        self.url = url
        self.real_url = url
        self.events = SimpleNamespace(
            closing=Event(),
            closed=Event(),
            before_load=Event(),
            before_show=Event(),
            shown=Event(),
            loaded=Event(),
        )
        self.shown = 0
        self.hidden = 0
        self.restored = 0
        self.destroyed = 0
        self.minimized_calls = 0
        self.maximized_calls = 0
        self.resized = []
        self.moved = []
        self.x = 120
        self.y = 80
        self.width = 1280
        self.height = 820
        self.page_title = "TunnelBoard · Connections"
        self.loaded_urls = []
        self.file_dialog_result = None
        self.file_dialog_calls = []

    def get_current_url(self):
        return self.url

    def show(self):
        self.shown += 1

    def hide(self):
        self.hidden += 1

    def restore(self):
        self.restored += 1

    def destroy(self):
        self.destroyed += 1

    def minimize(self):
        self.minimized_calls += 1

    def maximize(self):
        self.maximized_calls += 1

    def resize(self, width, height):
        self.resized.append((width, height))

    def move(self, x, y):
        self.moved.append((x, y))

    def evaluate_js(self, _script):
        return self.page_title

    def run_js(self, _script):
        return json.dumps({"handshakePresent": True, "sessionReady": True})

    def load_url(self, url):
        self.loaded_urls.append(url)

    def create_file_dialog(self, dialog_type, **options):
        self.file_dialog_calls.append((dialog_type, options))
        return self.file_dialog_result


class FakeWebView:
    FileDialog = SimpleNamespace(SAVE="save")

    def __init__(self, load_count=1):
        self.created = None
        self.window = None
        self.load_count = load_count
        self.started_options = None

    def create_window(self, title, url, **options):
        self.created = (title, url, options)
        self.window = FakeWindow(url)
        return self.window

    def start(self, callback, **options):
        self.started_options = options
        callback()
        self.window.events.shown.emit()
        for _index in range(self.load_count):
            self.window.events.loaded.emit()


class FakeDomain:
    show_in_tray = True
    routing_reconciliations = 0
    autostart_reconciliations = 0

    def __init__(
        self,
        _config,
        *,
        paths,
        notification_sink,
        status_sink,
        activity_sink,
        preference_sink,
    ):
        self.paths = paths
        self.notification_sink = notification_sink
        self.status_sink = status_sink
        self.activity_sink = activity_sink
        self.preference_sink = preference_sink
        self.shutdown_calls = 0

    def open_shell(self, _client):
        raise AssertionError("not used")

    def poll_connections(self):
        return None

    def application_preferences(self):
        return {"show_in_tray": self.show_in_tray, "start_at_login": False}

    def reconcile_autostart_at_startup(self):
        type(self).autostart_reconciliations += 1
        return True

    def reconcile_host_routing_at_startup(self):
        type(self).routing_reconciliations += 1
        return True

    def shutdown(self):
        self.shutdown_calls += 1


class FakeTray:
    def __init__(self, **options):
        self.options = options
        self.started = 0
        self.stopped = 0
        self.hidden = 0
        self.shown = 0
        self.locales = []
        self.statuses = []

    def start(self, **_options):
        self.started += 1

    def stop(self):
        self.stopped += 1

    def hide(self):
        self.hidden += 1

    def show(self):
        self.shown += 1

    def notify(self, *_args):
        return None

    def set_locale(self, locale):
        self.locales.append(locale)

    def set_status(self, status, *, loading=False):
        self.statuses.append((status, loading))


class FakeInstance:
    def __init__(self, _root):
        self.watched = None
        self.closed = 0

    def acquire(self):
        return True

    def watch(self, callback):
        self.watched = callback

    def close(self):
        self.closed += 1


class FakeExitLifecycle:
    def __init__(self, error=None):
        self.calls = 0
        self.error = error

    def stop_all(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return "stopped"


class DesktopApplicationTestCase(unittest.TestCase):
    def test_connection_monitor_defaults_to_three_seconds(self):
        monitor = DesktopMonitor(SimpleNamespace())

        self.assertEqual(monitor.interval, 3.0)

    def test_native_save_dialog_writes_atomically_and_honors_cancellation(self):
        window = FakeWindow("file:///index.html")
        destination = self.root / "saved-connections.json"
        window.file_dialog_result = (str(destination),)

        self.assertTrue(
            save_desktop_file(
                window,
                "save",
                "tunnelboard-connections.json",
                "{}\n",
            )
        )
        self.assertEqual(destination.read_text(encoding="utf-8"), "{}\n")
        self.assertEqual(
            window.file_dialog_calls,
            [
                (
                    "save",
                    {
                        "save_filename": "tunnelboard-connections.json",
                        "file_types": ("JSON files (*.json)",),
                    },
                )
            ],
        )

        window.file_dialog_result = None
        self.assertFalse(
            save_desktop_file(
                window,
                "save",
                "tunnelboard-connections.json",
                "changed\n",
            )
        )
        self.assertEqual(destination.read_text(encoding="utf-8"), "{}\n")

    def setUp(self):
        self.lifecycle = FakeExitLifecycle()
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "web/build").mkdir(parents=True)
        (self.root / "web/build/index.html").write_text("<!doctype html>")
        (self.root / "docs").mkdir()
        (self.root / "docs/QUICK_START.md").write_text("# Quick start\n")
        (self.root / "packaging/icons").mkdir(parents=True)
        icon_name = {
            "Darwin": "tunnelboard.icns",
            "Windows": "tunnelboard.ico",
        }.get(platform.system(), "tunnelboard.png")
        self.icon_path = self.root / "packaging/icons" / icon_name
        self.icon_path.write_bytes(b"app-icon")
        self.paths = ApplicationPaths(
            RuntimeEnvironment.CHECKOUT, self.root, self.root
        )

    def tearDown(self):
        self.temporary.cleanup()

    def application(
        self, *, tray_only=False, dev_url=None, policies=None, load_count=1,
        show_in_tray=True, termination_handlers=None, dock_icons=None,
        tray_host=True, linux_window_factory=None,
    ):
        FakeDomain.show_in_tray = show_in_tray
        FakeDomain.routing_reconciliations = 0
        FakeDomain.autostart_reconciliations = 0
        webview = FakeWebView(load_count=load_count)
        macos_application = object()

        def install_termination_handler(callback, reopen_callback, **options):
            if termination_handlers is None:
                return None
            termination_handlers.append(
                (callback, reopen_callback, options.get("on_terminate_later"))
            )
            return object()

        app = DesktopApplication(
            paths=self.paths,
            tray_only=tray_only,
            dev_url=dev_url,
            webview_loader=lambda: webview,
            application_factory=FakeDomain,
            tray_factory=FakeTray,
            instance_factory=FakeInstance,
            macos_application_factory=lambda *, accessory: (
                policies.append(accessory) if policies is not None else None
            ) or macos_application,
            macos_termination_handler=install_termination_handler,
            macos_context_menu_installer=lambda: None,
            macos_icon_setter=lambda application, path: (
                dock_icons.append((application, path))
                if dock_icons is not None
                else None
            ),
            desktop_scheduler=lambda callback: callback(),
            routing_start_runner=lambda callback: callback(),
            delayed_task_runner=lambda callback: callback(),
            lifecycle_factory=lambda _config: self.lifecycle,
            exit_task_runner=lambda callback: callback(),
            # The real probe asks the Linux session bus for a StatusNotifier
            # host, so the default would make these tests depend on the host
            # platform. Tests choose whether the tray icon is visible.
            tray_host_probe=lambda: tray_host,
            tray_starter=lambda start: start(),
            linux_window_factory=linux_window_factory,
        )
        return app, webview

    def test_leaving_the_desktop_application_stops_the_network_once(self):
        application, _webview = self.application(show_in_tray=False)

        self.assertEqual(application.run(), 0)

        self.assertEqual(self.lifecycle.calls, 1)

    def test_native_quit_stops_the_network_before_letting_appkit_terminate(self):
        termination_handlers = []
        application, _webview = self.application(termination_handlers=termination_handlers)
        application.run()
        self.lifecycle.calls = 0
        application.exit_cleanup = ExitNetworkCleanup(self.lifecycle)
        application.window = FakeWindow("file:///index.html")
        replies = []

        termination_handlers[0][2](replies.append)

        self.assertEqual(self.lifecycle.calls, 1)
        self.assertEqual(replies, [True])
        self.assertEqual(application.window.hidden, 1)

    def test_exit_stops_the_monitor_before_stopping_the_network(self):
        application, _webview = self.application(show_in_tray=False)
        order = []
        application.exit_cleanup = SimpleNamespace(
            ensure_stopped=lambda: order.append("network")
        )
        application.monitor = SimpleNamespace(stop=lambda: order.append("monitor"))
        application._session_started = True

        application._cleanup()

        self.assertEqual(order, ["monitor", "network"])

    def test_every_exit_path_stops_monitoring_before_the_network(self):
        order = []
        cleanup = ExitNetworkCleanup(
            SimpleNamespace(stop_all=lambda: order.append("network") or "stopped"),
            before_stop=lambda: order.append("monitor"),
        )

        cleanup.stop_all()
        cleanup.ensure_stopped()

        self.assertEqual(order, ["monitor", "network"])

    def test_a_startup_that_never_reached_the_window_leaves_tunnels_alone(self):
        application, webview = self.application()

        def failing_start(_callback, **_options):
            raise RuntimeError("no GUI backend")

        webview.start = failing_start

        with self.assertRaisesRegex(RuntimeError, "no GUI backend"):
            application.run()

        self.assertEqual(self.lifecycle.calls, 0)

    def test_a_stop_made_from_the_tray_is_not_repeated_at_exit(self):
        cleanup = ExitNetworkCleanup(self.lifecycle)

        self.assertEqual(cleanup.stop_all(), "stopped")
        cleanup.ensure_stopped()

        self.assertEqual(self.lifecycle.calls, 1)

    def test_an_exit_stop_failure_is_reported_without_blocking_the_exit(self):
        lifecycle = FakeExitLifecycle(TunnelBoardError("routing stop failed"))
        cleanup = ExitNetworkCleanup(lifecycle)
        output = io.StringIO()

        with redirect_stderr(output):
            cleanup.ensure_stopped()
            cleanup.ensure_stopped()

        self.assertEqual(lifecycle.calls, 1)
        self.assertIn("routing stop failed", output.getvalue())

    def test_manual_start_creates_visible_pywebview_and_no_api_server(self):
        application, webview = self.application()

        self.assertEqual(application.run(), 0)

        self.assertFalse(webview.created[2]["hidden"])
        api = webview.created[2]["js_api"]
        self.assertTrue(callable(api.handshake))
        self.assertFalse(hasattr(api, "application"))
        self.assertFalse(hasattr(api, "uploads"))
        self.assertFalse(hasattr(api, "close"))
        self.assertIn("tunnelboard_transport=pywebview", webview.created[1])
        self.assertEqual(
            webview.started_options["icon"],
            str(self.icon_path),
        )
        self.assertFalse(webview.started_options["private_mode"])
        self.assertEqual(
            webview.started_options["storage_path"],
            str(self.paths.webview_storage),
        )
        self.assertTrue(self.paths.webview_storage.is_dir())
        self.assertGreater(webview.window.shown, 0)
        self.assertFalse(webview.created[2]["resizable"])
        self.assertTrue(webview.created[2]["frameless"])
        self.assertFalse(webview.created[2]["easy_drag"])
        self.assertTrue(webview.created[2]["text_select"])
        self.assertFalse(webview.started_options["debug"])

    def test_linux_controls_the_window_through_its_native_frame(self):
        frame = Mock(maximized=False)
        frame.toggle_maximize.return_value = True
        factory = Mock(return_value=frame)
        application, webview = self.application(linux_window_factory=factory)

        application.run()

        self.assertTrue(webview.created[2]["resizable"])
        factory.assert_called_once_with(
            webview.window, preferred_size=(1280, 820), minimum_size=(900, 620)
        )
        self.assertIn(frame.attach, webview.window.events.before_show.handlers)
        frame.reveal.assert_called()
        # Restoring would undo a maximized window every time the tray opens it.
        self.assertEqual(webview.window.restored, 0)
        application.window = webview.window
        self.assertTrue(application._control_window("toggle_maximize")["maximized"])
        self.assertEqual(webview.window.maximized_calls, 0)
        application._control_window("start_drag")
        frame.start_drag.assert_called_once_with()

    def test_other_platforms_refuse_the_native_drag(self):
        application, _webview = self.application()
        application.run()
        application.window = Mock()
        with self.assertRaisesRegex(TunnelBoardError, "action is invalid"):
            application._control_window("start_drag")

    def test_development_refuses_to_reuse_an_existing_instance(self):
        application, webview = self.application(dev_url="http://127.0.0.1:5173/")
        application.instance = Mock()
        application.instance.acquire.return_value = False
        output = io.StringIO()

        with redirect_stderr(output):
            result = application.run()

        self.assertEqual(result, 1)
        self.assertIn("Quit it", output.getvalue())
        self.assertIn("tray", output.getvalue())
        application.instance.activate_existing.assert_not_called()
        self.assertIsNone(webview.created)

    def test_a_second_launch_leaves_the_running_instance_staging_alone(self):
        (self.root / "clients.example.json").write_text('{"clients": []}\n')
        bundled = ApplicationPaths(
            RuntimeEnvironment.BUNDLED, self.root, self.root / "appdata"
        )
        upload = bundled.staging / "desktop-uploads" / "in-progress"
        upload.parent.mkdir(parents=True)
        upload.write_bytes(b"partial")
        application = DesktopApplication(
            paths=bundled,
            webview_loader=lambda: self.fail("a second launch must not load pywebview"),
            instance_factory=FakeInstance,
        )
        application.instance = Mock()
        application.instance.acquire.return_value = False

        self.assertEqual(application.run(), 0)

        application.instance.activate_existing.assert_called_once_with()
        self.assertEqual(upload.read_bytes(), b"partial")

    def test_the_first_launch_prepares_data_only_after_owning_the_instance(self):
        (self.root / "clients.example.json").write_text('{"clients": []}\n')
        bundled = ApplicationPaths(
            RuntimeEnvironment.BUNDLED, self.root, self.root / "appdata"
        )
        order = []
        application = DesktopApplication(
            paths=bundled,
            webview_loader=lambda: (_ for _ in ()).throw(TunnelBoardError("stop here")),
            instance_factory=FakeInstance,
        )
        application.instance = Mock()
        application.instance.acquire.side_effect = lambda: (
            order.append(("acquire", bundled.config.exists())) or True
        )

        with self.assertRaisesRegex(TunnelBoardError, "stop here"):
            application.run()

        self.assertEqual(order, [("acquire", False)])
        self.assertTrue(bundled.config.is_file())
        application.instance.close.assert_called_once_with()

    def test_development_documents_have_a_fresh_cache_key_for_each_process(self):
        first, _ = self.application(dev_url="http://127.0.0.1:5173/")
        second, _ = self.application(dev_url="http://127.0.0.1:5173/")
        first_url = urlparse(first.url)
        second_url = urlparse(second.url)
        self.assertEqual(first.url, first_url.geturl())
        self.assertEqual(first_url.fragment, "tunnelboard_transport=pywebview")
        self.assertEqual(first_url.netloc, "127.0.0.1:5173")
        self.assertEqual(first_url.path, "/")
        self.assertRegex(parse_qs(first_url.query)["tunnelboard_dev"][0], r"^[0-9a-f]{24}$")
        self.assertNotEqual(first_url.query, second_url.query)
        first.window = FakeWindow(first.url)
        self.assertTrue(first._origin_allowed())

    def test_packaged_documents_change_cache_key_exactly_when_the_ui_changes(self):
        # The bundle is served from a fixed port, so without a key an updated
        # application kept showing the cached interface of the previous release.
        first, _ = self.application()
        again, _ = self.application()
        first_url = urlparse(first.url)
        self.assertEqual(first_url.fragment, "tunnelboard_transport=pywebview")
        self.assertTrue(first_url.path.endswith("web/build/index.html"))
        key = parse_qs(first_url.query)["ui"][0]
        self.assertRegex(key, r"^[0-9a-f]{16}$")
        self.assertEqual(again.url, first.url)

        (self.root / "web/build/index.html").write_text("<!doctype html><title>next</title>")
        updated, _ = self.application()
        self.assertNotEqual(parse_qs(urlparse(updated.url).query)["ui"][0], key)

    def test_normal_launch_still_activates_an_existing_instance(self):
        application, webview = self.application()
        application.instance = Mock()
        application.instance.acquire.return_value = False

        self.assertEqual(application.run(), 0)

        application.instance.activate_existing.assert_called_once_with()
        self.assertIsNone(webview.created)

    def test_context_menu_is_installed_once_through_the_native_scheduler(self):
        application, _webview = self.application()
        scheduled = []
        installed = []
        application.desktop_scheduler = scheduled.append
        application.macos_context_menu_installer = lambda: installed.append(True)
        application._on_shown()
        application._on_shown()
        self.assertEqual(installed, [])
        for callback in scheduled:
            callback()
        self.assertEqual(installed, [True])

    def test_macos_context_menu_preserves_webkit_items(self):
        native_host = object()
        captured = []

        def selector(callback, **options):
            self.assertEqual(options["selector"], b"willOpenMenu:withEvent:")
            self.assertEqual(options["signature"], b"v@:@@")
            return callback

        bridge = SimpleNamespace(
            selector=selector,
            classAddMethods=lambda host, methods: captured.append((host, methods)),
        )
        install_macos_context_menu(system="Darwin", webkit_host=native_host, objc=bridge)
        self.assertIs(captured[0][0], native_host)
        menu = Mock()
        captured[0][1][0](object(), menu, object())
        self.assertEqual(menu.mock_calls, [])

    def test_other_platforms_do_not_install_a_cocoa_menu_hook(self):
        bridge = Mock()
        for system in ("Linux", "Windows"):
            install_macos_context_menu(system=system, objc=bridge)
        self.assertEqual(bridge.mock_calls, [])

    def test_desktop_window_platform_has_stable_frontend_names(self):
        self.assertEqual(desktop_window_platform("Darwin"), "macos")
        self.assertEqual(desktop_window_platform("Windows"), "windows")
        self.assertEqual(desktop_window_platform("Linux"), "linux")

    def test_macos_maximize_uses_the_screen_visible_frame(self):
        visible_frame = object()
        native_window = SimpleNamespace(
            screen=lambda: SimpleNamespace(visibleFrame=lambda: visible_frame),
            setFrame_display_=Mock(),
        )
        window = FakeWindow("file:///index.html")
        window.native = native_window

        maximize_desktop_window(
            window,
            system="Darwin",
            scheduler=lambda callback: callback(),
        )

        native_window.setFrame_display_.assert_called_once_with(visible_frame, True)
        self.assertEqual(window.maximized_calls, 0)

    def test_non_macos_maximize_uses_the_webview_backend(self):
        window = FakeWindow("file:///index.html")

        maximize_desktop_window(window, system="Windows")

        self.assertEqual(window.maximized_calls, 1)

    def test_window_controls_minimize_toggle_geometry_and_close(self):
        application, _webview = self.application()
        application.window = FakeWindow(application.url)

        minimized = application._control_window("minimize")
        maximized = application._control_window("toggle_maximize")
        restored = application._control_window("toggle_maximize")
        closed = application._control_window("close")

        self.assertEqual(application.window.minimized_calls, 1)
        self.assertEqual(application.window.maximized_calls, 1)
        self.assertEqual(application.window.resized, [(1280, 820)])
        self.assertEqual(application.window.moved, [(120, 80)])
        self.assertEqual(application.window.destroyed, 1)
        self.assertFalse(minimized["maximized"])
        self.assertTrue(maximized["maximized"])
        self.assertFalse(restored["maximized"])
        self.assertEqual(closed["action"], "close")

    def test_custom_close_returns_before_hiding_the_window_to_the_tray(self):
        application, _webview = self.application()
        application.window = FakeWindow(application.url)
        application.tray = object()
        application._tray_visible = True
        callbacks = []
        application.desktop_scheduler = callbacks.append

        closed = application._control_window("close")

        self.assertEqual(closed["action"], "close")
        self.assertEqual(application.window.hidden, 0)
        self.assertEqual(application.window.destroyed, 0)
        self.assertEqual(len(callbacks), 1)

        callbacks[0]()

        self.assertEqual(application.window.hidden, 1)
        self.assertEqual(application.window.destroyed, 0)
        self.assertTrue(application._dock_hidden)

    def test_tray_only_starts_with_the_window_hidden(self):
        application, webview = self.application(tray_only=True)

        application.run()

        self.assertTrue(webview.created[2]["hidden"])
        self.assertEqual(webview.window.shown, 0)

    def test_desktop_startup_reconciles_host_routing_once(self):
        application, _webview = self.application()

        application.run()

        self.assertEqual(FakeDomain.routing_reconciliations, 1)

    def test_desktop_startup_reconciles_autostart_once(self):
        application, _webview = self.application()

        application.run()

        self.assertEqual(FakeDomain.autostart_reconciliations, 1)

    def test_dock_policy_is_regular_manually_and_accessory_in_tray_only_mode(self):
        manual_policies = []
        tray_policies = []
        dock_icons = []

        self.application(policies=manual_policies)[0].run()
        tray_application, _webview = self.application(
            tray_only=True,
            policies=tray_policies,
            dock_icons=dock_icons,
        )
        tray_application.run()
        tray_application.open_window()

        self.assertEqual(manual_policies, [False])
        self.assertEqual(tray_policies, [True, False])
        self.assertEqual(len(dock_icons), 2)
        self.assertTrue(
            all(application is not None for application, _path in dock_icons)
        )
        self.assertTrue(all(path == self.icon_path for _application, path in dock_icons))

    def test_vite_reload_does_not_start_a_second_tray_icon(self):
        policies = []
        termination_handlers = []
        application, _webview = self.application(
            policies=policies,
            load_count=2,
            termination_handlers=termination_handlers,
        )

        application.run()

        self.assertEqual(policies, [False])
        self.assertEqual(len(termination_handlers), 1)
        previous_shows = application.window.shown
        application.window.hide()
        termination_handlers[0][1]()
        self.assertEqual(application.window.shown, previous_shows + 1)
        self.assertGreaterEqual(application.window.restored, 1)

    def test_transient_frontend_internal_error_is_reloaded_once(self):
        application, webview = self.application(tray_only=True)
        webview.window = FakeWindow(application.url)
        webview.window.page_title = "Internal Error"
        application.window = webview.window

        with redirect_stderr(io.StringIO()):
            application._on_loaded()
            application._on_loaded()

        self.assertEqual(webview.window.loaded_urls, [application.url])
        self.assertTrue(application._frontend_load_recovery_attempted)

    def test_healthy_frontend_load_is_not_reloaded(self):
        application, webview = self.application(tray_only=True)
        webview.window = FakeWindow(application.url)
        application.window = webview.window

        application._on_loaded()

        self.assertEqual(webview.window.loaded_urls, [])
        self.assertTrue(application._frontend_load_confirmed)

    def test_frontend_check_never_blocks_the_cocoa_scheduler(self):
        application, webview = self.application(tray_only=True)
        webview.window = FakeWindow(application.url)
        webview.window.page_title = "Internal Error"
        application.window = webview.window
        application.desktop_scheduler = lambda _callback: self.fail(
            "evaluate_js must not run on the Cocoa main thread"
        )

        application._on_loaded()

        self.assertEqual(webview.window.loaded_urls, [application.url])

    def test_development_readiness_probe_does_not_require_the_javascript_api(self):
        application, _webview = self.application(dev_url="http://127.0.0.1:5173/")
        application.window = FakeWindow(application.url)
        application.window.evaluate_js = Mock(side_effect=AssertionError("bridge unavailable"))
        application.window.run_js = Mock(return_value=json.dumps({
            "handshakePresent": False, "sessionReady": False, "dragRegions": 0,
        }))
        with redirect_stderr(io.StringIO()):
            application._capture_frontend_readiness()
        path = self.paths.runtime / "desktop-frontend.json"
        snapshot = json.loads(path.read_text())
        self.assertFalse(snapshot["handshakePresent"])
        self.assertEqual(snapshot["dragRegions"], 0)
        application.window.evaluate_js.assert_not_called()
        if platform.system() != "Windows":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_development_readiness_records_a_probe_failure_without_its_details(self):
        application, _webview = self.application(dev_url="http://127.0.0.1:5173/")
        application.window = FakeWindow(application.url)
        application.window.run_js = Mock(side_effect=ValueError("private diagnostic detail"))
        with redirect_stderr(io.StringIO()):
            application._capture_frontend_readiness()
        snapshot = json.loads((self.paths.runtime / "desktop-frontend.json").read_text())
        self.assertEqual(snapshot["probeError"], "ValueError")
        self.assertNotIn("private diagnostic detail", str(snapshot))

    def test_readiness_rechecks_until_hydration_finishes_with_a_bounded_budget(self):
        for becomes_ready in (True, False):
            with self.subTest(becomes_ready=becomes_ready):
                application, _ = self.application(dev_url="http://127.0.0.1:5173/")
                application.window = FakeWindow(application.url)
                pending = []
                application.delayed_task_runner = pending.append
                starting = {"sessionReady": False, "dragRegions": 0}
                final = {"sessionReady": becomes_ready, "dragRegions": int(becomes_ready)}
                application.window.run_js = Mock(side_effect=[
                    json.dumps(value) for value in (starting, starting, final)
                ])
                output = io.StringIO()
                with redirect_stderr(output):
                    application._capture_frontend_readiness(remaining_attempts=2)
                    for _ in range(2):
                        pending.pop(0)()
                self.assertFalse(pending)
                self.assertEqual(application.window.run_js.call_count, 3)
                snapshot = json.loads((self.paths.runtime / "desktop-frontend.json").read_text())
                self.assertEqual(snapshot["sessionReady"], becomes_ready)
                self.assertEqual(output.getvalue().count("Frontend readiness:"), 2 if becomes_ready else 1)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the native probe fixture")
    def test_readiness_probe_distinguishes_missing_api_from_blocked_dynamic_code(self):
        application, _webview = self.application(dev_url="http://127.0.0.1:5173/")
        application.window = FakeWindow(application.url)
        application.window.run_js = Mock(return_value="{}")
        with redirect_stderr(io.StringIO()):
            application._capture_frontend_readiness()
        script = application.window.run_js.call_args.args[0]
        fixture = """
          const vm = require('node:vm');
          const fs = require('node:fs');
          const script = fs.readFileSync(0, 'utf8');
          const results = [];
          for (const strings of [true, false]) {
            for (const ready of [true, false]) {
              const window = {
                pywebview: { _createApi() {}, api: ready ? { handshake() {}, invoke() {} } : {} },
                webkit: { messageHandlers: { jsBridge: {} } },
                crypto: { randomUUID() {} }
              };
              const context = {
                window, URLSearchParams,
                location: { hash: '#tunnelboard_transport=pywebview', search: '' },
                document: { readyState: 'complete', querySelectorAll: () => [] }
              };
              results.push(JSON.parse(vm.runInNewContext(script, context, {
                contextCodeGeneration: { strings }
              })));
            }
          }
          process.stdout.write(JSON.stringify(results));
        """
        result = subprocess.run(
            [shutil.which("node"), "-e", fixture], input=script,
            text=True, capture_output=True, check=True,
        )
        snapshots = json.loads(result.stdout)
        for snapshot, (allowed, ready) in zip(
            snapshots, ((True, True), (True, False), (False, True), (False, False)),
            strict=True,
        ):
            self.assertEqual(snapshot["dynamicCodeAllowed"], allowed)
            self.assertEqual(snapshot["dynamicCodeError"], None if allowed else "EvalError")
            self.assertEqual(snapshot["apiMethodCount"], 2 if ready else 0)
            self.assertEqual(snapshot["handshakePresent"], ready)
            self.assertTrue(snapshot["nativeBridgePresent"])
            self.assertTrue(snapshot["createApiPresent"])

    def test_close_hides_without_quitting_and_quit_does_not_stop_network(self):
        policies = []
        application, webview = self.application(policies=policies)
        application.window = FakeWindow(application.url)
        application.tray = FakeTray()
        application._tray_visible = True

        self.assertFalse(application._on_closing())
        application.open_window()
        application._begin_quit()
        application._destroy_window()

        self.assertEqual(application.window.hidden, 1)
        self.assertEqual(application.window.shown, 1)
        self.assertEqual(application.window.destroyed, 1)
        self.assertEqual(policies, [True, False])
        self.assertIsNotNone(application.tray)

    def test_native_quit_allows_appkit_to_close_the_window_and_tray(self):
        application, _webview = self.application()
        application.window = FakeWindow(application.url)
        application.tray = FakeTray()

        application._on_native_quit()
        application._on_native_quit()

        self.assertTrue(application._quitting)
        self.assertTrue(application._on_closing())
        self.assertEqual(application.window.destroyed, 0)
        self.assertIsNotNone(application.tray)

    def test_disabling_tray_closes_normally_and_keeps_login_launch_visible(self):
        policies = []
        application, webview = self.application(
            tray_only=True,
            policies=policies,
            show_in_tray=False,
        )

        application.run()

        self.assertEqual(webview.window.shown, 1)
        self.assertEqual(policies, [])
        application.window = FakeWindow(application.url)
        application.tray = None
        self.assertTrue(application._on_closing())

    def test_tray_visibility_changes_apply_to_the_current_session(self):
        policies = []
        application, _webview = self.application(policies=policies)
        application.window = FakeWindow(application.url)
        application.window.events.loaded.emit()

        application._apply_tray_visibility(True)
        tray = application.tray
        self.assertIsNotNone(tray)
        self.assertEqual(tray.started, 1)
        self.assertIs(tray.options["quit_scheduler"], application.desktop_scheduler)
        self.assertIs(tray.options["on_quit_started"].__self__, application)

        tray.options["on_quit_started"]()
        self.assertTrue(application._quitting)
        self.assertEqual(application.window.hidden, 1)
        self.assertEqual(application.window.destroyed, 0)

        tray.options["on_quit"]()
        self.assertEqual(application.window.destroyed, 1)

        application._apply_tray_visibility(False)
        self.assertIsNone(application.tray)
        self.assertEqual(tray.stopped, 0)
        self.assertTrue(application._on_closing())

    def test_hiding_the_tray_never_stops_the_shared_native_application(self):
        application, _webview = self.application()
        application.window = FakeWindow(application.url)
        application.window.events.loaded.emit()
        application._apply_tray_visibility(True)
        tray = application.tray

        application._apply_tray_visibility(False)

        self.assertIsNone(application.tray)
        self.assertEqual((tray.stopped, tray.hidden), (0, 1))

        application._apply_tray_visibility(True)

        self.assertIs(application.tray, tray)
        self.assertEqual((tray.started, tray.shown), (1, 1))

        application._apply_tray_visibility(False)
        application._cleanup()

        self.assertEqual(tray.stopped, 1)

    def test_tray_start_at_login_toggle_updates_the_saved_preference(self):
        application, _webview = self.application()
        application.run()
        updates = []
        domain = FakeDomain(
            None,
            paths=self.paths,
            notification_sink=None,
            status_sink=None,
            activity_sink=None,
            preference_sink=None,
        )
        domain.application_preferences = lambda: {
            "show_in_tray": True, "start_at_login": False, "locale": "pt-BR"
        }
        domain.update_application_preferences = lambda **options: updates.append(options)
        application.application = domain
        application.tray = None
        application._create_tray()

        application.tray.options["autostart_setter"](True)

        self.assertEqual(
            updates,
            [{"show_in_tray": True, "start_at_login": True, "locale": "pt-BR"}],
        )

    def test_an_invalid_configuration_does_not_abort_desktop_startup(self):
        self.paths.config.write_text("{not json", encoding="utf-8")
        application, webview = self.application()
        trays = []
        application.tray_factory = lambda **options: trays.append(FakeTray(**options)) or trays[-1]
        output = io.StringIO()

        with redirect_stderr(output):
            self.assertEqual(application.run(), 0)

        self.assertEqual(FakeDomain.routing_reconciliations, 1)
        self.assertIsNotNone(application.instance.watched)
        self.assertGreater(webview.window.shown, 0)
        self.assertEqual(trays[0].started, 1)
        self.assertIn("Tray connections unavailable", output.getvalue())

    def test_a_failing_startup_step_does_not_skip_the_following_steps(self):
        application, webview = self.application()
        original = FakeDomain.application_preferences
        FakeDomain.application_preferences = lambda _self: (_ for _ in ()).throw(
            TunnelBoardError("preferences unreadable")
        )
        self.addCleanup(setattr, FakeDomain, "application_preferences", original)
        output = io.StringIO()

        with redirect_stderr(output):
            application.run()

        self.assertEqual(FakeDomain.routing_reconciliations, 1)
        self.assertIsNotNone(application.instance.watched)
        self.assertGreater(webview.window.shown, 0)
        self.assertIn("preferences unreadable", output.getvalue())

    def test_closing_without_a_visible_tray_icon_closes_instead_of_hiding(self):
        for failure in ("no_host", "start_error"):
            with self.subTest(failure=failure):
                application, webview = self.application(tray_only=True)
                if failure == "no_host":
                    application.tray_host_probe = lambda: False
                else:
                    application.tray_factory = lambda **options: SimpleNamespace(
                        **{**vars(FakeTray(**options))},
                        start=lambda **_o: (_ for _ in ()).throw(OSError("no tray")),
                        stop=lambda: None,
                        set_status=lambda *_a, **_k: None,
                        set_connections=lambda *_a, **_k: None,
                    )
                application.window = None
                with redirect_stderr(io.StringIO()):
                    application.run()
                window = webview.window
                application.window = window
                application.tray = FakeTray()

                self.assertGreater(window.shown, 0)
                self.assertFalse(application._dock_hidden)
                self.assertTrue(application._on_closing())

    def test_status_notifier_probe_requires_a_watcher_on_linux(self):
        from tunnelboard.desktop import linux_status_notifier_available

        calls = []

        def runner(arguments, **options):
            calls.append((arguments, options["timeout"]))
            return SimpleNamespace(returncode=0, stdout="(true,)\n")

        self.assertTrue(linux_status_notifier_available(system="Darwin", runner=None))
        self.assertTrue(
            linux_status_notifier_available(
                system="Linux", runner=runner, which=lambda _name: "/usr/bin/gdbus"
            )
        )
        self.assertEqual(calls[0][0][-1], "org.kde.StatusNotifierWatcher")
        self.assertFalse(
            linux_status_notifier_available(
                system="Linux",
                runner=lambda *_a, **_k: SimpleNamespace(returncode=0, stdout="(false,)"),
                which=lambda _name: "/usr/bin/gdbus",
            )
        )
        self.assertFalse(
            linux_status_notifier_available(system="Linux", which=lambda _name: None)
        )
        self.assertFalse(
            linux_status_notifier_available(
                system="Linux",
                runner=lambda *_a, **_k: (_ for _ in ()).throw(
                    subprocess.TimeoutExpired("gdbus", 2)
                ),
                which=lambda _name: "/usr/bin/gdbus",
            )
        )

    def test_hide_and_show_keep_the_maximized_state_and_restore_geometry(self):
        application, _webview = self.application()
        application.window = FakeWindow(application.url)
        application.tray = FakeTray()
        application._tray_visible = True

        self.assertTrue(application._control_window("toggle_maximize")["maximized"])
        application._close_window()
        application.open_window()
        restored = application._control_window("toggle_maximize")

        self.assertFalse(restored["maximized"])
        self.assertEqual(application.window.resized, [(1280, 820)])
        self.assertEqual(application.window.moved, [(120, 80)])

    def test_preference_callback_schedules_every_appkit_tray_change(self):
        callbacks = []
        application, _webview = self.application()
        tray = FakeTray()
        application.tray = tray
        application.desktop_scheduler = callbacks.append

        application._preferences_changed(
            {"show_in_tray": True, "start_at_login": True, "locale": "pt-BR"}
        )

        self.assertEqual(tray.locales, [])
        self.assertEqual(len(callbacks), 1)
        callbacks[0]()
        self.assertEqual(tray.locales, ["pt-BR"])
        self.assertIs(application.tray, tray)

    def test_connection_status_updates_the_tray_badge_and_animation(self):
        application, _webview = self.application()
        tray = FakeTray()
        application.tray = tray

        application._update_tray_status(
            {"alpha": SimpleNamespace(status="connecting")}
        )
        application._update_tray_status(
            {"alpha": SimpleNamespace(status="connected")}
        )
        application._update_tray_activity(True)
        application._update_tray_activity(False)

        self.assertEqual(
            tray.statuses,
            [
                ("attention", True),
                ("connected", False),
                ("connected", True),
                ("connected", False),
            ],
        )

    def test_only_the_approved_asset_or_dev_origin_can_use_the_bridge(self):
        application, _webview = self.application()
        application.window = FakeWindow(application.url)
        self.assertFalse(application._origin_allowed())
        application.window.url = "https://example.com/"
        self.assertFalse(application._origin_allowed())

        development, _webview = self.application(dev_url="http://127.0.0.1:5173/")
        development.window = FakeWindow(
            "http://127.0.0.1:5173/#tunnelboard_transport=pywebview"
        )
        self.assertTrue(development._origin_allowed())

    def test_asset_server_origin_is_pinned_before_the_bridge_is_injected(self):
        application, _webview = self.application()
        application.window = FakeWindow(
            "http://127.0.0.1:43123/#tunnelboard_transport=pywebview"
        )

        application._before_load()

        self.assertTrue(application._origin_allowed())
        application.window.url = "http://127.0.0.1:43124/"
        application._before_load()
        self.assertFalse(application._origin_allowed())

    def test_an_approved_document_is_checked_once_until_the_next_navigation(self):
        application, _webview = self.application()
        application.window = FakeWindow(
            "http://127.0.0.1:43123/#tunnelboard_transport=pywebview"
        )
        lookups = []
        original = application.window.get_current_url
        application.window.get_current_url = lambda: lookups.append(1) or original()
        application._before_load()

        self.assertTrue(application._origin_allowed())
        self.assertTrue(application._origin_allowed())
        self.assertEqual(len(lookups), 1)

        application.window.url = "https://example.com/"
        application._before_load()

        self.assertFalse(application._origin_allowed())
        self.assertFalse(application._origin_allowed())
        self.assertEqual(len(lookups), 3)

    def test_tray_connection_actions_run_off_the_native_main_thread(self):
        application, _webview = self.application()
        background = []
        scheduled = []
        calls = []
        application.tray_action_runner = background.append
        application.desktop_scheduler = scheduled.append
        application.application = SimpleNamespace(
            lifecycle=lambda target, action: calls.append((target, action)),
            group_lifecycle=lambda group, action: calls.append((group, action)),
        )

        application._run_tray_connection_action("customer-a", "stop")

        self.assertEqual(calls, [])
        self.assertEqual(len(background), 1)
        background[0]()
        self.assertEqual(calls, [("customer-a", "stop")])

    def test_a_refused_tray_action_notifies_the_localized_reason(self):
        application, _webview = self.application()
        notices = []
        application.tray_action_runner = lambda run: run()
        application.desktop_scheduler = lambda run: run()
        application._notify = lambda title, body: notices.append(body)

        def refuse(_target, _action):
            raise TunnelBoardError(
                "internal detail",
                operator_message=Message("error.host_routing_inactive", {}),
            )

        application.application = SimpleNamespace(
            lifecycle=refuse,
            application_preferences=lambda: {"locale": "pt-BR"},
        )
        application._run_tray_connection_action("customer-a", "start")

        self.assertEqual(len(notices), 1)
        self.assertIn("roteamento", notices[0])

    def test_non_loopback_dev_origin_is_refused(self):
        with self.assertRaisesRegex(TunnelBoardError, "loopback HTTP origin"):
            self.application(dev_url="https://example.com/")

    def test_importing_desktop_does_not_import_fastapi_or_uvicorn(self):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; import tunnelboard.desktop; "
                    "assert 'fastapi' not in sys.modules; "
                    "assert 'uvicorn' not in sys.modules"
                ),
            ],
            check=False,
        )

        self.assertEqual(result.returncode, 0)

    def test_frozen_diagnostics_refuse_a_checkout(self):
        with self.assertRaisesRegex(TunnelBoardError, "bundled application"):
            frozen_diagnostics(self.paths)

    def test_checkout_desktop_output_stays_on_the_console(self):
        output = io.StringIO()

        with redirect_stdout(output), desktop_output(self.paths):
            print("development event")

        self.assertEqual(output.getvalue(), "development event\n")
        self.assertFalse((self.paths.logs / "application.log").exists())

    def test_packaged_desktop_output_is_private_redacted_and_retained_for_three_days(self):
        data_root = self.root / "app-data"
        paths = ApplicationPaths(
            RuntimeEnvironment.BUNDLED,
            self.root,
            data_root,
        )
        paths.logs.mkdir(parents=True)
        (paths.logs / "application-2026-08-17.log").write_text("expired")
        (paths.logs / "application-2026-08-18.log").write_text("retained")

        with desktop_output(paths, today=lambda: date(2026, 8, 20)):
            print('password="visible secret" token=token-value')
            print("Authorization: Bearer bearer-value")
            print("https://user-name:url-password@example.com/private")
            print("-----BEGIN PRIVATE KEY-----")
            print("private-material")
            print("-----END PRIVATE KEY-----")
            try:
                raise RuntimeError("stack trace marker")
            except RuntimeError:
                import traceback

                traceback.print_exc()

        log = paths.logs / "application-2026-08-20.log"
        output = log.read_text(encoding="utf-8")
        self.assertNotIn("visible secret", output)
        self.assertNotIn("token-value", output)
        self.assertNotIn("bearer-value", output)
        self.assertNotIn("url-password", output)
        self.assertNotIn("private-material", output)
        self.assertIn('password="[REDACTED]" token=[REDACTED]', output)
        self.assertIn("Authorization: [REDACTED]", output)
        self.assertIn("https://[REDACTED]@example.com/private", output)
        self.assertIn("[REDACTED SENSITIVE MATERIAL]", output)
        self.assertIn("Traceback (most recent call last)", output)
        self.assertIn("RuntimeError: stack trace marker", output)
        self.assertFalse((paths.logs / "application-2026-08-17.log").exists())
        self.assertTrue((paths.logs / "application-2026-08-18.log").exists())
        if sys.platform != "win32":
            self.assertEqual(log.stat().st_mode & 0o777, 0o600)
