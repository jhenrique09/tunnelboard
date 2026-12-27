# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import plistlib
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PIL import Image

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.errors import TunnelBoardError
from tunnelboard.runtime import RuntimeUnavailableError
from tunnelboard.tray import (
    AutostartManager,
    DesktopTrayLifecycleAdapter,
    DesktopTrayController,
    LifecycleController,
    MacOSActionNotificationCenter,
    notification_content_icon_path,
    TrayExitAnimation,
    TrayPresentationController,
    TrayConnectionMenuItem,
    application_icon_path,
    configure_macos_application,
    desktop_exec,
    install_macos_termination_handler,
    in_app_route_review_client,
    safe_browser_action_url,
    safe_notification_action,
    set_macos_application_icon,
    TRAY_STATUS_COLORS,
    tray_exit_frames,
    tray_icon,
    tray_is_connecting,
    tray_status,
)


class FakeContainers:
    def __init__(self, failing=()):
        self.failing = set(failing)
        self.running = {"alpha", "beta"}
        self.unreadable = set()
        self.runtime_unavailable = False
        self.calls = []
        self.stop_many_calls = []
        self.wait_calls = 0

    def is_running(self, _settings, client):
        if client.name in self.unreadable:
            raise TunnelBoardError("inspect failed")
        if self.runtime_unavailable:
            raise RuntimeUnavailableError(())
        return client.name in self.running

    def stop(self, _settings, client):
        self.calls.append(client.name)
        if client.name in self.failing:
            raise TunnelBoardError("container stop failed")
        self.running.discard(client.name)

    def wait_stopped(self, _settings, clients):
        self.wait_calls += 1
        remaining = sorted(client.name for client in clients if client.name in self.running)
        if remaining:
            raise TunnelBoardError(f"containers still running: {', '.join(remaining)}")

    def stop_named_many(self, _settings, clients):
        names = tuple(client.name for client in clients)
        self.stop_many_calls.append(names)
        failures = sorted(name for name in names if name in self.failing)
        self.running.difference_update(name for name in names if name not in self.failing)
        if failures:
            raise TunnelBoardError(
                f"container stop failed: {', '.join(failures)}"
            )


class FakeProvider:
    def __init__(self, error=None):
        self.error = error
        self.calls = 0

    def deactivate(self):
        self.calls += 1
        if self.error:
            raise self.error


class FakeLaunchctl:
    def __init__(self):
        self.arguments = None
        self.calls = []
        self.bootstrap_failures = 0

    def __call__(self, arguments, **_kwargs):
        self.calls.append(arguments)
        action = arguments[1]
        if action == "print":
            if self.arguments is None:
                return SimpleNamespace(returncode=113, stdout="", stderr="not found")
            output = "\n".join(
                ["arguments = {", *(f"\t{item}" for item in self.arguments), "}"]
            )
            return SimpleNamespace(returncode=0, stdout=output, stderr="")
        if action == "bootout":
            self.arguments = None
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if action == "bootstrap":
            if self.bootstrap_failures:
                self.bootstrap_failures -= 1
                return SimpleNamespace(
                    returncode=5,
                    stdout="",
                    stderr="Bootstrap failed: 5: Input/output error",
                )
            document = plistlib.loads(Path(arguments[3]).read_bytes())
            self.arguments = document["ProgramArguments"]
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected launchctl action: {action}")


class LifecycleControllerTestCase(unittest.TestCase):
    def make_controller(self, *, failing=(), provider_error=None):
        settings = SimpleNamespace(
            clients=(SimpleNamespace(name="alpha"), SimpleNamespace(name="beta"))
        )
        containers = FakeContainers(failing)
        provider = FakeProvider(provider_error)
        controller = LifecycleController(
            Path("clients.json"),
            settings_loader=lambda _path: settings,
            container_service_factory=lambda: containers,
            provider_factory=lambda _settings: provider,
            diagnostic_sink=lambda _detail: None,
        )
        return controller, containers, provider

    def test_only_containers_stops_every_configured_connection(self):
        controller, containers, provider = self.make_controller()

        message = controller.stop_containers()

        self.assertEqual(containers.calls, ["alpha", "beta"])
        self.assertEqual(provider.calls, 0)
        self.assertIn("2 configured VPN container", message)

    def test_only_sing_box_leaves_containers_untouched(self):
        controller, containers, provider = self.make_controller()

        controller.stop_sing_box()

        self.assertEqual(containers.calls, [])
        self.assertEqual(provider.calls, 1)

    def test_stop_all_stops_routing_even_while_a_container_is_running(self):
        controller, containers, provider = self.make_controller(failing=("alpha",))

        with self.assertRaisesRegex(
            TunnelBoardError,
            "container stop: container stop failed: alpha; container verification: containers still running: alpha",
        ):
            controller.stop_all()

        self.assertEqual(containers.calls, [])
        self.assertEqual(containers.stop_many_calls, [("alpha", "beta")])
        self.assertEqual(containers.wait_calls, 1)
        self.assertEqual(provider.calls, 1)

    def test_stop_all_reports_routing_failure_after_every_container_is_down(self):
        controller, containers, provider = self.make_controller(
            provider_error=TunnelBoardError("service stop failed")
        )

        with self.assertRaisesRegex(TunnelBoardError, "sing-box: service stop failed"):
            controller.stop_all()

        self.assertEqual(containers.calls, [])
        self.assertEqual(containers.stop_many_calls, [("alpha", "beta")])
        self.assertEqual(containers.wait_calls, 1)
        self.assertEqual(provider.calls, 1)

    def test_stop_all_stops_only_running_containers(self):
        controller, containers, provider = self.make_controller()
        containers.running = {"beta"}

        message = controller.stop_all()

        self.assertEqual(containers.stop_many_calls, [("beta",)])
        self.assertEqual(provider.calls, 1)
        self.assertIn("1 running VPN container", message)

    def test_stop_all_still_stops_routing_when_nothing_runs(self):
        controller, containers, provider = self.make_controller()
        containers.running = set()

        controller.stop_all()

        self.assertEqual(containers.stop_many_calls, [])
        self.assertEqual(containers.wait_calls, 0)
        self.assertEqual(provider.calls, 1)

    def test_stop_all_treats_an_unavailable_runtime_as_nothing_running(self):
        controller, containers, provider = self.make_controller()
        containers.runtime_unavailable = True

        controller.stop_all()

        self.assertEqual(containers.stop_many_calls, [])
        self.assertEqual(provider.calls, 1)

    def test_stop_all_stops_a_container_whose_state_cannot_be_read(self):
        controller, containers, provider = self.make_controller()
        containers.running = set()
        containers.unreadable = {"alpha"}

        controller.stop_all()

        self.assertEqual(containers.stop_many_calls, [("alpha",)])
        self.assertEqual(provider.calls, 1)

    def test_stop_all_records_each_cleanup_stage(self):
        diagnostics = []
        controller, containers, provider = self.make_controller()
        controller.diagnostic_sink = diagnostics.append

        message = controller.stop_all()

        self.assertEqual(containers.stop_many_calls, [("alpha", "beta")])
        self.assertEqual(provider.calls, 1)
        self.assertIn("2 running VPN container", message)
        self.assertEqual(
            diagnostics,
            [
                "Stopping 2 running VPN container(s).",
                "The VPN container stop command completed.",
                "All running VPN containers are stopped.",
                "Stopping the native sing-box routing service.",
                "The native sing-box routing service is stopped.",
                "Network cleanup completed.",
            ],
        )


class AutostartManagerTestCase(unittest.TestCase):
    def manager(self, root: Path, system: str) -> AutostartManager:
        return AutostartManager(
            root / "clients.json",
            port=8844,
            system=system,
            home=root / "home",
            python_executable=root / ".venv/bin/python",
            project_root=root,
            launchctl_runner=FakeLaunchctl(),
        )

    def test_each_platform_entry_is_owned_enabled_and_removable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for system in ("Darwin", "Linux", "Windows"):
                with self.subTest(system=system):
                    manager = self.manager(root / system, system)
                    manager.enable()

                    self.assertTrue(manager.enabled())
                    self.assertIn(b"TunnelBoardManaged", manager.path.read_bytes())
                    self.assertEqual(manager.path.stat().st_mode & 0o777, 0o600)
                    self.assertIn("tunnelboard.desktop", manager.path.read_text())
                    self.assertIn("--tray-only", manager.path.read_text())
                    if system == "Darwin":
                        document = plistlib.loads(manager.path.read_bytes())
                        self.assertEqual(
                            document["StandardOutPath"],
                            str(
                                manager.home
                                / "Library/Logs/TunnelBoard/tray.log"
                            ),
                        )
                        self.assertIn(
                            "/usr/local/bin",
                            document["EnvironmentVariables"]["PATH"],
                        )

                    manager.disable()
                    self.assertFalse(manager.path.exists())

    def test_an_unmanaged_entry_is_never_replaced_or_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            manager = self.manager(Path(temporary), "Linux")
            manager.path.parent.mkdir(parents=True)
            manager.path.write_text("foreign entry\n", encoding="utf-8")

            with self.assertRaisesRegex(TunnelBoardError, "unmanaged autostart entry"):
                manager.enable()
            with self.assertRaisesRegex(TunnelBoardError, "unmanaged autostart entry"):
                manager.reconcile()
            with self.assertRaisesRegex(TunnelBoardError, "unmanaged autostart entry"):
                manager.disable()

            self.assertEqual(manager.path.read_text(), "foreign entry\n")

    def test_reconcile_recreates_missing_and_updates_stale_owned_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manager = self.manager(root, "Darwin")

            self.assertTrue(manager.reconcile())
            self.assertFalse(manager.reconcile())

            stale = AutostartManager(
                root / "clients.json",
                port=8844,
                system="Darwin",
                home=root / "home",
                python_executable=root / "old/bin/python",
                project_root=root,
                launchctl_runner=manager.launchctl_runner,
            )
            stale.enable()

            self.assertTrue(manager.reconcile())
            self.assertEqual(manager.path.read_bytes(), manager._content())

    def test_reconcile_reloads_a_stale_launchd_definition(self):
        with tempfile.TemporaryDirectory() as temporary:
            manager = self.manager(Path(temporary), "Darwin")
            manager.enable()
            manager.launchctl_runner.arguments = [
                manager.arguments[0],
                "-m",
                "tunnelboard.tray",
            ]

            self.assertTrue(manager.reconcile())

            self.assertEqual(manager.launchctl_runner.arguments, manager.arguments)
            self.assertEqual(manager.path.read_bytes(), manager._content())

    def test_macos_registration_retries_while_launchd_releases_the_label(self):
        with tempfile.TemporaryDirectory() as temporary:
            manager = self.manager(Path(temporary), "Darwin")
            manager.launchctl_runner.bootstrap_failures = 1

            with patch("tunnelboard.tray.time.sleep") as sleeper:
                manager.enable()

            self.assertEqual(manager.launchctl_runner.arguments, manager.arguments)
            sleeper.assert_called_once_with(0.1)

    def test_a_symlink_is_not_treated_as_an_owned_entry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manager = self.manager(root, "Linux")
            target = root / "foreign.desktop"
            target.write_text("TunnelBoardManaged\n", encoding="utf-8")
            manager.path.parent.mkdir(parents=True)
            manager.path.symlink_to(target)

            self.assertFalse(manager.enabled())
            with self.assertRaisesRegex(TunnelBoardError, "unmanaged autostart entry"):
                manager.enable()
            with self.assertRaisesRegex(TunnelBoardError, "unmanaged autostart entry"):
                manager.reconcile()
            with self.assertRaisesRegex(TunnelBoardError, "unmanaged autostart entry"):
                manager.disable()

    def test_virtual_environment_executable_symlink_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base_python = root / "base/bin/python"
            base_python.parent.mkdir(parents=True)
            base_python.touch()
            virtualenv_python = root / ".venv/bin/python"
            virtualenv_python.parent.mkdir(parents=True)
            virtualenv_python.symlink_to(base_python)

            manager = AutostartManager(
                root / "clients.json",
                port=8844,
                system="Darwin",
                home=root / "home",
                python_executable=virtualenv_python,
                project_root=root,
            )

            self.assertEqual(manager.arguments[0], str(virtualenv_python))

    def test_linux_arguments_use_desktop_entry_quoting(self):
        command = desktop_exec(["/Project Root/python", "value$with`characters"])
        self.assertEqual(
            command,
            '"/Project Root/python" "value\\$with\\`characters"',
        )

    def test_packaged_autostart_uses_the_installed_executable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "TunnelBoard"
            manager = AutostartManager(
                root / "clients.json",
                port=8844,
                system="Darwin",
                home=root / "home",
                project_root=root,
                installed_executable=executable,
            )

            self.assertEqual(manager.arguments, [str(executable), "--tray-only"])

    def test_checkout_autostart_neither_builds_nor_starts_hot_reload(self):
        with tempfile.TemporaryDirectory() as temporary:
            manager = self.manager(Path(temporary), "Darwin")

            self.assertIn("tunnelboard.desktop", manager.arguments)
            self.assertNotIn("run-desktop.py", " ".join(manager.arguments))
            self.assertNotIn("run-desktop-dev.py", " ".join(manager.arguments))
            self.assertNotIn("--dev-url", manager.arguments)


class DesktopTrayControllerTestCase(unittest.TestCase):
    class ImmediateThread:
        def __init__(self, *, target, **_kwargs):
            self.target = target

        def start(self):
            self.target()

    def test_loading_animation_schedules_worker_frames_for_the_gui_thread(self):
        callbacks = []
        worker_scheduled = threading.Event()
        caller_thread = threading.current_thread().name

        def scheduler(callback):
            callbacks.append((threading.current_thread().name, callback))
            if threading.current_thread().name == "tunnelboard-tray-loading-animation":
                worker_scheduled.set()

        image = Image.new("RGBA", (64, 64), (255, 255, 255, 255))
        untouched = object()
        icon = SimpleNamespace(icon=untouched)
        animation = TrayExitAnimation(image, interval=0.001, scheduler=scheduler)

        animation.start(icon)
        self.assertEqual(callbacks[0][0], caller_thread)
        self.assertIs(icon.icon, untouched)
        callbacks[0][1]()
        self.assertIs(icon.icon, animation.frames[0])

        worker_untouched = object()
        icon.icon = worker_untouched
        self.assertTrue(worker_scheduled.wait(1))
        animation.stop()

        self.assertIs(icon.icon, worker_untouched)
        self.assertTrue(
            any(
                thread_name == "tunnelboard-tray-loading-animation"
                for thread_name, _callback in callbacks
            )
        )

    def test_quit_exits_the_presentation_without_stopping_network(self):
        calls = []

        class Lifecycle:
            def stop_all(self):
                calls.append("stop")

        tray = DesktopTrayController(
            on_open=lambda: calls.append("open"),
            on_quit=lambda: calls.append("quit"),
            lifecycle=Lifecycle(),
            autostart=SimpleNamespace(enabled=lambda: False),
            exit_delay=0,
        )

        with patch("tunnelboard.tray.threading.Thread", self.ImmediateThread):
            tray._quit()

        self.assertEqual(calls, ["quit"])

    def test_stop_all_connections_and_quit_cleans_network_before_exit(self):
        calls = []
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: calls.append("quit"),
            on_quit_started=lambda: calls.append("hide"),
            lifecycle=SimpleNamespace(stop_all=lambda: calls.append("stop")),
            autostart=SimpleNamespace(enabled=lambda: False),
            exit_delay=0,
        )

        with patch("tunnelboard.tray.threading.Thread", self.ImmediateThread):
            tray._stop_all_and_quit()

        self.assertEqual(calls, ["hide", "stop", "quit"])

    def test_desktop_menu_quits_only_by_stopping_everything(self):
        labels = []

        class Menu:
            SEPARATOR = object()

            def __init__(self, *_items):
                pass

        class Icon:
            def __init__(self, *_args, **_kwargs):
                pass

            def run_detached(self, setup=None):
                pass

        def menu_item(label, *_args, **_kwargs):
            labels.append(label)
            return object()

        backend = SimpleNamespace(Menu=Menu, MenuItem=menu_item, Icon=Icon)
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            locale_preference="en",
        )

        image = Image.new("RGBA", (64, 64), (255, 255, 255, 255))
        with patch("tunnelboard.tray.load_tray_backend", return_value=backend), patch(
            "tunnelboard.tray.tray_icon", return_value=image
        ):
            tray.start()

        self.assertIsInstance(tray.presentation, TrayPresentationController)
        self.assertIsInstance(
            tray.lifecycle_adapter, DesktopTrayLifecycleAdapter
        )
        self.assertEqual(labels[-1], "Stop all connections and quit")
        self.assertNotIn("Quit", labels)
        self.assertNotIn("Stop", labels)

    def test_connection_menu_groups_favorites_and_current_actions(self):
        labels = []

        class Menu:
            SEPARATOR = object()

            def __init__(self, *items):
                self.items = items

        class Icon:
            def __init__(self, *_args, **_kwargs):
                pass

            def run_detached(self, setup=None):
                pass

        def menu_item(label, action, **_kwargs):
            labels.append(label)
            return SimpleNamespace(label=label, action=action)

        backend = SimpleNamespace(Menu=Menu, MenuItem=menu_item, Icon=Icon)
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            locale_preference="en",
        )
        tray.set_connections(
            (
                TrayConnectionMenuItem(
                    "customer-a", "connected", True, "Development", ("stop", "restart")
                ),
                TrayConnectionMenuItem(
                    "customer-b", "auth_required", False, "Development", ("stop",), True
                ),
                TrayConnectionMenuItem("customer-c", "stopped", False, None, ("start",)),
            ),
            on_action=lambda *_args: None,
            on_open_details=lambda _name: None,
        )
        image = Image.new("RGBA", (64, 64), (255, 255, 255, 255))
        with patch("tunnelboard.tray.load_tray_backend", return_value=backend), patch(
            "tunnelboard.tray.tray_icon", return_value=image
        ), patch("tunnelboard.tray.platform.system", return_value="Darwin"):
            tray.start()

        self.assertIn("Favorites", labels)
        self.assertIn("Development", labels)
        self.assertIn("Ungrouped", labels)
        self.assertIn("Stop", labels)
        self.assertIn("Restart", labels)
        self.assertIn("Open sign-in", labels)

    def test_the_linux_menu_never_nests_a_submenu_inside_another(self):
        class Menu:
            SEPARATOR = "---"

            def __init__(self, *items):
                self.items = items

        def menu_item(label, action, **options):
            return SimpleNamespace(label=label, action=action, options=options)

        def outline(menu):
            return [
                item if item == Menu.SEPARATOR
                else (item.label, outline(item.action)) if isinstance(item.action, Menu)
                else item.label
                for item in menu.items
            ]

        performed = []
        backend = SimpleNamespace(Menu=Menu, MenuItem=menu_item)
        tray = TrayPresentationController(
            lifecycle_adapter=SimpleNamespace(schedule=lambda work: work()),
            autostart=SimpleNamespace(enabled=lambda: False),
            locale_preference="en",
        )

        def menu(*connections):
            tray.set_connections(
                connections,
                on_action=lambda *arguments: performed.append(arguments),
                on_open_details=lambda _name: None,
            )
            with patch("tunnelboard.tray.load_tray_backend", return_value=backend), patch(
                "tunnelboard.tray.platform.system", return_value="Linux"
            ):
                tray.create_menu()
            return tray.menu

        def connection(name, favorite=False, group=None):
            return TrayConnectionMenuItem(name, "stopped", favorite, group, ("start",))

        def entry(name):
            return (name, [f"{name} · Stopped", "Start"])

        footer = [
            "---", "Start automatically at login", "---", "Stop all connections and quit",
        ]
        self.assertEqual(
            outline(menu(connection("customer-a"), connection("customer-b"))),
            ["Open TunnelBoard", "---", entry("customer-a"), entry("customer-b"), *footer],
        )
        organized = menu(
            connection("customer-a", favorite=True, group="Development"),
            connection("customer-b", group="Development"),
            connection("customer-c"),
            connection("customer-d", favorite=True),
        )
        self.assertEqual(
            outline(organized),
            [
                "Open TunnelBoard",
                "---", "Favorites", entry("customer-a"), entry("customer-d"),
                "---", ("Development", ["Start group", "Stop group"]), entry("customer-b"),
                "---", "Ungrouped", entry("customer-c"),
                *footer,
            ],
        )
        self.assertEqual(outline(menu()), ["Open TunnelBoard", *footer[1:]])
        group = next(
            item for item in organized.items if getattr(item, "label", "") == "Development"
        )
        group.action.items[1].action()
        self.assertEqual(performed, [("group:Development", "stop")])

    def test_connection_menu_offers_route_updates_for_affected_connections(self):
        entries = []
        opened = []

        class Menu:
            SEPARATOR = object()

            def __init__(self, *items):
                self.items = items

        class Icon:
            def __init__(self, *_args, **_kwargs):
                pass

            def run_detached(self, setup=None):
                pass

        def menu_item(label, action, **_kwargs):
            entry = SimpleNamespace(label=label, action=action)
            entries.append(entry)
            return entry

        backend = SimpleNamespace(Menu=Menu, MenuItem=menu_item, Icon=Icon)
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            locale_preference="en",
            in_app_action_opener=opened.append,
        )
        tray.set_connections(
            (
                TrayConnectionMenuItem(
                    "customer-a", "connected", False, None, ("stop",), False, True
                ),
                TrayConnectionMenuItem("customer-b", "connected", False, None, ("stop",)),
            ),
            on_action=lambda *_args: None,
            on_open_details=lambda _name: None,
        )
        image = Image.new("RGBA", (64, 64), (255, 255, 255, 255))
        with patch("tunnelboard.tray.load_tray_backend", return_value=backend), patch(
            "tunnelboard.tray.tray_icon", return_value=image
        ):
            tray.start()
        updates = [entry for entry in entries if entry.label == "Route updates available"]
        self.assertEqual(len(updates), 1)
        tray.presentation.lifecycle_adapter.schedule = lambda callback: callback()
        updates[0].action()
        self.assertEqual(opened, ["customer-a"])

    def test_quit_animates_immediately_and_waits_at_least_two_seconds(self):
        calls = []

        class Icon:
            def __init__(self):
                self._menu = object()

            @property
            def menu(self):
                return self._menu

            @menu.setter
            def menu(self, value):
                self._menu = value
                calls.append(("menu", value))

        icon = Icon()
        animation = SimpleNamespace(
            start=lambda selected: calls.append(("animate", selected)),
            stop=lambda **_kwargs: None,
        )
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: calls.append("quit"),
            on_quit_started=lambda: calls.append("hide"),
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
        )
        tray.icon = icon
        tray.exit_animation = animation

        with patch("tunnelboard.tray.threading.Thread", self.ImmediateThread), patch(
            "tunnelboard.tray.time.monotonic", side_effect=[10.0, 10.0]
        ), patch(
            "tunnelboard.tray.time.sleep",
            side_effect=lambda delay: calls.append(("sleep", delay)),
        ):
            tray._quit()

        self.assertEqual(
            calls,
            [
                ("menu", None),
                ("animate", icon),
                "hide",
                ("sleep", 2.0),
                "quit",
            ],
        )

    def test_routine_status_is_not_written_when_notifications_are_unavailable(self):
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
        )
        output = io.StringIO()

        with redirect_stderr(output):
            tray.notify("Customer A", "Connected")

        self.assertEqual(output.getvalue(), "")


class TrayIntegrationTestCase(unittest.TestCase):
    def test_explicit_macos_quit_is_allowed_and_reported_to_the_application(self):
        quit_requests = []
        reopen_requests = []
        application = SimpleNamespace(delegate=None)
        application.setDelegate_ = lambda delegate: setattr(application, "delegate", delegate)

        class Object:
            @classmethod
            def alloc(cls):
                return cls()

            def init(self):
                return self

        appkit = SimpleNamespace(
            NSObject=Object,
            NSApplication=SimpleNamespace(sharedApplication=lambda: application),
        )

        delegate = install_macos_termination_handler(
            lambda: quit_requests.append(True),
            lambda: reopen_requests.append(True),
            system="Darwin",
            appkit=appkit,
            foundation=SimpleNamespace(YES=True),
        )

        self.assertTrue(delegate.applicationShouldTerminate_(application))
        self.assertTrue(
            delegate.applicationShouldHandleReopen_hasVisibleWindows_(
                application, False
            )
        )
        self.assertEqual(quit_requests, [True])
        self.assertEqual(reopen_requests, [True])
        self.assertIs(application.delegate, delegate)

    def test_macos_quit_waits_for_the_application_to_reply(self):
        replies = []
        pending = []
        application = SimpleNamespace(delegate=None)
        application.setDelegate_ = lambda delegate: setattr(application, "delegate", delegate)
        application.replyToApplicationShouldTerminate_ = replies.append

        class Object:
            @classmethod
            def alloc(cls):
                return cls()

            def init(self):
                return self

        appkit = SimpleNamespace(
            NSObject=Object,
            NSApplication=SimpleNamespace(sharedApplication=lambda: application),
            NSTerminateLater=2,
        )

        delegate = install_macos_termination_handler(
            lambda: None,
            on_terminate_later=pending.append,
            system="Darwin",
            appkit=appkit,
            foundation=SimpleNamespace(YES=True),
        )

        self.assertEqual(delegate.applicationShouldTerminate_(application), 2)
        self.assertEqual(replies, [])
        pending[0](True)
        self.assertEqual(replies, [True])

    def test_application_icon_uses_each_platform_native_format(self):
        root = Path(__file__).resolve().parent.parent
        paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)

        self.assertEqual(application_icon_path(paths, system="Darwin").suffix, ".icns")
        self.assertEqual(application_icon_path(paths, system="Windows").suffix, ".ico")
        self.assertEqual(application_icon_path(paths, system="Linux").suffix, ".png")

    def test_bundled_notification_relies_on_the_application_bundle_icon(self):
        root = Path(__file__).resolve().parent.parent
        paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, root, root)

        with patch("tunnelboard.tray.sys.frozen", True, create=True):
            self.assertIsNone(notification_content_icon_path(paths))

    def test_macos_notification_action_opens_the_sign_in_url(self):
        opened = []

        class Object:
            @classmethod
            def alloc(cls):
                return cls()

            def init(self):
                return self

        class Notification(Object):
            def setTitle_(self, value):
                self.title = value

            def setInformativeText_(self, value):
                self.message = value

            def setHasActionButton_(self, value):
                self.has_action = value

            def setActionButtonTitle_(self, value):
                self.action_title = value

            def setUserInfo_(self, value):
                self.info = value

            def setContentImage_(self, value):
                self.content_image = value

            def userInfo(self):
                return getattr(self, "info", {})

            def activationType(self):
                return 2

        center = SimpleNamespace(delivered=[], removed=[])
        center.setDelegate_ = lambda delegate: setattr(center, "delegate", delegate)
        center.deliverNotification_ = center.delivered.append
        center.removeDeliveredNotification_ = center.removed.append
        appkit = SimpleNamespace(
            NSObject=Object,
            NSUserNotification=Notification,
            NSImage=SimpleNamespace(
                alloc=lambda: SimpleNamespace(
                    initByReferencingFile_=lambda _path: "vpn-hub-icon"
                )
            ),
            NSUserNotificationCenter=SimpleNamespace(
                defaultUserNotificationCenter=lambda: center
            ),
            NSUserNotificationActivationTypeContentsClicked=1,
            NSUserNotificationActivationTypeActionButtonClicked=2,
        )
        notifications = MacOSActionNotificationCenter(
            opened.append,
            icon_path=(
                Path(__file__).resolve().parent.parent
                / "packaging/icons/tunnelboard.icns"
            ),
            appkit=appkit,
            scheduler=lambda callback, *arguments: callback(*arguments),
            locale_preference="en",
        )

        notifications.notify(
            "customer-a · OpenVPN",
            "Authentication required",
            "https://login.example/authorize",
        )
        notification = center.delivered[0]
        self.assertTrue(notification.has_action)
        self.assertEqual(notification.action_title, "Open sign-in")
        self.assertEqual(notification.content_image, "vpn-hub-icon")

        center.delegate.userNotificationCenter_didActivateNotification_(
            center, notification
        )

        self.assertEqual(opened, ["https://login.example/authorize"])
        self.assertEqual(center.removed, [notification])

        notifications.notify("TunnelBoard", "Connected")
        routine = center.delivered[1]
        self.assertEqual(routine.content_image, "vpn-hub-icon")
        self.assertFalse(hasattr(routine, "has_action"))

    def test_only_http_browser_actions_are_accepted(self):
        self.assertEqual(
            safe_browser_action_url("https://login.example/authorize"),
            "https://login.example/authorize",
        )
        self.assertIsNone(safe_browser_action_url("javascript:alert(1)"))
        self.assertIsNone(safe_browser_action_url("file:///tmp/profile"))

    def test_route_review_action_is_accepted_only_for_a_valid_connection(self):
        action = "tunnelboard-action:route-review/customer-a"
        self.assertEqual(safe_notification_action(action), action)
        self.assertEqual(in_app_route_review_client(action), "customer-a")
        for invalid in (
            "tunnelboard-action:route-review/",
            "tunnelboard-action:route-review/../etc",
            "tunnelboard-action:route-review/Customer A",
            "tunnelboard-action:other/customer-a",
            "javascript:alert(1)",
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(safe_notification_action(invalid))
        self.assertEqual(
            safe_notification_action("https://login.example/authorize"),
            "https://login.example/authorize",
        )

    def test_route_review_action_opens_in_the_application_not_a_browser(self):
        opened = []
        browsed = []
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            browser_opener=browsed.append,
            in_app_action_opener=opened.append,
            exit_delay=0,
        )
        tray.presentation.open_notification_action(
            "tunnelboard-action:route-review/customer-a"
        )
        tray.presentation.open_notification_action("https://login.example/authorize")
        tray.presentation.open_notification_action("file:///tmp/profile")
        self.assertEqual(opened, ["customer-a"])
        self.assertEqual(browsed, ["https://login.example/authorize"])

    def test_authentication_notification_uses_its_direct_browser_action(self):
        delivered = []
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
        )
        tray.action_notifications = SimpleNamespace(
            notify=lambda title, message, url: delivered.append((title, message, url))
        )

        tray.notify(
            "customer-a · OpenVPN",
            "Authentication required",
            "https://login.example/authorize",
        )

        self.assertEqual(
            delivered,
            [
                (
                    "customer-a · OpenVPN",
                    "Authentication required",
                    "https://login.example/authorize",
                )
            ],
        )

    def test_a_notification_from_before_the_icon_waits_for_it(self):
        delivered = []
        presentation = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
        ).presentation
        presentation.notify("TunnelBoard", "Help page ready")
        self.assertEqual(delivered, [])

        icon = SimpleNamespace(
            HAS_NOTIFICATION=True,
            visible=False,
            notify=lambda body, title: delivered.append((title, body, icon.visible)),
        )
        icon.run_detached = lambda setup: setup(icon)
        presentation.icon = icon
        presentation.start()
        presentation.notify("TunnelBoard", "Connected")
        self.assertEqual(
            delivered,
            [("TunnelBoard", "Help page ready", True), ("TunnelBoard", "Connected", True)],
        )

    def test_macos_routine_notification_uses_the_branded_center(self):
        delivered = []
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
        )
        tray.action_notifications = SimpleNamespace(
            notify=lambda title, message, url=None: delivered.append(
                (title, message, url)
            )
        )
        tray.icon = SimpleNamespace(
            HAS_NOTIFICATION=True,
            notify=lambda *_args: self.fail("pystray notification should not be used"),
        )

        tray.notify("TunnelBoard", "Connected")

        self.assertEqual(delivered, [("TunnelBoard", "Connected", None)])

    def test_macos_uses_an_accessory_application_without_a_dock_icon(self):
        application = SimpleNamespace(policy=None)
        application.setActivationPolicy_ = lambda policy: (
            setattr(application, "policy", policy) or True
        )
        appkit = SimpleNamespace(
            NSApplication=SimpleNamespace(sharedApplication=lambda: application),
            NSApplicationActivationPolicyAccessory="accessory",
        )

        selected = configure_macos_application(
            accessory=True, system="Darwin", appkit=appkit
        )

        self.assertIs(selected, application)
        self.assertEqual(application.policy, "accessory")

    def test_macos_manual_application_uses_the_regular_dock_policy(self):
        application = SimpleNamespace(policy=None)
        application.setActivationPolicy_ = lambda policy: (
            setattr(application, "policy", policy) or True
        )
        appkit = SimpleNamespace(
            NSApplication=SimpleNamespace(sharedApplication=lambda: application),
            NSApplicationActivationPolicyAccessory="accessory",
            NSApplicationActivationPolicyRegular="regular",
        )

        selected = configure_macos_application(
            accessory=False, system="Darwin", appkit=appkit
        )

        self.assertIs(selected, application)
        self.assertEqual(application.policy, "regular")

    def test_macos_keeps_an_application_already_using_the_requested_policy(self):
        application = SimpleNamespace(
            activationPolicy=lambda: "regular",
            setActivationPolicy_=lambda _policy: self.fail(
                "the current activation policy must not be set again"
            ),
        )
        appkit = SimpleNamespace(
            NSApplication=SimpleNamespace(sharedApplication=lambda: application),
            NSApplicationActivationPolicyAccessory="accessory",
            NSApplicationActivationPolicyRegular="regular",
        )

        selected = configure_macos_application(
            accessory=False, system="Darwin", appkit=appkit
        )

        self.assertIs(selected, application)

    def test_macos_application_icon_can_be_reapplied_after_dock_restore(self):
        applied = []
        loaded = []
        application = SimpleNamespace(setApplicationIconImage_=applied.append)

        class Image:
            @classmethod
            def alloc(cls):
                return cls()

            def initByReferencingFile_(self, path):
                loaded.append(path)
                return "reviewed-icon"

        root = Path(__file__).resolve().parent.parent
        icon = root / "packaging/icons/tunnelboard.icns"

        set_macos_application_icon(
            application,
            icon,
            system="Darwin",
            appkit=SimpleNamespace(NSImage=Image),
        )

        self.assertEqual(loaded, [str(icon)])
        self.assertEqual(applied, ["reviewed-icon"])

    def test_non_macos_does_not_create_an_appkit_application(self):
        self.assertIsNone(configure_macos_application(accessory=True, system="Linux"))

    def test_macos_application_is_passed_to_the_pystray_backend(self):
        selected_application = object()
        captured = {"labels": []}

        class Menu:
            SEPARATOR = object()

            def __init__(self, *_items):
                pass

        class Icon:
            HAS_NOTIFICATION = False

            def __init__(self, *_args, **kwargs):
                captured.update(kwargs)

            def run(self, setup=None):
                pass

            def stop(self):
                pass

            def update_menu(self):
                pass

        def menu_item(label, *_args, **_kwargs):
            captured["labels"].append(label)
            return object()

        backend = SimpleNamespace(
            Menu=Menu,
            MenuItem=menu_item,
            Icon=Icon,
        )
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            locale_preference="en",
        )

        with patch("tunnelboard.tray.load_tray_backend", return_value=backend), patch(
            "tunnelboard.tray.tray_icon",
            return_value=Image.new("RGBA", (64, 64), (255, 255, 255, 255)),
        ):
            tray.presentation.create(macos_application=selected_application)

        self.assertIs(captured["darwin_nsapplication"], selected_application)
        self.assertIsInstance(tray.presentation, TrayPresentationController)
        self.assertIsInstance(tray.lifecycle_adapter, DesktopTrayLifecycleAdapter)
        self.assertIn("Open TunnelBoard", captured["labels"])
        self.assertIn("Stop all connections and quit", captured["labels"])
        self.assertNotIn("Stop", captured["labels"])
        self.assertNotIn("Quit", captured["labels"])

    def test_reviewed_tray_icon_selects_the_interface_variant(self):
        root = Path(__file__).resolve().parent.parent
        paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)

        dark_pixels = tray_icon(paths, dark_interface=False).tobytes()
        white_pixels = tray_icon(paths, dark_interface=True).tobytes()

        self.assertEqual(tray_icon(paths, dark_interface=False).size, (64, 64))
        self.assertNotEqual(dark_pixels, white_pixels)

    def test_linux_tray_icon_contrasts_with_the_desktop_panel(self):
        root = Path(__file__).resolve().parent.parent
        paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
        white = tray_icon(paths, dark_interface=True).tobytes()
        dark = tray_icon(paths, dark_interface=False).tobytes()

        def rendered(desktop, files=None, **variables):
            with tempfile.TemporaryDirectory() as directory:
                for name, content in (files or {}).items():
                    path = Path(directory) / name
                    path.parent.mkdir(exist_ok=True)
                    path.write_text(content, encoding="utf-8")
                environment = {
                    "XDG_CURRENT_DESKTOP": desktop,
                    "XDG_CONFIG_HOME": directory,
                    **variables,
                }
                return tray_icon(
                    paths, system="Linux", environment=environment
                ).tobytes()

        portal = self.enterContext(patch("tunnelboard.tray.linux_appearance"))
        portal.prefers_dark.return_value = None
        light_windows = "[Colors:Window]\nBackgroundNormal=239,240,241\n"
        dark_windows = "[Colors:Window]\nBackgroundNormal=32,35,38\n"
        twilight = {
            "kdedefaults/plasmarc": "[Theme]\nname=breeze-dark\n",
            "kdeglobals": light_windows,
        }
        for desktop, files, expected in (
            ("GNOME", None, white),
            ("ubuntu:GNOME", None, white),
            ("GNOME-Classic:GNOME", None, dark),
            ("KDE", None, dark),
            ("KDE", twilight, white),
            ("KDE", {**twilight, "plasmarc": "[Theme]\nname=breeze-light\n"}, dark),
            ("KDE", {"kdeglobals": light_windows}, dark),
            ("KDE", {"kdeglobals": dark_windows}, white),
            ("KDE", {"kdeglobals": "[General]\nColorScheme=BreezeDark\n"}, white),
            ("XFCE", None, dark),
        ):
            with self.subTest(desktop=desktop, files=files):
                self.assertEqual(rendered(desktop, files), expected)
        self.assertEqual(rendered("XFCE", GTK_THEME="Adwaita:dark"), white)
        portal.prefers_dark.return_value = True
        self.assertEqual(rendered("DDE"), white)
        self.assertEqual(rendered("GNOME-Classic:GNOME"), dark, "its panel is always light")
        portal.prefers_dark.return_value = False
        self.assertEqual(rendered("DDE"), dark)
        self.assertEqual(rendered("GNOME"), white, "its panel is always dark")

    def test_tray_status_distinguishes_standby_healthy_and_attention(self):
        self.assertEqual(tray_status({}), "standby")
        self.assertEqual(
            tray_status({"alpha": SimpleNamespace(status="stopped")}),
            "standby",
        )
        self.assertEqual(
            tray_status(
                {
                    "alpha": SimpleNamespace(status="connected"),
                    "beta": SimpleNamespace(status="connected"),
                }
            ),
            "connected",
        )
        self.assertEqual(
            tray_status(
                {
                    "alpha": SimpleNamespace(status="connected"),
                    "beta": SimpleNamespace(status="stopped"),
                }
            ),
            "connected",
        )
        for states in (
            {
                "alpha": SimpleNamespace(status="connected"),
                "beta": SimpleNamespace(status="failed"),
            },
            {"alpha": SimpleNamespace(status="connecting")},
            {"alpha": SimpleNamespace(status="degraded")},
            {"alpha": SimpleNamespace(status="auth_required")},
            {"alpha": SimpleNamespace(status="failed")},
        ):
            with self.subTest(states=states):
                self.assertEqual(tray_status(states), "attention")

    def test_tray_animation_tracks_connecting_and_reconnecting_connections(self):
        self.assertFalse(tray_is_connecting({}))
        self.assertFalse(
            tray_is_connecting({"alpha": SimpleNamespace(status="connected")})
        )
        self.assertTrue(
            tray_is_connecting(
                {
                    "alpha": SimpleNamespace(status="connected"),
                    "beta": SimpleNamespace(status="connecting"),
                }
            )
        )
        self.assertFalse(
            tray_is_connecting(
                {
                    "alpha": SimpleNamespace(
                        status="connected",
                        driver_message_code="driver.state.reconnecting",
                    )
                }
            )
        )
        self.assertTrue(
            tray_is_connecting(
                {
                    "alpha": SimpleNamespace(
                        status="degraded",
                        driver_message_code="driver.state.reconnecting",
                    )
                }
            )
        )

    def test_tray_status_is_a_large_overlay_on_the_reviewed_mark(self):
        root = Path(__file__).resolve().parent.parent
        paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
        icons = {
            status: tray_icon(paths, dark_interface=False, status=status)
            for status in TRAY_STATUS_COLORS
        }

        self.assertEqual(
            {status: image.getpixel((50, 50))[:3] for status, image in icons.items()},
            TRAY_STATUS_COLORS,
        )
        self.assertEqual(len({image.tobytes() for image in icons.values()}), 3)

    def test_live_status_change_replaces_only_the_tray_image(self):
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            quit_scheduler=lambda callback: callback(),
        )
        icon = SimpleNamespace(icon="standby")
        tray.icon = icon
        connected = Image.new("RGBA", (64, 64), (0, 255, 0, 255))

        with patch("tunnelboard.tray.tray_icon", return_value=connected) as render:
            tray.set_status("connected")

        self.assertIs(icon.icon, connected)
        self.assertIsNotNone(tray.exit_animation)
        render.assert_called_once_with(tray.presentation.paths, status="connected")

    def test_connecting_status_animates_until_the_connection_settles(self):
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
            quit_scheduler=lambda callback: callback(),
        )
        icon = SimpleNamespace(icon="standby")
        tray.icon = icon
        rendered = Image.new("RGBA", (64, 64), (255, 191, 0, 255))
        animations = []

        class FakeAnimation:
            def __init__(self, image, **_options):
                self.image = image
                self.started = []
                self.stopped = []
                animations.append(self)

            def start(self, selected):
                self.started.append(selected)

            def stop(self, *, restore=False):
                self.stopped.append(restore)

        with (
            patch("tunnelboard.tray.tray_icon", return_value=rendered),
            patch("tunnelboard.tray.TrayExitAnimation", FakeAnimation),
        ):
            tray.set_status("attention", loading=True)
            status_animation = tray.presentation.status_animation
            tray.set_status("attention", loading=False)

        self.assertIsNotNone(status_animation)
        self.assertEqual(status_animation.started, [icon])
        self.assertEqual(status_animation.stopped, [False])
        self.assertIsNone(tray.presentation.status_animation)

    def test_exit_animation_keeps_the_reviewed_icon_behind_three_distinct_frames(self):
        root = Path(__file__).resolve().parent.parent
        paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
        original = tray_icon(paths, dark_interface=False)
        original_bytes = original.tobytes()

        frames = tray_exit_frames(original)

        self.assertEqual(len(frames), 3)
        self.assertTrue(all(frame.size == original.size for frame in frames))
        self.assertEqual(len({frame.tobytes() for frame in frames}), 3)
        self.assertEqual(original.tobytes(), original_bytes)
        self.assertTrue(all(frame.getpixel((32, 10))[3] > 0 for frame in frames))

    class FakeLifecycleAdapter:
        """The lifecycle protocol TrayPresentationController drives."""

        def __init__(self, stop_all, resolve_cleanup_failure=lambda _message: "force_exit"):
            self.stop_all = stop_all
            self.resolve_cleanup_failure = resolve_cleanup_failure
            self.quitted = False

        def open(self):
            pass

        def exit_started(self):
            pass

        @staticmethod
        def schedule(callback):
            callback()

        @staticmethod
        def run_exit(callback):
            callback()

        def quit(self):
            self.quitted = True

    def presentation_for(self, adapter):
        return TrayPresentationController(
            lifecycle_adapter=adapter,
            autostart=SimpleNamespace(enabled=lambda: False),
            action_notification_factory=lambda *_args, **_kwargs: SimpleNamespace(),
            exit_delay=0,
        )

    @staticmethod
    def stoppable_icon():
        icon = SimpleNamespace(stopped=False, HAS_NOTIFICATION=False)
        icon.stop = lambda: setattr(icon, "stopped", True)
        return icon

    def test_stop_all_connections_and_exit_cleans_network_before_quitting(self):
        icon = self.stoppable_icon()
        cleaned = []
        adapter = self.FakeLifecycleAdapter(
            lambda: cleaned.append(True) or "Network stopped"
        )

        self.presentation_for(adapter).stop_all_connections_and_quit(icon)

        self.assertEqual(cleaned, [True])
        self.assertTrue(adapter.quitted)
        self.assertTrue(icon.stopped)

    def test_plain_quit_does_not_clean_up_the_network(self):
        icon = self.stoppable_icon()
        adapter = self.FakeLifecycleAdapter(
            lambda: self.fail("plain quit must not clean up the network")
        )

        self.presentation_for(adapter).quit(icon)

        self.assertTrue(adapter.quitted)
        self.assertTrue(icon.stopped)

    def test_cleanup_failure_can_retry_until_shutdown_succeeds(self):
        icon = self.stoppable_icon()
        attempts = []

        def stop_all():
            attempts.append(True)
            if len(attempts) == 1:
                raise TunnelBoardError("network cleanup failed")
            return "Network stopped"

        adapter = self.FakeLifecycleAdapter(
            stop_all,
            lambda message: self.assertEqual(message, "network cleanup failed") or "retry",
        )

        self.presentation_for(adapter).stop_all_connections_and_quit(icon)

        self.assertEqual(attempts, [True, True])
        self.assertTrue(adapter.quitted)
        self.assertTrue(icon.stopped)

    def test_cleanup_failure_can_force_exit(self):
        icon = self.stoppable_icon()
        adapter = self.FakeLifecycleAdapter(
            lambda: (_ for _ in ()).throw(TunnelBoardError("network cleanup failed"))
        )

        self.presentation_for(adapter).stop_all_connections_and_quit(icon)

        self.assertTrue(adapter.quitted)
        self.assertTrue(icon.stopped)

    def test_a_cancelled_cleanup_keeps_the_application_running(self):
        icon = self.stoppable_icon()
        adapter = self.FakeLifecycleAdapter(
            lambda: (_ for _ in ()).throw(TunnelBoardError("failed")),
            lambda _message: "cancel",
        )
        menus = []

        class Menu:
            SEPARATOR = object()

            def __init__(self, *items):
                menus.append(self)

        # A real icon exists only after the backend loaded, so the restored menu
        # is built from a fake backend rather than from the host's pystray.
        backend = SimpleNamespace(Menu=Menu, MenuItem=lambda *_a, **_k: object())

        with patch("tunnelboard.tray.load_tray_backend", return_value=backend):
            self.presentation_for(adapter).stop_all_connections_and_quit(icon)

        self.assertFalse(adapter.quitted)
        self.assertFalse(icon.stopped)
        self.assertEqual(len(menus), 1)
        self.assertIs(icon.menu, menus[0])

if __name__ == "__main__":
    unittest.main()


class TrayMenuRebuildTestCase(unittest.TestCase):
    class Owner:
        def action(self, _target, _action):
            return None

        def details(self, _name):
            return None

    def presentation(self, scheduled):
        presentation = TrayPresentationController(
            lifecycle_adapter=SimpleNamespace(schedule=scheduled.append),
            autostart=SimpleNamespace(enabled=lambda: False),
        )
        presentation.icon = SimpleNamespace(menu="menu", update_menu=lambda: None)
        return presentation

    def items(self, status="connected"):
        return (
            TrayConnectionMenuItem(
                "customer-a", status, False, None, ("stop", "restart"), False
            ),
        )

    def test_unchanged_connections_with_fresh_bound_methods_do_not_rebuild(self):
        scheduled = []
        presentation = self.presentation(scheduled)
        owner = self.Owner()

        presentation.set_connections(
            self.items(), on_action=owner.action, on_open_details=owner.details
        )
        presentation.set_connections(
            self.items(), on_action=owner.action, on_open_details=owner.details
        )

        self.assertEqual(len(scheduled), 1)

    def test_a_rebuild_during_exit_keeps_the_menu_hidden(self):
        scheduled = []
        presentation = self.presentation(scheduled)
        owner = self.Owner()
        presentation._busy = True
        presentation.icon.menu = None

        presentation.set_connections(
            self.items(), on_action=owner.action, on_open_details=owner.details
        )
        for callback in scheduled:
            callback()

        self.assertIsNone(presentation.icon.menu)


class TrayVisibilityTestCase(unittest.TestCase):
    def test_hide_and_show_toggle_visibility_without_stopping_the_icon(self):
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=SimpleNamespace(enabled=lambda: False),
        )
        self.assertFalse(tray.started)
        tray.hide()
        stops = []
        tray.presentation.icon = SimpleNamespace(
            visible=True, stop=lambda: stops.append(True)
        )

        tray.hide()
        self.assertFalse(tray.presentation.icon.visible)
        tray.show()

        self.assertTrue(tray.started)
        self.assertTrue(tray.presentation.icon.visible)
        self.assertEqual(stops, [])


class AutostartOwnJobTestCase(unittest.TestCase):
    def manager(self, root, environ):
        return AutostartManager(
            root / "clients.json",
            port=8844,
            system="Darwin",
            home=root / "home",
            python_executable=root / ".venv/bin/python",
            project_root=root,
            launchctl_runner=FakeLaunchctl(),
            environ=environ,
        )

    def test_the_login_job_never_boots_itself_out(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manager = self.manager(root, {"XPC_SERVICE_NAME": "app.tunnelboard.tray"})
            manager.enable()
            launchctl = manager.launchctl_runner
            self.assertEqual(launchctl.calls, [])

            launchctl.arguments = ["/old/python", "-m", "tunnelboard.tray"]
            stale = self.manager(root, {})
            stale.python_executable = root / "old/bin/python"
            manager.path.write_bytes(stale._content())
            self.assertTrue(manager.reconcile())
            self.assertEqual(manager.path.read_bytes(), manager._content())
            self.assertFalse(manager.reconcile())

            manager.disable()

            self.assertFalse(manager.path.exists())
            self.assertNotIn(
                "bootout", [arguments[1] for arguments in launchctl.calls]
            )

    def test_a_manual_launch_still_registers_and_unregisters_the_job(self):
        with tempfile.TemporaryDirectory() as temporary:
            manager = self.manager(Path(temporary), {"XPC_SERVICE_NAME": "0"})
            manager.enable()
            self.assertEqual(manager.launchctl_runner.arguments, manager.arguments)

            manager.disable()

            self.assertIsNone(manager.launchctl_runner.arguments)


class TrayAutostartPreferenceTestCase(unittest.TestCase):
    def test_toggle_goes_through_the_saved_preference(self):
        requested = []
        direct = []
        autostart = SimpleNamespace(
            enabled=lambda: False,
            enable=lambda: direct.append("enable"),
            disable=lambda: direct.append("disable"),
        )
        tray = DesktopTrayController(
            on_open=lambda: None,
            on_quit=lambda: None,
            lifecycle=SimpleNamespace(),
            autostart=autostart,
            autostart_setter=requested.append,
        )

        tray._toggle_autostart()

        self.assertEqual(requested, [True])
        self.assertEqual(direct, [])


class LoginLogRotationTestCase(unittest.TestCase):
    def test_an_oversized_login_log_keeps_one_previous_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manager = AutostartManager(
                root / "clients.json",
                port=8844,
                system="Darwin",
                home=root / "home",
                python_executable=root / ".venv/bin/python",
                project_root=root,
                launchctl_runner=FakeLaunchctl(),
            )
            log = manager.login_log_path
            log.parent.mkdir(parents=True)
            log.write_bytes(b"x" * 20)

            self.assertFalse(manager.rotate_login_log(max_bytes=100))
            self.assertTrue(manager.rotate_login_log(max_bytes=10))

            self.assertFalse(log.exists())
            self.assertEqual(log.with_name("tray.log.1").read_bytes(), b"x" * 20)
