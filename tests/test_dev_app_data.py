# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from urllib.error import URLError
from unittest.mock import patch

from tunnelboard.api import create_app_data_development_app
from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.desktop import main as desktop_main
from tunnelboard.errors import TunnelBoardError


ROOT = Path(__file__).resolve().parent.parent


def load_script(name: str):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DevelopmentAppDataTestCase(unittest.TestCase):
    def paths(self, root: Path) -> ApplicationPaths:
        return ApplicationPaths(RuntimeEnvironment.CHECKOUT, ROOT, root)

    def test_browser_factory_requires_existing_platform_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self.paths(Path(temporary))
            with patch(
                "tunnelboard.api.ApplicationPaths.checkout_with_platform_data",
                return_value=paths,
            ):
                with self.assertRaisesRegex(
                    TunnelBoardError,
                    "platform AppData configuration not found",
                ):
                    create_app_data_development_app()

    def test_browser_factory_passes_platform_configuration_to_shared_app(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self.paths(Path(temporary))
            paths.config.write_text("{}\n", encoding="utf-8")
            expected = object()
            with patch(
                "tunnelboard.api.ApplicationPaths.checkout_with_platform_data",
                return_value=paths,
            ), patch("tunnelboard.api.create_app", return_value=expected) as create:
                actual = create_app_data_development_app()

            self.assertIs(actual, expected)
            create.assert_called_once_with(paths.config, monitor_connections=True)

    def test_desktop_mode_refuses_to_initialize_missing_platform_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            paths = self.paths(Path(temporary))
            errors = StringIO()
            with patch(
                "tunnelboard.desktop.ApplicationPaths.checkout_with_platform_data",
                return_value=paths,
            ), patch("tunnelboard.desktop.DesktopApplication") as application:
                with redirect_stderr(errors):
                    result = desktop_main(["--app-data"])

            self.assertEqual(result, 1)
            self.assertIn("platform AppData configuration not found", errors.getvalue())
            application.assert_not_called()

    def test_dedicated_launchers_delegate_to_app_data_modes(self):
        cases = (
            ("run-browser-dev-app-data.py", "run-browser-dev.py"),
            ("run-desktop-dev-app-data.py", "run-desktop-dev.py"),
        )
        for launcher_name, target_name in cases:
            with self.subTest(launcher=launcher_name):
                launcher = load_script(launcher_name)
                completed = subprocess.CompletedProcess([], 0)
                with patch.object(
                    launcher.subprocess,
                    "run",
                    return_value=completed,
                ) as run:
                    result = launcher.main([])

                self.assertEqual(result, 0)
                run.assert_called_once_with(
                    [
                        launcher.sys.executable,
                        str(ROOT / "scripts" / target_name),
                        "--app-data",
                    ],
                    cwd=ROOT,
                    check=False,
                )

    def test_desktop_launcher_waits_until_vite_renders_a_page(self):
        launcher = load_script("run-desktop-dev.py")

        class Response:
            status = 200

            def read(self, _size):
                return b"<"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

        attempts = iter((URLError("not ready"), Response()))
        opened_urls: list[str] = []

        def open_page(url, **_kwargs):
            opened_urls.append(url)
            result = next(attempts)
            if isinstance(result, Exception):
                raise result
            return result

        sleeps: list[float] = []
        launcher.wait_for_vite(
            SimpleNamespace(poll=lambda: None),
            opener=open_page,
            sleeper=sleeps.append,
        )

        self.assertEqual(sleeps, [launcher.VITE_RETRY_INTERVAL_SECONDS])
        self.assertEqual(
            opened_urls,
            [
                f"{launcher.VITE_URL}{launcher.VITE_PAGE_MODULE}",
                f"{launcher.VITE_URL}{launcher.VITE_PAGE_MODULE}",
            ],
        )

    def test_desktop_launcher_requires_its_fixed_vite_port(self):
        launcher = load_script("run-desktop-dev.py")

        self.assertEqual(
            launcher.vite_command("npm.cmd"),
            [
                "npm.cmd",
                "--prefix",
                "web",
                "run",
                "dev",
                "--",
                "--host",
                "127.0.0.1",
                "--strictPort",
                "--mode",
                "desktop",
            ],
        )

    def test_desktop_launcher_detects_an_existing_vite_listener(self):
        launcher = load_script("run-desktop-dev.py")

        class Connection:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        connection = Connection()
        calls = []

        def connect(address, **options):
            calls.append((address, options))
            return connection

        self.assertTrue(launcher.vite_port_in_use(connector=connect))
        self.assertTrue(connection.closed)
        self.assertEqual(calls, [(('127.0.0.1', 5173), {'timeout': 0.2})])

    def test_desktop_launcher_recognizes_an_available_vite_port(self):
        launcher = load_script("run-desktop-dev.py")

        def refuse(_address, **_options):
            raise ConnectionRefusedError

        self.assertFalse(launcher.vite_port_in_use(connector=refuse))

    @unittest.skipUnless(os.name == "nt", "Windows process trees use taskkill")
    def test_desktop_launcher_terminates_the_windows_child_tree(self):
        launcher = load_script("run-desktop-dev.py")

        class Process:
            pid = 42
            terminated = False

            def poll(self):
                return None

            def terminate(self):
                self.terminated = True

            def wait(self, **_options):
                return 0

            def kill(self):
                raise AssertionError(
                    "the process tree should stop before the fallback"
                )

        process = Process()
        completed = subprocess.CompletedProcess([], 0)
        with patch.object(launcher.subprocess, "run", return_value=completed) as run:
            launcher.terminate(process)

        run.assert_called_once_with(
            ["taskkill.exe", "/PID", "42", "/T", "/F"],
            check=False,
            stdout=launcher.subprocess.DEVNULL,
            stderr=launcher.subprocess.DEVNULL,
        )
        self.assertFalse(process.terminated)

    def test_desktop_launcher_does_not_open_a_webview_after_vite_exits(self):
        launcher = load_script("run-desktop-dev.py")

        with self.assertRaisesRegex(RuntimeError, "status 7"):
            launcher.wait_for_vite(SimpleNamespace(poll=lambda: 7))


if __name__ == "__main__":
    unittest.main()
