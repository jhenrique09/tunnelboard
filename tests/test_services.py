import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from vpnhub.errors import VpnHubError
from vpnhub.services import (
    LINUX_SERVICE_NAME,
    MACOS_SERVICE_LABEL,
    WINDOWS_SERVICE_NAME,
    LinuxSystemdService,
    MacOSLaunchAgent,
    WindowsService,
    clear_native_service_logs,
    native_service_logs,
    native_service_manager,
)


class RecordingRunner:
    def __init__(self, loaded=False, launch_output=""):
        self.loaded = loaded
        self.launch_output = launch_output
        self.calls = []

    def __call__(self, arguments):
        arguments = list(arguments)
        self.calls.append(arguments)
        if arguments[:2] == ["launchctl", "print"]:
            return subprocess.CompletedProcess(
                arguments, 0 if self.loaded else 113, self.launch_output, ""
            )
        if arguments[:2] == ["launchctl", "bootstrap"]:
            self.loaded = True
        return subprocess.CompletedProcess(arguments, 0, "", "")


class NativeServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"
        source = self.root / "clients.json"
        source.write_text("{}", encoding="utf-8")
        binary = self.root / "data/runtime/sing-box/1.13.12/sing-box"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"binary")
        binary.chmod(0o755)
        config = self.root / "data/runtime/sing-box/config.json"
        config.write_text("{}", encoding="utf-8")
        self.settings = SimpleNamespace(
            source=source,
            sing_box_version="1.13.12",
            install_path=config,
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_macos_restart_provisions_project_owned_launch_agent(self):
        runner = RecordingRunner()
        manager = MacOSLaunchAgent(
            self.settings,
            runner=runner,
            home=self.home,
            uid=501,
        )

        manager.restart()

        plist_path = (
            self.home / "Library/LaunchAgents" / f"{MACOS_SERVICE_LABEL}.plist"
        ).resolve()
        document = plistlib.loads(plist_path.read_bytes())
        self.assertEqual(document["Label"], MACOS_SERVICE_LABEL)
        self.assertEqual(
            document["ProgramArguments"],
            [
                str(
                    (self.root / "data/runtime/sing-box/1.13.12/sing-box").resolve()
                ),
                "run",
                "--config",
                str(self.settings.install_path.resolve()),
                "--directory",
                str((self.root / "data/runtime/sing-box").resolve()),
            ],
        )
        self.assertEqual(
            runner.calls,
            [
                ["launchctl", "print", f"gui/501/{MACOS_SERVICE_LABEL}"],
                [
                    "launchctl",
                    "bootstrap",
                    "gui/501",
                    str(plist_path),
                ],
                [
                    "launchctl",
                    "kickstart",
                    "-k",
                    f"gui/501/{MACOS_SERVICE_LABEL}",
                ],
            ],
        )
        self.assertFalse(
            any("brew" in argument for call in runner.calls for argument in call)
        )
        self.assertEqual(manager.inspect().status, "ready")

    def test_macos_unchanged_loaded_agent_is_only_restarted(self):
        runner = RecordingRunner(loaded=False)
        manager = MacOSLaunchAgent(
            self.settings,
            runner=runner,
            home=self.home,
            uid=501,
        )
        manager.restart()
        runner.calls.clear()
        runner.loaded = True

        manager.restart()

        self.assertEqual(
            runner.calls,
            [
                ["launchctl", "print", f"gui/501/{MACOS_SERVICE_LABEL}"],
                [
                    "launchctl",
                    "kickstart",
                    "-k",
                    f"gui/501/{MACOS_SERVICE_LABEL}",
                ],
            ],
        )

    def test_macos_restart_clears_logs_from_the_previous_run(self):
        log_directory = self.root / "data/logs"
        log_directory.mkdir(parents=True)
        stdout = log_directory / "sing-box.log"
        stderr = log_directory / "sing-box.error.log"
        stdout.write_text("old output\n", encoding="utf-8")
        stderr.write_text("old failure\n", encoding="utf-8")
        manager = MacOSLaunchAgent(
            self.settings,
            runner=RecordingRunner(),
            home=self.home,
            uid=501,
        )

        manager.restart()

        self.assertEqual(stdout.read_text(encoding="utf-8"), "")
        self.assertEqual(stderr.read_text(encoding="utf-8"), "")
        self.assertEqual(stdout.stat().st_mode & 0o777, 0o600)
        self.assertEqual(stderr.stat().st_mode & 0o777, 0o600)

    def test_log_cleanup_rejects_symlinks(self):
        log_directory = self.root / "data/logs"
        log_directory.mkdir(parents=True)
        target = self.root / "outside.log"
        target.write_text("keep me\n", encoding="utf-8")
        (log_directory / "sing-box.log").symlink_to(target)

        with self.assertRaisesRegex(VpnHubError, "symlinked service log"):
            clear_native_service_logs(self.settings)

        self.assertEqual(target.read_text(encoding="utf-8"), "keep me\n")

    def test_native_service_logs_are_bounded_and_report_the_latest_error(self):
        log_directory = self.root / "data/logs"
        log_directory.mkdir(parents=True)
        (log_directory / "sing-box.log").write_text(
            "started\nready\n", encoding="utf-8"
        )
        (log_directory / "sing-box.error.log").write_text(
            "old error\n\x1b[31mFATAL\x1b[0m newest failure\n",
            encoding="utf-8",
        )

        logs = native_service_logs(self.settings, tail=1)

        self.assertEqual(logs.stdout, "ready")
        self.assertEqual(logs.stderr, "FATAL newest failure")
        self.assertEqual(logs.last_error, "FATAL newest failure")

    def test_native_service_logs_reject_an_unbounded_tail(self):
        with self.assertRaisesRegex(VpnHubError, "between 1 and 2000"):
            native_service_logs(self.settings, tail=2001)

    def test_macos_requires_the_managed_binary(self):
        self.settings.sing_box_version = "9.9.9"
        manager = MacOSLaunchAgent(
            self.settings,
            runner=RecordingRunner(),
            home=self.home,
            uid=501,
        )
        with self.assertRaisesRegex(VpnHubError, "install-sing-box"):
            manager.restart()

    def test_macos_missing_launch_agent_is_reported_as_actionable(self):
        manager = MacOSLaunchAgent(
            self.settings,
            runner=RecordingRunner(),
            home=self.home,
            uid=501,
        )

        inspection = manager.inspect()

        self.assertEqual(inspection.status, "missing")
        self.assertIn("not configured", inspection.message)
        self.assertEqual(inspection.details["name"], MACOS_SERVICE_LABEL)

    def test_macos_failed_launch_agent_is_reported_separately(self):
        runner = RecordingRunner()
        manager = MacOSLaunchAgent(
            self.settings,
            runner=runner,
            home=self.home,
            uid=501,
        )
        manager.restart()
        runner.launch_output = "state = exited\nlast exit code = 1\n"

        inspection = manager.inspect()

        self.assertEqual(inspection.status, "failed")
        self.assertIn("exited with code 1", inspection.message)

    def test_macos_loaded_but_inactive_launch_agent_is_stopped(self):
        runner = RecordingRunner()
        manager = MacOSLaunchAgent(
            self.settings,
            runner=runner,
            home=self.home,
            uid=501,
        )
        manager.restart()
        runner.launch_output = "state = not running\nlast exit code = 0\n"

        inspection = manager.inspect()

        self.assertEqual(inspection.status, "stopped")
        self.assertIn("not running", inspection.message)

    def test_factory_uses_platform_specific_backend(self):
        runner = RecordingRunner()
        self.assertIsInstance(
            native_service_manager(self.settings, system="Darwin", runner=runner),
            MacOSLaunchAgent,
        )
        self.assertIsInstance(
            native_service_manager(self.settings, system="Linux", runner=runner),
            LinuxSystemdService,
        )
        self.assertIsInstance(
            native_service_manager(self.settings, system="Windows", runner=runner),
            WindowsService,
        )

    def test_linux_and_windows_report_unprovisioned_services(self):
        def missing(arguments):
            return subprocess.CompletedProcess(arguments, 1, "", "missing")

        with self.assertRaisesRegex(VpnHubError, LINUX_SERVICE_NAME):
            LinuxSystemdService(self.settings, runner=missing).restart()
        with self.assertRaisesRegex(VpnHubError, WINDOWS_SERVICE_NAME):
            WindowsService(self.settings, runner=missing).restart()


if __name__ == "__main__":
    unittest.main()
