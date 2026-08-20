import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.errors import TunnelBoardError
from tunnelboard.services import (
    HELPER_VERSION,
    LINUX_SERVICE_NAME,
    WINDOWS_SERVICE_NAME,
    LinuxSystemdService,
    MacOSPrivilegedService,
    WindowsService,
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


class FakeHelperClient:
    def __init__(self, *, available=True, status=None, reported_version=None):
        self.is_available = available
        self.reported_version = reported_version
        self.reported_status = status or {
            "helper_version": "1",
            "running": True,
            "enabled": True,
            "last_exit_code": None,
        }
        self.applied = []
        self.stopped = False

    def installed_version(self):
        return self.reported_version

    def available(self):
        return self.is_available

    def status(self):
        return self.reported_status

    def apply(self, config):
        self.applied.append(config)
        return self.reported_status

    def stop(self):
        self.stopped = True


class NativeServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"
        source = self.root / "clients.json"
        source.write_text("{}", encoding="utf-8")
        binary = self.root / "data/runtime/sing-box/1.13.14/sing-box"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"binary")
        binary.chmod(0o755)
        config = self.root / "data/runtime/sing-box/config.json"
        config.write_text("{}", encoding="utf-8")
        self.settings = SimpleNamespace(
            source=source,
            sing_box_version="1.13.14",
            install_path=config,
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_native_service_logs_are_bounded_and_report_the_latest_error(self):
        # Pin the platform: on macOS a helper running on the developer machine
        # would answer with the real service log instead of this fixture.
        self.enterContext(patch("tunnelboard.services.platform.system", return_value="Linux"))
        log_directory = self.root / "data/logs"
        log_directory.mkdir(parents=True)
        (log_directory / "sing-box.log").write_text(
            "old error\nready\n\x1b[31mFATAL\x1b[0m newest failure\n",
            encoding="utf-8",
        )

        logs = native_service_logs(self.settings, tail=2)

        self.assertEqual(logs.output, "ready\nFATAL newest failure")
        self.assertEqual(logs.last_error, "FATAL newest failure")

    def test_native_service_logs_do_not_call_healthy_output_an_error(self):
        self.enterContext(patch("tunnelboard.services.platform.system", return_value="Linux"))
        log_directory = self.root / "data/logs"
        log_directory.mkdir(parents=True)
        (log_directory / "sing-box.log").write_text(
            "INFO sing-box started (0.01s)\n", encoding="utf-8"
        )

        logs = native_service_logs(self.settings)

        self.assertIn("sing-box started", logs.output)
        self.assertIsNone(logs.last_error)

    def test_native_service_logs_reject_an_unbounded_tail(self):
        with self.assertRaisesRegex(TunnelBoardError, "between 1 and 2000"):
            native_service_logs(self.settings, tail=2001)

    def test_native_service_logs_report_an_unavailable_installed_macos_helper(self):
        marker = self.root / "data/runtime/sing-box/privileged-helper.json"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("{}", encoding="utf-8")

        with (
            patch("tunnelboard.services.platform.system", return_value="Darwin"),
            patch("tunnelboard.services.MacOSHelperClient") as client_class,
        ):
            client_class.return_value.available.return_value = False
            logs = native_service_logs(self.settings)

        self.assertEqual(
            logs.last_error,
            "the macOS privileged routing helper is not available",
        )

    def test_factory_uses_platform_specific_backend(self):
        runner = RecordingRunner()
        self.assertIsInstance(
            native_service_manager(self.settings, system="Darwin", runner=runner),
            MacOSPrivilegedService,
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

        with self.assertRaisesRegex(TunnelBoardError, LINUX_SERVICE_NAME):
            LinuxSystemdService(self.settings, runner=missing).restart()
        with self.assertRaisesRegex(TunnelBoardError, WINDOWS_SERVICE_NAME):
            WindowsService(self.settings, runner=missing).restart()

    def test_privileged_service_applies_only_the_installed_configuration(self):
        client = FakeHelperClient()
        manager = MacOSPrivilegedService(self.settings, client=client)

        manager.restart()

        self.assertEqual(client.applied, ["{}"])
        self.assertEqual(manager.inspect().status, "ready")

    def test_an_answering_helper_of_the_wrong_version_reads_as_outdated(self):
        client = FakeHelperClient(available=False, reported_version="2")
        manager = MacOSPrivilegedService(self.settings, client=client)

        inspection = manager.inspect()

        self.assertEqual(inspection.status, "outdated")
        self.assertEqual(inspection.details["helper_version"], "2")
        self.assertEqual(
            inspection.details["expected_helper_version"], HELPER_VERSION
        )
        self.assertIn("version 2", inspection.message)
        self.assertIn("update", inspection.remediation.lower())

    def test_a_silent_helper_is_not_mistaken_for_an_outdated_one(self):
        client = FakeHelperClient(available=False, reported_version=None)
        manager = MacOSPrivilegedService(self.settings, client=client)

        self.assertEqual(manager.inspect().status, "missing")

    def test_privileged_service_reports_the_admin_helper_requirement(self):
        client = FakeHelperClient(available=False)
        manager = MacOSPrivilegedService(self.settings, client=client)

        inspection = manager.inspect()

        self.assertEqual(inspection.status, "missing")
        self.assertEqual(inspection.details["helper_required"], "true")
        self.assertIn("administrator", inspection.remediation)

    def test_privileged_service_installs_the_helper_before_first_apply(self):
        unavailable = FakeHelperClient(available=False)
        installed = FakeHelperClient()
        install_calls = []

        def installer(settings, runner):
            install_calls.append((settings, runner))
            return installed

        runner = RecordingRunner()
        manager = MacOSPrivilegedService(
            self.settings,
            runner=runner,
            client=unavailable,
            installer=installer,
        )

        manager.restart()

        self.assertEqual(install_calls, [(self.settings, runner)])
        self.assertEqual(installed.applied, ["{}"])


if __name__ == "__main__":
    unittest.main()
