# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.errors import TunnelBoardError
from tunnelboard.services import (
    DARWIN_SERVICE_NAME,
    LINUX_SERVICE_NAME,
    WINDOWS_SERVICE_NAME,
    RoutingServiceManager,
    native_service_logs,
    native_service_manager,
)


class FakeServiceClient:
    def __init__(self, *, version="23", status=None, answering=True):
        self.version = version
        self.answering = answering
        self.reported_status = status or {
            "installation_state": "ready",
            "daemon_state": "ready",
            "routing_state": "active",
            "sing_box_state": "running",
            "resolver_state": "ready",
            "config_sha256": "abc",
            "tun_ready": True,
            "controller_ready": True,
            "endpoint_ready": True,
        }
        self.applied = []
        self.stopped = False

    def ping(self):
        if not self.answering:
            raise TunnelBoardError("the routing service is unavailable")
        return {
            "service_protocol_version": 1,
            "service_version": self.version,
            "platform": "darwin",
        }

    def installed_version(self):
        return self.version if self.answering else None

    def available(self):
        return self.answering and self.version == "23"

    def status(self):
        return self.reported_status

    def apply(self, document):
        self.applied.append(document)
        return self.reported_status

    def stop(self):
        self.stopped = True
        return self.reported_status

    def logs(self, tail):
        return {
            "tail": tail,
            "output": "INFO ready\n\x1b[31mERROR newest failure\x1b[0m",
            "last_error": "ERROR newest failure",
        }


class NativeServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        source = self.root / "clients.json"
        source.write_text("{}", encoding="utf-8")
        config = self.root / "data/runtime/sing-box/config.json"
        config.parent.mkdir(parents=True)
        config.write_text('{"log": {}}', encoding="utf-8")
        self.settings = SimpleNamespace(
            source=source,
            sing_box_version="1.14.10",
            install_path=config,
        )
        self.paths = ApplicationPaths(
            RuntimeEnvironment.CHECKOUT, self.root, self.root
        )
        catalogue = self.paths.routing_service_catalogue
        catalogue.parent.mkdir(parents=True)
        catalogue.write_text(
            json.dumps({"routing_service": {"version": "23"}}), encoding="utf-8"
        )

    def tearDown(self):
        self.temporary.cleanup()

    def manager(self, client, **arguments):
        return RoutingServiceManager(
            self.settings,
            system="Darwin",
            client=client,
            paths=self.paths,
            **arguments,
        )

    def test_service_logs_use_the_same_bounded_protocol_on_every_platform(self):
        logs = native_service_logs(
            self.settings, tail=2, client=FakeServiceClient(), paths=self.paths
        )
        self.assertEqual(logs.output, "INFO ready\nERROR newest failure")
        self.assertEqual(logs.last_error, "ERROR newest failure")
        with self.assertRaisesRegex(TunnelBoardError, "between 1 and 2000"):
            native_service_logs(self.settings, tail=2001, client=FakeServiceClient())

    def test_factory_uses_one_manager_with_platform_identity(self):
        expected = {
            "Darwin": ("macos-launchd", DARWIN_SERVICE_NAME),
            "Linux": ("linux-systemd", LINUX_SERVICE_NAME),
            "Windows": ("windows-scm", WINDOWS_SERVICE_NAME),
        }
        for system, identity in expected.items():
            manager = native_service_manager(
                self.settings, system=system, paths=self.paths
            )
            self.assertIsInstance(manager, RoutingServiceManager)
            self.assertEqual(
                (manager._details()["kind"], manager._details()["name"]),
                identity,
            )

    def test_apply_never_performs_implicit_installation(self):
        installer_calls = []
        manager = self.manager(
            FakeServiceClient(answering=False),
            installer=lambda *args, **kwargs: installer_calls.append((args, kwargs)),
        )

        with self.assertRaisesRegex(TunnelBoardError, "installed or updated explicitly"):
            manager.restart()

        self.assertEqual(installer_calls, [])

    def test_installed_configuration_is_sent_as_a_document(self):
        client = FakeServiceClient()
        manager = self.manager(client)

        manager.restart()

        self.assertEqual(client.applied, [{"log": {}}])
        self.assertEqual(manager.inspect().status, "ready")

    def test_daemon_ready_and_routing_inactive_are_separate(self):
        client = FakeServiceClient(
            status={
                "installation_state": "ready",
                "daemon_state": "ready",
                "routing_state": "inactive",
                "sing_box_state": "stopped",
                "resolver_state": "inactive",
                "tun_ready": False,
                "controller_ready": False,
                "endpoint_ready": False,
            }
        )

        inspection = self.manager(client).inspect()

        self.assertEqual(inspection.status, "stopped")
        self.assertEqual(inspection.details["daemon_state"], "ready")
        self.assertEqual(inspection.details["routing_state"], "inactive")

    def test_windows_nrpt_policy_failure_has_specific_remediation(self):
        client = FakeServiceClient(
            status={
                "installation_state": "ready",
                "daemon_state": "ready",
                "routing_state": "inactive",
                "sing_box_state": "stopped",
                "resolver_state": "inactive",
                "resolver_policy_state": "blocked",
                "tun_ready": False,
                "controller_ready": False,
                "endpoint_ready": False,
                "last_exit_category": "resolver_policy",
            }
        )
        manager = RoutingServiceManager(
            self.settings,
            system="Windows",
            client=client,
            paths=self.paths,
        )

        inspection = manager.inspect()

        self.assertEqual(inspection.status, "failed")
        self.assertIn("DNS policy", inspection.message)
        self.assertIn("NRPT", inspection.remediation)

    def test_previous_service_version_requests_an_update(self):
        inspection = self.manager(FakeServiceClient(version="18")).inspect()

        self.assertEqual(inspection.status, "outdated")
        self.assertEqual(inspection.details["service_version"], "18")
        self.assertEqual(inspection.details["expected_service_version"], "23")
        self.assertIn("Update", inspection.remediation)

    def test_explicit_install_replaces_the_client(self):
        installed = FakeServiceClient()
        calls = []

        def installer(settings, **arguments):
            calls.append((settings, arguments))
            return installed

        manager = self.manager(FakeServiceClient(answering=False), installer=installer)
        manager.install()

        self.assertIs(manager.client, installed)
        self.assertEqual(calls[0][0], self.settings)
        self.assertEqual(calls[0][1]["system"], "Darwin")


if __name__ == "__main__":
    unittest.main()
