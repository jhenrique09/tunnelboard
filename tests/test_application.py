import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vpnhub.api import create_app
from vpnhub.application import VpnHubApplication
from vpnhub.application_models import CreateVpnInput, UpdateVpnInput, UploadedFile
from vpnhub.operations import OperationExecutor, OperationStore
from vpnhub.prerequisites import CheckResult, PrerequisiteReport
from vpnhub.preferences import ApplicationPreferences


def empty_configuration():
    return {
        "sing_box": {
            "version": "1.13.14",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
        },
        "container_runtime": "auto",
        "clients": [],
    }


class VpnHubApplicationTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.config = self.root / "clients.json"
        self.config.write_text(json.dumps(empty_configuration()), encoding="utf-8")
        self.executor = OperationExecutor(
            OperationStore(self.root / "data/vpnhub.sqlite3"), max_workers=1
        )

    def tearDown(self):
        self.executor.shutdown()
        self.temporary.cleanup()

    def test_transport_inputs_have_secret_free_representations(self):
        profile = UploadedFile("alpha.ovpn", b"private profile")
        created = CreateVpnInput(
            "alpha", "private-user", "private-password", profile=profile
        )
        updated = UpdateVpnInput(
            "alpha",
            "password",
            {},
            credentials="replace",
            username="private-user",
            password="private-password",
            profile=profile,
        )

        rendered = repr(profile) + repr(created) + repr(updated)
        self.assertNotIn("private-user", rendered)
        self.assertNotIn("private-password", rendered)
        self.assertNotIn("private profile", rendered)

    def test_facade_owns_transport_neutral_system_and_prerequisite_operations(self):
        calls = []

        def checker(config_path, **options):
            calls.append((config_path, options))
            return PrerequisiteReport(
                "Darwin",
                "arm64",
                (CheckResult("platform", "ready", True, "Supported"),),
            )

        application = VpnHubApplication(
            self.config,
            operation_executor=self.executor,
            prerequisite_checker=checker,
        )

        self.assertEqual(
            application.system_info(transport="pywebview")["transport"],
            "pywebview",
        )
        self.assertEqual(
            application.system_info(transport="pywebview")["application_version"],
            "0.1.0",
        )
        self.assertTrue(application.prerequisites()["ready"])
        self.assertEqual(calls, [(self.config, {})])

    def test_facade_exposes_transport_neutral_application_preferences(self):
        class Preferences:
            def __init__(self):
                self.value = ApplicationPreferences()

            def read(self):
                return self.value

            def update(self, *, show_in_tray, start_at_login):
                self.value = ApplicationPreferences(show_in_tray, start_at_login)
                return self.value

        preferences = Preferences()
        preference_updates = []
        application = VpnHubApplication(
            self.config,
            operation_executor=self.executor,
            preference_service=preferences,
            preference_sink=preference_updates.append,
        )

        self.assertEqual(
            application.application_preferences(),
            {"show_in_tray": True, "start_at_login": False},
        )
        self.assertEqual(
            application.update_application_preferences(
                show_in_tray=False,
                start_at_login=True,
            ),
            {"show_in_tray": False, "start_at_login": True},
        )
        self.assertEqual(
            preference_updates,
            [{"show_in_tray": False, "start_at_login": True}],
        )

    def test_fastapi_adapter_keeps_the_injected_facade(self):
        application = VpnHubApplication(
            self.config,
            operation_executor=self.executor,
        )

        api = create_app(application=application, static_directory=None)

        self.assertIs(api.state.application, application)

    def test_importing_the_facade_does_not_import_http_frameworks(self):
        command = [
            sys.executable,
            "-c",
            (
                "import sys; import vpnhub.application; "
                "assert 'fastapi' not in sys.modules; "
                "assert 'uvicorn' not in sys.modules"
            ),
        ]

        result = subprocess.run(command, cwd=self.root.parent, check=False)

        self.assertEqual(result.returncode, 0)
