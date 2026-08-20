import json
import os
import tempfile
import unittest
from pathlib import Path

from vpnhub.errors import VpnHubError
from vpnhub.preferences import PreferenceService


class FakeAutostart:
    def __init__(self, enabled: bool = False) -> None:
        self.value = enabled
        self.calls: list[str] = []

    def enabled(self) -> bool:
        return self.value

    def enable(self) -> None:
        self.calls.append("enable")
        self.value = True

    def disable(self) -> None:
        self.calls.append("disable")
        self.value = False


class PreferenceServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "data/preferences.json"
        self.autostart = FakeAutostart()
        self.service = PreferenceService(self.path, self.autostart)

    def tearDown(self):
        self.temporary.cleanup()

    def test_defaults_to_tray_enabled_and_login_start_disabled(self):
        self.assertEqual(
            self.service.read().to_dict(),
            {"show_in_tray": True, "start_at_login": False},
        )

    def test_update_persists_app_owned_value_and_delegates_login_start(self):
        result = self.service.update(show_in_tray=False, start_at_login=True)

        self.assertEqual(
            result.to_dict(),
            {"show_in_tray": False, "start_at_login": True},
        )
        self.assertEqual(self.autostart.calls, ["enable"])
        self.assertEqual(
            json.loads(self.path.read_text(encoding="utf-8")),
            {"show_in_tray": False},
        )
        if os.name != "nt":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

        disabled = self.service.update(show_in_tray=True, start_at_login=False)
        self.assertEqual(
            disabled.to_dict(),
            {"show_in_tray": True, "start_at_login": False},
        )
        self.assertEqual(self.autostart.calls, ["enable", "disable"])

    def test_invalid_or_linked_preference_documents_are_refused(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(VpnHubError, "preferences are invalid"):
            self.service.read()

        self.path.unlink()
        target = self.path.parent / "elsewhere.json"
        target.write_text('{"show_in_tray": true}', encoding="utf-8")
        self.path.symlink_to(target)
        with self.assertRaisesRegex(VpnHubError, "path is invalid"):
            self.service.read()


if __name__ == "__main__":
    unittest.main()
