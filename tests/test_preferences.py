# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import tempfile
import unittest
from pathlib import Path

from tunnelboard.errors import TunnelBoardError
from tunnelboard.preferences import PreferenceService


class FakeAutostart:
    def __init__(self, enabled: bool = False) -> None:
        self.value = enabled
        self.calls: list[str] = []

    def enabled(self) -> bool:
        return self.value

    def enable(self) -> None:
        self.calls.append("enable")
        self.value = True

    def reconcile(self) -> bool:
        self.calls.append("reconcile")
        changed = not self.value
        self.value = True
        return changed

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
            {"show_in_tray": True, "start_at_login": False, "locale": "system", "unavailable_page": True},
        )

    def test_update_persists_app_owned_value_and_delegates_login_start(self):
        result = self.service.update(show_in_tray=False, start_at_login=True)

        self.assertEqual(
            result.to_dict(),
            {"show_in_tray": False, "start_at_login": True, "locale": "system", "unavailable_page": True},
        )
        self.assertEqual(self.autostart.calls, ["enable"])
        self.assertEqual(
            json.loads(self.path.read_text(encoding="utf-8")),
            {"show_in_tray": False, "start_at_login": True, "locale": "system", "unavailable_page": True},
        )
        if os.name != "nt":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

        disabled = self.service.update(show_in_tray=True, start_at_login=False)
        self.assertEqual(
            disabled.to_dict(),
            {"show_in_tray": True, "start_at_login": False, "locale": "system", "unavailable_page": True},
        )
        self.assertEqual(self.autostart.calls, ["enable", "disable"])

    def test_startup_recreates_an_enabled_but_missing_autostart_entry(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(
            '{"show_in_tray": true, "start_at_login": true}',
            encoding="utf-8",
        )

        self.assertTrue(self.service.reconcile_autostart())

        self.assertEqual(self.autostart.calls, ["reconcile"])
        self.assertTrue(self.autostart.enabled())

    def test_startup_migrates_the_legacy_preference_document(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text('{"show_in_tray": false}', encoding="utf-8")
        self.autostart.value = True

        self.assertFalse(self.service.reconcile_autostart())

        self.assertEqual(self.autostart.calls, ["reconcile"])
        self.assertEqual(
            json.loads(self.path.read_text(encoding="utf-8")),
            {"show_in_tray": False, "start_at_login": True, "locale": "system", "unavailable_page": True},
        )

    def test_locale_allowlist_is_persisted_and_applies_immediately(self):
        updated = self.service.update(
            show_in_tray=True,
            start_at_login=False,
            locale="pt-BR",
        )

        self.assertEqual(updated.locale, "pt-BR")
        self.assertEqual(self.service.read().locale, "pt-BR")
        with self.assertRaisesRegex(TunnelBoardError, "locale is invalid"):
            self.service.update(
                show_in_tray=True,
                start_at_login=False,
                locale="pt_BR",
            )

    def test_startup_does_not_create_a_disabled_autostart_entry(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(
            '{"show_in_tray": true, "start_at_login": false}',
            encoding="utf-8",
        )

        self.assertFalse(self.service.reconcile_autostart())
        self.assertEqual(self.autostart.calls, [])

    def test_invalid_or_linked_preference_documents_are_refused(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(TunnelBoardError, "preferences are invalid"):
            self.service.read()

        self.path.unlink()
        target = self.path.parent / "elsewhere.json"
        target.write_text('{"show_in_tray": true}', encoding="utf-8")
        self.path.symlink_to(target)
        with self.assertRaisesRegex(TunnelBoardError, "path is invalid"):
            self.service.read()


if __name__ == "__main__":
    unittest.main()


class UnavailablePagePreferenceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "data/preferences.json"
        self.service = PreferenceService(self.path, FakeAutostart())

    def tearDown(self):
        self.temporary.cleanup()

    def test_the_page_is_on_by_default_and_survives_other_updates(self):
        self.assertTrue(self.service.read().unavailable_page)
        self.service.update(show_in_tray=True, start_at_login=False, unavailable_page=False)
        self.assertFalse(self.service.read().unavailable_page)
        # An update that does not mention the page keeps the operator's choice.
        self.service.update(show_in_tray=False, start_at_login=False, locale="pt-BR")
        self.assertFalse(self.service.read().unavailable_page)
        self.assertEqual(
            json.loads(self.path.read_text(encoding="utf-8"))["unavailable_page"], False
        )

    def test_a_document_written_before_the_page_reads_as_enabled(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(
            '{"show_in_tray": true, "start_at_login": false, "locale": "en"}',
            encoding="utf-8",
        )
        self.assertTrue(self.service.read().unavailable_page)

    def test_a_document_without_the_page_is_not_rewritten_to_add_it(self):
        # An older release refused keys it did not know, so adding one eagerly
        # broke it after a downgrade.
        self.path.parent.mkdir(parents=True)
        original = '{"show_in_tray": true, "start_at_login": false, "locale": "en"}'
        self.path.write_text(original, encoding="utf-8")
        self.service.reconcile_autostart()
        self.assertEqual(self.path.read_text(encoding="utf-8"), original)

    def test_keys_and_languages_from_a_newer_release_are_tolerated_and_kept(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(
            json.dumps(
                {
                    "show_in_tray": True,
                    "start_at_login": False,
                    "locale": "xx-NEW",
                    "unavailable_page": False,
                    "future_option": {"nested": 1},
                }
            ),
            encoding="utf-8",
        )
        preferences = self.service.read()
        self.assertEqual(preferences.locale, "system")
        self.assertFalse(preferences.unavailable_page)
        self.service.update(show_in_tray=False, start_at_login=False, locale="en")
        document = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(document["future_option"], {"nested": 1})
        self.assertEqual(document["locale"], "en")

    def test_an_invalid_page_value_is_rejected(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(
            '{"show_in_tray": true, "start_at_login": false, "locale": "en", "unavailable_page": "yes"}',
            encoding="utf-8",
        )
        with self.assertRaises(TunnelBoardError):
            self.service.read()
        with self.assertRaises(TunnelBoardError):
            PreferenceService(Path(self.temporary.name) / "other.json", FakeAutostart()).update(
                show_in_tray=True, start_at_login=False, unavailable_page="yes"
            )
