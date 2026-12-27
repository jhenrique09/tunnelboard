# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from unittest.mock import MagicMock, Mock

from tunnelboard.linux_appearance import LinuxAppearance


class LinuxAppearanceTestCase(unittest.TestCase):
    def setUp(self):
        self.bus = MagicMock()
        self.appearance = LinuxAppearance(lambda: (MagicMock(), MagicMock(), self.bus))

    def answer(self, value):
        self.bus.call_sync.return_value.unpack.return_value = (value,)

    def signal(self, key, value):
        parameters = Mock(unpack=Mock(return_value=("org.freedesktop.appearance", key, value)))
        handler = self.bus.signal_subscribe.call_args.args[-1]
        handler(self.bus, "", "", "", "", parameters)

    def test_the_portal_preference_is_read_once(self):
        for value, expected in ((1, True), (2, False), (0, None), (9, None)):
            with self.subTest(value=value):
                self.setUp()
                self.answer(value)
                self.assertIs(self.appearance.prefers_dark(), expected)
                self.assertIs(self.appearance.prefers_dark(), expected)
                self.bus.call_sync.assert_called_once()

    def test_a_missing_portal_states_no_preference_and_is_not_asked_again(self):
        self.bus.call_sync.side_effect = RuntimeError("no such service")
        self.assertIsNone(self.appearance.prefers_dark())
        self.assertIsNone(self.appearance.prefers_dark())
        self.bus.call_sync.assert_called_once()
        unavailable = LinuxAppearance(Mock(side_effect=ImportError("gi")))
        unavailable.watch(Mock())
        self.assertIsNone(unavailable.prefers_dark())

    def test_a_change_of_theme_is_reported_once(self):
        self.answer(2)
        self.assertFalse(self.appearance.prefers_dark())
        changed = Mock()
        self.appearance.watch(changed)
        self.appearance.watch(changed)
        self.bus.signal_subscribe.assert_called_once()
        self.signal("accent-color", (0.1, 0.2, 0.3))
        self.signal("color-scheme", 2)
        changed.assert_not_called()
        self.signal("color-scheme", 1)
        changed.assert_called_once_with()
        self.assertTrue(self.appearance.prefers_dark())


if __name__ == "__main__":
    unittest.main()
