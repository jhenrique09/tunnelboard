# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.desktop_clipboard import read_desktop_clipboard
from tunnelboard.errors import TunnelBoardError


class DesktopClipboardTestCase(unittest.TestCase):
    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Darwin")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_native_text_is_returned_without_logging_or_shell_interpolation(self, run, _system):
        run.return_value = SimpleNamespace(stdout="example-archive-key\n")
        self.assertEqual(read_desktop_clipboard(), "example-archive-key\n")
        run.assert_called_once_with(
            ["/usr/bin/pbpaste", "-Prefer", "txt"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8",
            check=True, timeout=3,
        )

    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Darwin")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_native_failures_do_not_expose_clipboard_output(self, run, _system):
        for error in (
            subprocess.CalledProcessError(1, ["pbpaste"], output="private clipboard text"),
            subprocess.TimeoutExpired(["pbpaste"], 3, output="private clipboard text"),
            OSError("private clipboard text"),
        ):
            with self.subTest(error=type(error).__name__):
                run.side_effect = error
                with self.assertRaisesRegex(TunnelBoardError, "^clipboard text is unavailable$"):
                    read_desktop_clipboard()

    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Darwin")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_oversized_text_is_rejected(self, run, _system):
        run.return_value = SimpleNamespace(stdout="x" * 65537)
        with self.assertRaisesRegex(TunnelBoardError, "clipboard text is too large"):
            read_desktop_clipboard()

    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Linux")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_other_platforms_defer_to_the_browser(self, run, _system):
        self.assertIsNone(read_desktop_clipboard())
        run.assert_not_called()
