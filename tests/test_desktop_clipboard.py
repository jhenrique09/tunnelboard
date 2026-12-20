# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.desktop_clipboard import read_desktop_clipboard, write_desktop_clipboard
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


class DesktopClipboardWriteTestCase(unittest.TestCase):
    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Darwin")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_text_is_copied_through_stdin_only(self, run, _system):
        self.assertTrue(write_desktop_clipboard("example-archive-key"))
        run.assert_called_once_with(
            ["/usr/bin/pbcopy"], input="example-archive-key",
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, encoding="utf-8",
            check=True, timeout=3,
        )

    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Darwin")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_invalid_or_oversized_text_is_refused_before_copying(self, run, _system):
        for value in ("", "x" * 65537, None, b"bytes"):
            with self.subTest(value=type(value).__name__):
                with self.assertRaisesRegex(TunnelBoardError, "^clipboard text is invalid$"):
                    write_desktop_clipboard(value)
        run.assert_not_called()

    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Darwin")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_native_failures_do_not_expose_the_text(self, run, _system):
        for error in (
            subprocess.CalledProcessError(1, ["pbcopy"], output="private clipboard text"),
            subprocess.TimeoutExpired(["pbcopy"], 3, output="private clipboard text"),
            OSError("private clipboard text"),
        ):
            with self.subTest(error=type(error).__name__):
                run.side_effect = error
                with self.assertRaisesRegex(
                    TunnelBoardError, "^clipboard text could not be copied$"
                ):
                    write_desktop_clipboard("private clipboard text")

    @patch("tunnelboard.desktop_clipboard.platform.system", return_value="Linux")
    @patch("tunnelboard.desktop_clipboard.subprocess.run")
    def test_other_platforms_defer_to_the_browser(self, run, _system):
        self.assertFalse(write_desktop_clipboard("example-archive-key"))
        run.assert_not_called()
