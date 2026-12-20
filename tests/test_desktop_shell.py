# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import unittest

from tunnelboard.desktop_shell import DesktopShellManager
from tunnelboard.errors import TunnelBoardError


class FakeProcess:
    def __init__(self):
        self.output = [b"ready\n", b""]
        self.writes = []
        self.resizes = []
        self.closed = 0

    def read(self, _maximum):
        return self.output.pop(0)

    def write(self, content):
        self.writes.append(content)

    def resize(self, rows, columns):
        self.resizes.append((rows, columns))

    def close(self):
        self.closed += 1


class DesktopShellManagerTestCase(unittest.TestCase):
    def setUp(self):
        self.process = FakeProcess()
        self.opened = []

        def opener(client):
            self.opened.append(client)
            return self.process

        self.shells = DesktopShellManager(opener)
        self.identifier = self.shells.open("customer-a", "window-a")

    def tearDown(self):
        self.shells.close_owner("window-a")

    def test_read_write_resize_and_eof_preserve_terminal_behavior(self):
        first = self.shells.read(self.identifier, "window-a", 4096)
        self.shells.write(
            self.identifier,
            "window-a",
            base64.b64encode(b"\x03").decode("ascii"),
        )
        self.shells.resize(self.identifier, "window-a", 40, 120)
        final = self.shells.read(self.identifier, "window-a", 4096)

        self.assertEqual(base64.b64decode(first["data"]), b"ready\n")
        self.assertEqual(self.process.writes, [b"\x03"])
        self.assertEqual(self.process.resizes, [(40, 120)])
        self.assertTrue(final["eof"])
        self.assertEqual(self.process.closed, 1)

    def test_session_is_owned_by_one_window(self):
        with self.assertRaisesRegex(TunnelBoardError, "unavailable to this window"):
            self.shells.read(self.identifier, "window-b")

    def test_input_and_dimensions_are_bounded(self):
        with self.assertRaisesRegex(TunnelBoardError, "outside the allowed range"):
            self.shells.read(self.identifier, "window-a", 0)
        with self.assertRaisesRegex(TunnelBoardError, "outside the allowed range"):
            self.shells.resize(self.identifier, "window-a", 1, 1)
        with self.assertRaisesRegex(TunnelBoardError, "valid base64"):
            self.shells.write(self.identifier, "window-a", "not base64!")

    def test_closing_an_owner_releases_every_process(self):
        self.shells.close_owner("window-a")

        self.assertEqual(self.process.closed, 1)
        with self.assertRaisesRegex(TunnelBoardError, "unavailable to this window"):
            self.shells.read(self.identifier, "window-a")


class ShellSessionLimitTestCase(unittest.TestCase):
    def test_concurrent_opens_cannot_exceed_the_session_limit(self):
        import threading

        from tunnelboard.desktop_shell import MAX_SHELL_SESSIONS

        gate = threading.Barrier(MAX_SHELL_SESSIONS + 2, timeout=2)

        def opener(_client):
            try:
                gate.wait()
            except threading.BrokenBarrierError:
                pass
            return FakeProcess()

        shells = DesktopShellManager(opener)
        results = []

        def open_one():
            try:
                results.append(shells.open("customer-a", "window-a"))
            except TunnelBoardError:
                results.append(None)

        threads = [threading.Thread(target=open_one) for _ in range(MAX_SHELL_SESSIONS + 2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)

        self.assertEqual(len([item for item in results if item]), MAX_SHELL_SESSIONS)
