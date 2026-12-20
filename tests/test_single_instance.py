# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.single_instance import SingleInstance, WindowsFileLock


class SingleInstanceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_second_instance_signals_activation_without_a_socket(self):
        primary = SingleInstance(self.root, poll_interval=0.01)
        secondary = SingleInstance(self.root, poll_interval=0.01)
        activated = threading.Event()
        self.assertTrue(primary.acquire())
        primary.watch(activated.set)
        try:
            self.assertFalse(secondary.acquire())
            secondary.activate_existing()
            self.assertTrue(activated.wait(1))
            self.assertFalse((self.root / "activate.request").exists())
        finally:
            primary.close()

        third = SingleInstance(self.root)
        self.assertTrue(third.acquire())
        third.close()

    def test_liveness_never_signals_a_process(self):
        # os.kill(pid, 0) sends CTRL_C_EVENT or terminates a process on Windows.
        (self.root / "desktop.lock").write_text(
            json.dumps({"pid": os.getpid(), "instance": "stale"}), encoding="utf-8"
        )
        instance = SingleInstance(self.root)

        with patch("os.kill", side_effect=AssertionError("os.kill must not be used")):
            self.assertTrue(instance.acquire())
        instance.close()

    def test_a_lock_file_naming_a_live_reused_pid_does_not_block_startup(self):
        (self.root / "desktop.lock").write_text(
            json.dumps({"pid": os.getppid(), "instance": "previous-boot"}),
            encoding="utf-8",
        )
        instance = SingleInstance(self.root)

        self.assertTrue(instance.acquire())
        instance.close()

    def test_a_leftover_activation_request_is_discarded_on_acquire(self):
        (self.root / "activate.request").write_text("1\n", encoding="utf-8")
        instance = SingleInstance(self.root, poll_interval=0.01)
        activated = threading.Event()

        self.assertTrue(instance.acquire())
        instance.watch(activated.set)
        try:
            self.assertFalse(activated.wait(0.1))
        finally:
            instance.close()

    def test_the_lock_is_released_when_its_process_dies(self):
        script = textwrap.dedent(
            f"""
            import os, sys
            sys.path.insert(0, {str(Path(__file__).resolve().parent.parent)!r})
            from pathlib import Path
            from tunnelboard.single_instance import SingleInstance
            instance = SingleInstance(Path({str(self.root)!r}))
            print(instance.acquire(), flush=True)
            os._exit(0)
            """
        )
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.stdout.strip(), "True")

        instance = SingleInstance(self.root)
        self.assertTrue(instance.acquire())
        instance.close()

    def test_a_symlinked_lock_is_refused(self):
        target = self.root / "elsewhere"
        target.write_text("", encoding="utf-8")
        (self.root / "desktop.lock").symlink_to(target)

        from tunnelboard.errors import TunnelBoardError

        with self.assertRaisesRegex(TunnelBoardError, "symlink"):
            SingleInstance(self.root).acquire()


class FakeMsvcrt:
    LK_NBLCK = 2
    LK_UNLCK = 0

    def __init__(self):
        self.held: set[str] = set()
        self.calls = []

    def locking(self, descriptor, mode, size):
        self.calls.append((mode, size))
        path = os.readlink(f"/dev/fd/{descriptor}") if sys.platform == "linux" else str(
            os.fstat(descriptor).st_ino
        )
        if mode == self.LK_NBLCK:
            if path in self.held:
                raise OSError(36, "Resource deadlock avoided")
            self.held.add(path)
        elif mode == self.LK_UNLCK:
            self.held.discard(path)


class WindowsFileLockTestCase(unittest.TestCase):
    def test_windows_lock_uses_a_non_blocking_byte_range_lock(self):
        msvcrt = FakeMsvcrt()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = SingleInstance(root, file_lock=WindowsFileLock(msvcrt))
            second = SingleInstance(root, file_lock=WindowsFileLock(msvcrt))

            self.assertTrue(first.acquire())
            self.assertFalse(second.acquire())
            first.close()
            self.assertTrue(second.acquire())
            second.close()

        self.assertIn((FakeMsvcrt.LK_NBLCK, 1), msvcrt.calls)
        self.assertIn((FakeMsvcrt.LK_UNLCK, 1), msvcrt.calls)


if __name__ == "__main__":
    unittest.main()
