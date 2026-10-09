# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.single_instance import SingleInstance


class SingleInstanceTestCase(unittest.TestCase):
    def test_second_instance_signals_activation_without_a_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            primary = SingleInstance(root, poll_interval=0.01)
            secondary = SingleInstance(root, poll_interval=0.01)
            activated = threading.Event()
            self.assertTrue(primary.acquire())
            primary.watch(activated.set)
            try:
                self.assertFalse(secondary.acquire())
                secondary.activate_existing()
                self.assertTrue(activated.wait(1))
                self.assertFalse((root / "activate.request").exists())
            finally:
                primary.close()

            self.assertFalse((root / "desktop.lock").exists())

    def test_stale_lock_is_recovered(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.mkdir(exist_ok=True)
            (root / "desktop.lock").write_text(
                json.dumps({"pid": 99999999, "instance": "stale"}),
                encoding="utf-8",
            )
            instance = SingleInstance(root)

            with patch("os.kill", side_effect=ProcessLookupError):
                self.assertTrue(instance.acquire())
            instance.close()

    def test_reused_macos_pid_is_recovered(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = root / "desktop.lock"
            lock.write_text(json.dumps({"pid": 1234, "instance": "stale"}))
            os.utime(lock, (1577836800, 1577836800))
            instance = SingleInstance(root)

            with (
                patch("tunnelboard.single_instance.platform.system", return_value="Darwin"),
                patch("os.kill"),
                patch(
                    "tunnelboard.single_instance.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, stdout="Fri Jan  1 00:00:00 2021\n"
                    ),
                ),
            ):
                self.assertTrue(instance.acquire())
            instance.close()

    def test_macos_process_started_before_lock_remains_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = root / "desktop.lock"
            lock.write_text(json.dumps({"pid": 1234, "instance": "active"}))
            os.utime(lock, (1609459200, 1609459200))
            instance = SingleInstance(root)

            with (
                patch("tunnelboard.single_instance.platform.system", return_value="Darwin"),
                patch("os.kill"),
                patch(
                    "tunnelboard.single_instance.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, stdout="Wed Jan  1 00:00:00 2020\n"
                    ),
                ),
            ):
                self.assertFalse(instance.acquire())
            self.assertTrue(lock.exists())

    def test_only_the_owner_removes_the_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            instance = SingleInstance(root)
            self.assertTrue(instance.acquire())
            (root / "desktop.lock").write_text(
                json.dumps({"pid": 1, "instance": "replacement"}),
                encoding="utf-8",
            )

            instance.close()

            self.assertTrue((root / "desktop.lock").exists())
