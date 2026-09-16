# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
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
