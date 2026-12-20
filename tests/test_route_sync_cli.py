# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""`tunnelboard.py routes` uses the same revision-aware route sync service."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

try:
    from tests.route_sync_support import client, configuration, routes_document, stored_routes
except ImportError:  # discovered with tests/ as the top-level directory
    from route_sync_support import client, configuration, routes_document, stored_routes  # type: ignore[no-redef]

from tunnelboard.core import main
from tunnelboard.route_sync import OfferSnapshot, RouteSyncStore, validate_routes_document
from tunnelboard.routing_history import RoutingHistoryStore


class RoutesCliTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.path = self.root / "clients.json"
        self.manual = {"type": "network", "value": "10.3.0.0/16"}
        self.path.write_text(
            json.dumps(
                configuration(
                    [
                        client(
                            "customer-a",
                            1,
                            [self.manual, {"type": "network", "value": "10.2.0.0/16", "origin": "vpn"}],
                        )
                    ]
                )
            ),
            encoding="utf-8",
        )
        database = self.root / "data/tunnelboard.sqlite3"
        offer = validate_routes_document(routes_document(["10.3.0.0/16", "10.4.0.0/16"]))
        store = RouteSyncStore(database)
        store.update("customer-a", lambda record: setattr(record, "offer", offer.to_storage()))
        self.history = RoutingHistoryStore(database)

    def tearDown(self):
        self.directory.cleanup()

    def run_cli(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["--config", str(self.path), "routes", *arguments])
        return code, output.getvalue()

    def test_checking_a_stopped_connection_says_so_and_flags_nothing(self):
        from unittest.mock import patch

        from tunnelboard.tunnel import TunnelAdapter

        class Stopped:
            observation = None

        error = io.StringIO()
        with patch.object(TunnelAdapter, "status", return_value=Stopped()), \
                contextlib.redirect_stderr(error):
            code, _output = self.run_cli("offered", "customer-a", "--check")
        self.assertNotEqual(code, 0)
        store = RouteSyncStore(self.root / "data/tunnelboard.sqlite3")
        self.assertFalse(store.get("customer-a").unavailable_image)

    def test_list_marks_vpn_routes(self):
        code, output = self.run_cli("list", "customer-a")
        self.assertEqual(code, 0)
        lines = output.strip().splitlines()
        self.assertNotIn("[", lines[0])
        self.assertTrue(lines[1].endswith("]"))

    def test_offered_sync_keep_and_manage(self):
        code, output = self.run_cli("offered", "customer-a")
        self.assertEqual(code, 0)
        self.assertIn("new  10.4.0.0/16", output)
        self.assertIn("withdrawn  10.2.0.0/16", output)
        code, _output = self.run_cli("sync", "customer-a")
        self.assertEqual(code, 0)
        routes = stored_routes(self.path, "customer-a")
        self.assertEqual(routes[0], self.manual)
        self.assertEqual(routes[1:], [{"type": "network", "value": "10.4.0.0/16", "origin": "vpn"}])
        self.assertEqual(self.history.latest().action, "routes_synchronized_from_vpn")
        self.assertEqual(self.run_cli("manage", "customer-a", "10.3.0.0/16")[0], 0)
        self.assertEqual(stored_routes(self.path, "customer-a")[0]["origin"], "vpn")
        self.assertEqual(self.run_cli("keep", "customer-a", "10.4.0.0/16")[0], 0)
        self.assertNotIn("origin", stored_routes(self.path, "customer-a")[1])
        # --all is global: naming a connection with it is refused, not narrowed.
        before = self.path.read_bytes()
        with self.assertRaises(SystemExit) as refused:
            self.run_cli("keep", "customer-a", "--all")
        self.assertNotEqual(refused.exception.code, 0)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.run_cli("keep", "--all")[0], 0)
        self.assertNotIn("origin", self.path.read_text())
        self.assertEqual(self.history.latest().action, "route_origins_cleared")


if __name__ == "__main__":
    unittest.main()
