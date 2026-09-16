# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from pathlib import Path

from tunnelboard.app_paths import APPLICATION_DIRECTORY, APPLICATION_NAME, ApplicationPaths
from tunnelboard.connection_archives import ARCHIVE_SCHEMA
from tunnelboard.credentials import SERVICE_NAME
from tunnelboard.services import DARWIN_SERVICE_NAME
from tunnelboard.tray import AUTOSTART_LABEL


ROOT = Path(__file__).resolve().parents[1]


class RebrandContractTest(unittest.TestCase):
    def test_platform_identity_is_a_clean_break(self):
        old_root = Path("/Users/example/Library/Application Support") / ("VPN" + " Hub")
        current = ApplicationPaths.platform_data_root(
            system="Darwin", home=Path("/Users/example")
        )

        self.assertEqual(APPLICATION_NAME, "TunnelBoard")
        self.assertEqual(APPLICATION_DIRECTORY, "tunnelboard")
        self.assertNotEqual(current, old_root)
        self.assertEqual(current.name, "TunnelBoard")
        self.assertEqual(SERVICE_NAME, "app.tunnelboard.credentials")
        self.assertEqual(DARWIN_SERVICE_NAME, "app.tunnelboard.routing-service")
        self.assertEqual(AUTOSTART_LABEL, "app.tunnelboard.tray")
        self.assertEqual(ARCHIVE_SCHEMA, "app.tunnelboard.connections")

    def test_linux_tun_name_is_explicit_and_portable(self):
        template = (ROOT / "templates/sing-box.json.tmpl").read_text(encoding="utf-8")

        self.assertIn('"interface_name": "tunnelboard0"', template)
        self.assertLessEqual(len("tunnelboard0"), 15)

if __name__ == "__main__":
    unittest.main()
