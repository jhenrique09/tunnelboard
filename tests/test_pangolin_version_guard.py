# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Pangolin route-sync evidence is tied to the client version it was read from.

The Pangolin plugin's infrastructure hook and the route-sync fixtures encode how
one specific client release installs routes and reports state. A CLI upgrade can
change any of that, so it must fail here until the evidence is reviewed again.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
IMAGE = ROOT / "drivers" / "images" / "pangolin"

# Read from source on 20 December 2026: the CLI release and the Olm and Newt
# modules its go.mod pins.
REVIEWED_PANGOLIN_CLI = "0.24.3"
REVIEWED_OLM = "v1.11.2"
REVIEWED_NEWT = "v1.22.2"

REVIEW_MESSAGE = (
    "the Pangolin image pins CLI {pinned}, but the route-sync evidence was read from "
    f"CLI {REVIEWED_PANGOLIN_CLI} (olm {REVIEWED_OLM}, newt {REVIEWED_NEWT}). Review "
    "the 'Pangolin evidence' section of VPN_ROUTE_SYNC_IMPLEMENTATION_PLAN.md "
    "against the new release, update the Pangolin infrastructure hook, the "
    "route-sync fixtures, and the reviewed versions in this test, then rerun."
)


class PangolinVersionGuardTest(unittest.TestCase):
    def test_the_lock_pins_the_reviewed_cli(self):
        lock = json.loads((IMAGE / "digests.lock").read_text(encoding="utf-8"))
        pinned = lock["build_args"]["PANGOLIN_VERSION"]
        self.assertEqual(pinned, REVIEWED_PANGOLIN_CLI, REVIEW_MESSAGE.format(pinned=pinned))

    def test_the_dockerfile_default_is_the_reviewed_cli(self):
        dockerfile = (IMAGE / "Dockerfile").read_text(encoding="utf-8")
        match = re.search(r"^ARG PANGOLIN_VERSION=(\S+)$", dockerfile, re.MULTILINE)
        self.assertIsNotNone(match, "the Pangolin Dockerfile no longer declares its version")
        pinned = match.group(1)
        self.assertEqual(pinned, REVIEWED_PANGOLIN_CLI, REVIEW_MESSAGE.format(pinned=pinned))


if __name__ == "__main__":
    unittest.main()
