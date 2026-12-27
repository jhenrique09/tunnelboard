# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Browser trust on Windows, against a stand-in store and the real Windows API."""

import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from tests.test_unavailable_page import CERTIFICATE, FakeClient
from tunnelboard.errors import TunnelBoardError
from tunnelboard.unavailable_page import UnavailablePageTrustDeclined
from tunnelboard.unavailable_page_windows import (
    UserCertificateStore,
    WindowsUnavailablePageTrust,
)


AUTHORITY = ssl.PEM_cert_to_DER_cert(CERTIFICATE)


class FakeStore:
    def __init__(self):
        self.items = [(b"another certificate", True)]
        self.accept = True

    def add(self, der):
        if self.accept:
            self.items.append((der, True))
        return self.accept

    def remove(self, der):
        if self.accept:
            self.items = [item for item in self.items if item[0] != der]
        return self.accept

    def entries(self):
        return list(self.items)


class WindowsTrustTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = SimpleNamespace(source=root / "clients.json")
        self.client = FakeClient()
        self.client.responses = {
            ("unavailable-certificate", "read"): {"certificate": CERTIFICATE},
            ("unavailable-certificate", "create"): {"certificate": CERTIFICATE},
            ("unavailable-certificate", "remove"): {"certificate": None},
        }
        self.store = FakeStore()
        self.trust = WindowsUnavailablePageTrust(
            lambda _settings: self.client, certificates=self.store
        )

    def test_the_authority_is_trusted_and_removed_again(self):
        self.assertEqual(self.trust.ensure(self.settings), "installed")
        self.assertIn((AUTHORITY, True), self.store.items)
        self.assertEqual(self.trust.status(self.settings)["store"], "system")
        self.assertEqual(self.trust.ensure(self.settings), "trusted")
        self.trust.remove(self.settings)
        self.assertEqual(self.store.items, [(b"another certificate", True)])

    def test_a_refused_confirmation_is_remembered(self):
        self.store.accept = False
        with self.assertRaises(UnavailablePageTrustDeclined):
            self.trust.ensure(self.settings)
        self.store.accept = True
        self.assertEqual(self.trust.ensure(self.settings), "declined")
        self.assertEqual(len(self.store.items), 1)

    def test_a_refused_removal_stops_before_the_service_forgets(self):
        self.trust.ensure(self.settings)
        self.store.accept = False
        with self.assertRaises(TunnelBoardError):
            self.trust.remove(self.settings)
        self.assertIn((AUTHORITY, True), self.store.items)

    def test_an_authority_without_website_trust_does_not_count(self):
        self.store.items.append((AUTHORITY, False))
        self.assertFalse(self.trust.trusted(self.settings))

    def test_a_lost_authority_is_found_by_its_subject(self):
        self.store.items.append((AUTHORITY, True))
        self.client.error = TunnelBoardError("the routing service is not available")
        self.trust.remove(self.settings)
        self.assertEqual(self.store.items, [(b"another certificate", True)])

    @unittest.skipUnless(sys.platform == "win32", "uses the Windows certificate API")
    def test_the_real_store_limits_the_authority_to_websites(self):
        # Not the root store: Windows asks for confirmation only there.
        store = UserCertificateStore("TunnelBoardTest")
        self.addCleanup(store.remove, AUTHORITY)
        self.assertTrue(store.add(AUTHORITY))
        self.assertTrue(store.add(AUTHORITY))
        self.assertEqual(store.entries(), [(AUTHORITY, True)])
        self.assertEqual(
            [usages for _der, _encoding, usages in ssl.enum_certificates(store.name)],
            [{"1.3.6.1.5.5.7.3.1"}],
        )
        self.assertTrue(store.remove(AUTHORITY))
        self.assertTrue(store.remove(AUTHORITY), "removing twice is not an error")
        self.assertEqual(store.entries(), [])


if __name__ == "__main__":
    unittest.main()
