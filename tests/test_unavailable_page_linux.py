# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Browser trust on Linux, against a stand-in for certutil and the real one."""

import os
import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.test_unavailable_page import CERTIFICATE, FakeClient
from tunnelboard.errors import TunnelBoardError
from tunnelboard.unavailable_page import AUTHORITY_COMMON_NAME, _run
from tunnelboard.unavailable_page_linux import (
    LinuxUnavailablePageTrust,
    forget_page_authorities,
)


class FakeCertutil:
    """The four certutil actions, keeping (DER, trust) entries per database."""

    def __init__(self):
        self.databases = {}
        self.protected = set()
        self.calls = []

    def __call__(self, arguments, **_options):
        self.calls.append(list(arguments))
        action, database = arguments[1], Path(arguments[3].removeprefix("sql:"))
        entries = self.databases.setdefault(database, [])
        code, output = 0, ""
        if action == "-N":
            (database / "cert9.db").touch()
        elif action == "-A":
            source = Path(arguments[arguments.index("-i") + 1]).read_text(encoding="ascii")
            trust = arguments[arguments.index("-t") + 1]
            if database in self.protected:
                # The real tool imports the certificate and then fails on its trust.
                code, trust = 255, ",,"
            entries.append((ssl.PEM_cert_to_DER_cert(source), trust))
        elif action == "-D":
            code = 0 if entries else 255
            del entries[:1]
        elif "-n" in arguments:
            code = 0 if entries else 255
            output = "".join(ssl.DER_cert_to_PEM_cert(der) for der, _trust in entries)
        else:
            output = "".join(f"{AUTHORITY_COMMON_NAME}      {trust}  \n" for _der, trust in entries)
        return subprocess.CompletedProcess(arguments, code, output, "")


class LinuxTrustTestCase(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = SimpleNamespace(source=self.home / "app/clients.json")
        self.client = FakeClient()
        self.client.responses = {
            ("unavailable-certificate", "read"): {"certificate": CERTIFICATE},
            ("unavailable-certificate", "create"): {"certificate": CERTIFICATE},
            ("unavailable-certificate", "remove"): {"certificate": None},
        }
        self.enterContext(patch.dict("os.environ", {"XDG_DATA_HOME": ""}))
        self.certutil = FakeCertutil()
        self.trust = self.make(self.certutil)
        self.shared = self.home / ".pki/nssdb"

    def make(self, runner, certutil="certutil"):
        return LinuxUnavailablePageTrust(
            lambda _settings: self.client, home=self.home, certutil=certutil, runner=runner
        )

    def profile(self, name=".mozilla/firefox/abc.default"):
        profile = self.home / name
        profile.mkdir(parents=True)
        (profile / "cert9.db").touch()
        return profile

    def test_installing_trusts_the_authority_for_websites_in_every_browser(self):
        profile = self.profile()
        self.assertFalse(self.trust.trusted(self.settings))
        status = self.trust.install(self.settings)
        self.assertEqual(
            status,
            {"supported": True, "available": True,
             "installed": True, "trusted": True},
        )
        self.assertEqual(self.shared.stat().st_mode & 0o777, 0o700)
        for database in (self.shared, profile):
            self.assertEqual([trust for _der, trust in self.certutil.databases[database]], ["C,,"])

    def test_browsers_built_on_firefox_are_reached_in_their_own_folders(self):
        profiles = [
            self.profile(name)
            for name in (
                ".librewolf/abc.default",
                ".config/librewolf/librewolf/abc.default",
                ".zen/abc.default",
                ".var/app/net.waterfox.waterfox/.waterfox/abc.default",
            )
        ]
        self.trust.install(self.settings)
        for profile in profiles:
            self.assertEqual([trust for _der, trust in self.certutil.databases[profile]], ["C,,"])

    def test_ensuring_trust_also_reaches_a_later_firefox_profile(self):
        self.assertEqual(self.trust.ensure(self.settings), "installed")
        profile = self.profile()
        self.assertEqual(self.trust.ensure(self.settings), "installed")
        self.assertEqual([trust for _der, trust in self.certutil.databases[profile]], ["C,,"])
        added = [call for call in self.certutil.calls if call[1] == "-A"]
        self.assertEqual(self.trust.ensure(self.settings), "trusted")
        self.assertEqual([call for call in self.certutil.calls if call[1] == "-A"], added)

        self.trust.remove(self.settings)
        self.trust.remember_decline(self.settings, True)
        self.assertEqual(self.trust.ensure(self.settings), "declined")
        self.assertEqual(self.certutil.databases[profile], [])

    def test_a_firefox_profile_is_claimed_once_after_it_settles(self):
        self.assertFalse(self.trust.claim_new_browsers())
        database = self.profile() / "cert9.db"
        self.assertFalse(self.trust.claim_new_browsers(), "Firefox may still be writing it")
        past = database.stat().st_mtime - 60
        os.utime(database, (past, past))
        self.assertTrue(self.trust.claim_new_browsers())
        self.assertFalse(self.trust.claim_new_browsers())

    def test_a_later_profile_that_refuses_is_not_reported_as_reached(self):
        self.trust.ensure(self.settings)
        self.certutil.protected.add(self.profile())
        self.assertEqual(self.trust.ensure(self.settings), "trusted")

    def test_installing_again_leaves_one_entry(self):
        self.trust.install(self.settings)
        self.trust.install(self.settings)
        self.assertEqual(len(self.certutil.databases[self.shared]), 1)

    def test_a_protected_firefox_profile_does_not_stop_the_others(self):
        profile = self.profile()
        self.certutil.protected.add(profile)
        self.assertTrue(self.trust.install(self.settings)["trusted"])
        self.assertEqual(self.certutil.databases[profile], [])

    def test_a_refused_shared_database_is_an_error_and_not_a_decline(self):
        self.certutil.protected.add(self.shared)
        with self.assertRaisesRegex(TunnelBoardError, "could not be added"):
            self.trust.install(self.settings)
        self.assertFalse(self.trust.declined(self.settings))
        self.assertFalse(self.trust.trusted(self.settings, refresh=True))

    def test_an_entry_without_website_trust_does_not_count(self):
        self.trust.install(self.settings)
        der, _trust = self.certutil.databases[self.shared][0]
        self.certutil.databases[self.shared] = [(der, ",,")]
        self.assertFalse(self.trust.trusted(self.settings, refresh=True))

    def test_removing_clears_every_browser_before_the_service_forgets(self):
        profile = self.profile()
        self.trust.install(self.settings)
        self.trust.remove(self.settings)
        self.assertEqual(self.certutil.databases[self.shared], [])
        self.assertEqual(self.certutil.databases[profile], [])

    def test_a_missing_certutil_is_reported_as_unsupported(self):
        trust = self.make(self.certutil)
        trust.certutil = None
        self.assertFalse(trust.supported)
        self.assertEqual(
            trust.status(self.settings),
            {"supported": False, "installed": False, "trusted": False},
        )

    def test_the_relocated_shared_database_is_used_when_it_is_the_only_one(self):
        relocated = self.home / ".local/share/pki/nssdb"
        relocated.mkdir(parents=True)
        self.assertEqual(self.trust._shared_database(), relocated)
        self.shared.mkdir(parents=True)
        self.assertEqual(self.trust._shared_database(), self.shared)

    @unittest.skipUnless(shutil.which("certutil"), "certutil is not installed")
    def test_the_real_certutil_installs_and_removes_trust(self):
        trust = self.make(_run, shutil.which("certutil"))
        self.assertTrue(trust.install(self.settings)["trusted"])
        self.assertTrue(trust.install(self.settings)["trusted"])
        self.assertEqual(len(trust._entries(self.shared)), 1)
        forget_page_authorities(self.home)
        self.assertEqual(trust._entries(self.shared), [])
        self.assertFalse(trust.trusted(self.settings, refresh=True))


if __name__ == "__main__":
    unittest.main()
