# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.core import parse_clients
from tunnelboard.credentials import (
    MAX_WINDOWS_BLOB_BYTES,
    CredentialStoreError,
    CredentialStoreOutcome,
    CredentialStoreReadiness,
    MemoryCredentialStore,
    SystemCredentialStore,
    VpnCredential,
    decode_credential,
    encode_credential,
    new_credential_reference,
)
from tunnelboard.errors import TunnelBoardError


class CredentialPayloadTest(unittest.TestCase):
    def test_value_and_errors_never_reveal_secret_fields(self):
        credential = VpnCredential("private-user", "private-password")
        self.assertNotIn("private", repr(credential))

        with self.assertRaises(CredentialStoreError) as raised:
            decode_credential('{"password":"private-password"}')
        rendered = str(raised.exception) + repr(raised.exception)
        self.assertNotIn("private-password", rendered)

    def test_canonical_payload_round_trips_without_searchable_username_metadata(self):
        credential = VpnCredential("user\nname", "pässword\nvalue")
        encoded = encode_credential(credential)
        self.assertEqual(decode_credential(encoded), credential)
        self.assertEqual(set(json.loads(encoded)), {"schema", "username", "password"})

    def test_payload_obeys_the_portable_windows_utf16_ceiling(self):
        password = "x"
        while True:
            candidate = VpnCredential("user", password)
            try:
                encoded = encode_credential(candidate)
            except CredentialStoreError:
                break
            self.assertLessEqual(len(encoded.encode("utf-16-le")), MAX_WINDOWS_BLOB_BYTES)
            password += "x"
        with self.assertRaises(CredentialStoreError):
            encode_credential(candidate)

    def test_noncanonical_or_extra_fields_are_corrupt(self):
        for payload in (
            '{"schema":1,"username":"u","password":"p","extra":true}',
            '{"username":"u","password":"p","schema":1}',
            '{"schema":2,"username":"u","password":"p"}',
        ):
            with self.subTest(payload=payload), self.assertRaises(CredentialStoreError) as raised:
                decode_credential(payload)
            self.assertEqual(raised.exception.outcome, CredentialStoreOutcome.CORRUPT)

    def test_invalid_unicode_is_rejected_without_echoing_the_payload(self):
        with self.assertRaises(CredentialStoreError) as raised:
            encode_credential(VpnCredential("user", "private\ud800password"))

        rendered = str(raised.exception) + repr(raised.exception)
        self.assertNotIn("private", rendered)


class CredentialReferenceTest(unittest.TestCase):
    def test_references_are_opaque_bounded_and_unique(self):
        references = {new_credential_reference() for _ in range(100)}
        self.assertEqual(len(references), 100)
        self.assertTrue(all(reference.startswith("vpn_") for reference in references))

    def test_client_parser_rejects_invalid_and_duplicate_references(self):
        base = {
            "name": "customer-a",
            "index": 1,
            "driver": "fortinet",
            "driver_config": {"gateway": "vpn.example.com"},
        }
        with self.assertRaisesRegex(TunnelBoardError, "opaque reference"):
            parse_clients([{**base, "credential_ref": "customer-a"}])
        reference = "vpn_" + "a" * 32
        with self.assertRaisesRegex(TunnelBoardError, "duplicate credential_ref"):
            parse_clients(
                [
                    {**base, "credential_ref": reference},
                    {
                        **base,
                        "name": "customer-b",
                        "index": 2,
                        "credential_ref": reference,
                    },
                ]
            )


class SystemCredentialStoreTest(unittest.TestCase):
    class Backend:
        priority = 5

        def __init__(self):
            self.values = {}

        def get_password(self, service, username):
            return self.values.get((service, username))

        def set_password(self, service, username, password):
            self.values[(service, username)] = password

        def delete_password(self, service, username):
            self.values.pop((service, username), None)

    def module_for(self, name):
        if name == "keyring.backends.Windows":
            class WindowsBackend(self.Backend):
                _persist = 0

                @property
                def persist(self):
                    return self._persist

                @persist.setter
                def persist(self, value):
                    self._persist = 2 if value == "local machine" else value

            return SimpleNamespace(
                WinVaultKeyring=WindowsBackend,
                win32cred=SimpleNamespace(CRED_PERSIST_LOCAL_MACHINE=2),
            )
        return SimpleNamespace(Keyring=self.Backend)

    def test_factory_constructs_only_the_explicit_platform_backend(self):
        for platform, module_name in (
            ("darwin", "keyring.backends.macOS"),
            ("linux", "keyring.backends.SecretService"),
            ("win32", "keyring.backends.Windows"),
        ):
            with self.subTest(platform=platform), patch(
                "tunnelboard.credentials.importlib.import_module",
                side_effect=lambda name, expected=module_name: self.module_for(name)
                if name == expected
                else self.fail(f"unexpected backend import: {name}"),
            ):
                store = SystemCredentialStore(platform)
                self.assertEqual(store.readiness(), CredentialStoreReadiness.AVAILABLE)

    def test_backend_properties_are_reset_to_approved_fixed_values(self):
        with patch(
            "tunnelboard.credentials.importlib.import_module",
            return_value=self.module_for("keyring.backends.SecretService"),
        ):
            store = SystemCredentialStore("linux")

        self.assertEqual(store._backend.appid, "TunnelBoard")
        self.assertEqual(store._backend.scheme, "default")

    def test_missing_optional_dependency_does_not_break_module_import(self):
        with patch(
            "tunnelboard.credentials.importlib.import_module",
            side_effect=ModuleNotFoundError("keyring"),
        ):
            store = SystemCredentialStore("linux")
        self.assertEqual(store.readiness(), CredentialStoreReadiness.DEPENDENCY_MISSING)
        with self.assertRaises(CredentialStoreError) as raised:
            store.get("vpn_" + "a" * 32)
        self.assertEqual(
            raised.exception.outcome, CredentialStoreReadiness.DEPENDENCY_MISSING
        )

    def test_a_failed_keychain_delete_is_not_reported_as_already_absent(self):
        class PasswordDeleteError(Exception):
            pass

        class Backend(self.Backend):
            def delete_password(self, service, username):
                # The macOS backend raises this for any failure, not only "not found".
                raise PasswordDeleteError("Can't delete password in keychain")

        with patch(
            "tunnelboard.credentials.importlib.import_module",
            return_value=SimpleNamespace(Keyring=Backend),
        ):
            store = SystemCredentialStore("darwin")
        reference = "vpn_" + "d" * 32
        store.replace(reference, VpnCredential("user", "password"))
        with self.assertRaises(CredentialStoreError):
            store.delete(reference)

        store._backend.values.clear()
        store.delete(reference)

    def test_memory_store_is_idempotent_and_does_not_read_for_presence(self):
        store = MemoryCredentialStore()
        reference = "vpn_" + "z" * 32
        store.replace(reference, VpnCredential("user", "password"))
        self.assertEqual(store.readiness(), CredentialStoreReadiness.AVAILABLE)
        self.assertEqual(store.read_count, 0)
        self.assertEqual(store.get(reference).password, "password")
        store.delete(reference)
        store.delete(reference)
        self.assertIsNone(store.get(reference))


if __name__ == "__main__":
    unittest.main()
