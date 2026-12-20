# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import stat
import tempfile
import unittest
from pathlib import Path

from tunnelboard.clients import ClientFileStore, ClientImport, ClientService, ClientUpdate
from tunnelboard.errors import TunnelBoardError
from tunnelboard.credentials import MemoryCredentialStore
from tunnelboard.storage import ConfigRepository


BASE_CONFIG = {
    "sing_box": {
        "version": "1.14.10",
        "tun_address": "172.19.0.1/30",
        "tun_mtu": 1500,
        "public_dns": "https://1.1.1.1/dns-query",
        "clash_api": "127.0.0.1:9090",
        "block_quic": True,
    },
    "container_runtime": "auto",
    "clients": [],
}

PROFILE = b"""client
dev tun
proto udp
remote 203.0.113.10 1194
auth-user-pass
<ca>
test certificate data
</ca>
"""

# An `azurevpnconfig.xml` as the Azure client configuration package ships it. The
# host reads the pre-tunnel endpoints out of it and stores nothing else; the driver
# converts it.
AZURE_PROFILE = b"""<?xml version="1.0" encoding="utf-8"?>
<AzVpnProfile>
  <fqdn>azuregateway-00000000-0000-0000-0000-000000000000-abc.vpn.azure.com</fqdn>
  <transportprotocol>TCP</transportprotocol>
  <tenant>https://login.microsoftonline.com/example-tenant</tenant>
</AzVpnProfile>
"""


class ClientServiceTestCase(unittest.TestCase):
    class UncertainStore(MemoryCredentialStore):
        def __init__(self):
            super().__init__()
            self.replace_failures = 0
            self.delete_failures = 0

        def replace(self, reference, credential):
            super().replace(reference, credential)
            if self.replace_failures:
                self.replace_failures -= 1
                raise TunnelBoardError("uncertain credential replace")

        def delete(self, reference):
            super().delete(reference)
            if self.delete_failures:
                self.delete_failures -= 1
                raise TunnelBoardError("uncertain credential delete")

    def make_service(self, temporary, generator=None, credential_store=None):
        root = Path(temporary)
        (root / "clients").mkdir()
        config = root / "clients.json"
        config.write_text(json.dumps(BASE_CONFIG), encoding="utf-8")
        arguments = {}
        if generator:
            arguments["generator"] = generator
        return root, config, ClientService(
            ConfigRepository(config),
            ClientFileStore(root),
            credential_store or MemoryCredentialStore(),
            **arguments,
        )

    def test_create_persists_profile_credentials_and_empty_routes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            client, warnings = service.create(
                ClientImport("alpha", "company.ovpn", PROFILE, "alice", "secret value")
            )
            self.assertEqual(client.name, "alpha")
            self.assertEqual(client.index, 1)
            self.assertEqual(client.domains, ())
            self.assertEqual(client.subnets, ())
            self.assertEqual(warnings, [])
            profile = root / "clients/alpha/alpha.ovpn"
            self.assertTrue(profile.is_file())
            self.assertNotIn("secret value", profile.read_text(encoding="utf-8"))
            self.assertFalse((root / "clients/alpha/.env").exists())
            self.assertIsNotNone(client.credential_ref)
            stored = service.credentials.get(client.credential_ref)
            self.assertEqual(stored.username, "alice")
            self.assertEqual(stored.password, "secret value")
            document = json.loads(config.read_text(encoding="utf-8"))
            self.assertEqual(document["clients"][0]["credential_ref"], client.credential_ref)
            self.assertEqual(document["clients"][0]["routes"], [])
            self.assertTrue((root / "generated/clients/alpha/compose.yaml").is_file())

    def test_azure_profile_is_stored_verbatim_rather_than_normalised(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            client, warnings = service.create(
                ClientImport(
                    "customer-a",
                    "Customer A - Azure VPN v1.4.xml",
                    AZURE_PROFILE,
                    driver="azure",
                )
            )
            self.assertEqual(client.config, "customer-a.xml")
            self.assertEqual(warnings, [])
            # Byte for byte: an OpenVPN normaliser has no business rewriting it, and
            # would have rejected it for having no `remote` directive.
            stored = root / "clients/customer-a/customer-a.xml"
            self.assertEqual(stored.read_bytes(), AZURE_PROFILE)
            self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o600)
            original = root / "clients/customer-a/Customer A - Azure VPN v1.4.xml"
            self.assertFalse(original.exists())
            self.assertEqual(
                (root / "generated/clients/customer-a/config/customer-a.xml").read_bytes(),
                AZURE_PROFILE,
            )

    def test_a_profile_named_like_the_connection_in_another_case_is_kept(self):
        # On a case-insensitive filesystem (macOS, Windows) the upload and the
        # stored profile are the same file.
        for driver, filename, content, stored in (
            ("openvpn", "Alpha.ovpn", PROFILE, "alpha.ovpn"),
            ("azure", "Alpha.xml", AZURE_PROFILE, "alpha.xml"),
        ):
            with self.subTest(driver=driver), tempfile.TemporaryDirectory() as temporary:
                root, _config, service = self.make_service(temporary)
                client, _warnings = service.create(
                    ClientImport("alpha", filename, content, driver=driver)
                )
                self.assertEqual(client.config, stored)
                directory = root / "clients/alpha"
                self.assertEqual([path.name for path in directory.iterdir()], [stored])
                self.assertTrue((directory / stored).read_bytes())
                self.assertEqual(list((root / "data/staging").iterdir()), [])

    def test_next_index_skips_ports_other_listeners_need(self):
        from tunnelboard.clients import next_client_index

        document = {**BASE_CONFIG, "sing_box": {**BASE_CONFIG["sing_box"], "clash_api": "127.0.0.1:1081"}}
        self.assertEqual(next_client_index(document), 2)
        document["sing_box"]["unavailable_page"] = "127.0.0.1:1082"
        self.assertEqual(next_client_index(document), 3)

    def test_azure_profile_without_a_gateway_is_rejected_at_import(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            before = config.read_bytes()
            with self.assertRaisesRegex(TunnelBoardError, "no <fqdn>"):
                service.create(
                    ClientImport(
                        "customer-a",
                        "customer-a.xml",
                        b"<AzVpnProfile/>\n",
                        driver="azure",
                    )
                )
            self.assertEqual(config.read_bytes(), before)
            self.assertFalse((root / "clients/customer-a").exists())

    def test_the_imported_extension_must_match_the_driver(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            with self.assertRaisesRegex(TunnelBoardError, r"must use the \.xml extension"):
                service.create(
                    ClientImport("customer-a", "customer-a.ovpn", AZURE_PROFILE, driver="azure")
                )
            with self.assertRaisesRegex(TunnelBoardError, r"must use the \.ovpn extension"):
                service.create(ClientImport("alpha", "alpha.xml", PROFILE))

    def test_profile_with_missing_external_reference_is_rejected(self):
        profile = PROFILE + b"ca missing-ca.pem\n"
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            before = config.read_bytes()
            with self.assertRaisesRegex(TunnelBoardError, "missing file"):
                service.create(ClientImport("alpha", "alpha.ovpn", profile))
            self.assertEqual(config.read_bytes(), before)
            self.assertFalse((root / "clients/alpha").exists())

    def test_external_certificate_bundle_is_stored_and_generated(self):
        profile = PROFILE + b"ca corp-ca.pem\ncert client.crt\nkey client.key\n"
        support_files = (
            ("corp-ca.pem", b"certificate authority"),
            ("client.crt", b"client certificate"),
            ("client.key", b"private key"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            service.create(
                ClientImport(
                    "alpha",
                    "company.ovpn",
                    profile,
                    support_files=support_files,
                )
            )

            stored = root / "clients/alpha"
            local_profile = (stored / "alpha.ovpn").read_text(encoding="utf-8")
            self.assertIn("ca corp-ca.pem", local_profile)
            self.assertEqual((stored / "client.key").read_bytes(), b"private key")
            self.assertEqual(stat.S_IMODE((stored / "client.key").stat().st_mode), 0o600)
            normalized = (
                root / "generated/clients/alpha/config/alpha.ovpn"
            ).read_text(encoding="utf-8")
            self.assertIn("ca /tunnelboard/config/corp-ca.pem", normalized)
            self.assertIn("cert /tunnelboard/config/client.crt", normalized)
            self.assertIn("key /tunnelboard/config/client.key", normalized)
            self.assertTrue(
                (root / "generated/clients/alpha/config/client.key").is_file()
            )

    def test_external_bundle_rejects_unsafe_and_duplicate_names(self):
        profile = PROFILE + b"ca ca.pem\n"
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            with self.assertRaisesRegex(TunnelBoardError, "safe base name"):
                service.create(
                    ClientImport(
                        "alpha",
                        "alpha.ovpn",
                        profile,
                        support_files=(("../ca.pem", b"ca"),),
                    )
                )
            with self.assertRaisesRegex(TunnelBoardError, "duplicate bundle filename"):
                service.create(
                    ClientImport(
                        "alpha",
                        "alpha.ovpn",
                        profile,
                        support_files=(("ca.pem", b"one"), ("CA.PEM", b"two")),
                    )
                )

    def test_generation_failure_rolls_back_files_and_configuration(self):
        def fail_generation(_settings, skip_host_checks):
            self.assertTrue(skip_host_checks)
            raise TunnelBoardError("generation failed")

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_generation)
            before = config.read_bytes()
            with self.assertRaisesRegex(TunnelBoardError, "generation failed"):
                service.create(
                    ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
                )
            self.assertEqual(json.loads(config.read_bytes()), json.loads(before))
            self.assertFalse((root / "clients/alpha").exists())
            self.assertEqual(service.credentials.items, {})

    def test_uncertain_create_write_is_reconciled_without_an_orphan(self):
        store = self.UncertainStore()
        store.replace_failures = 1
        with tempfile.TemporaryDirectory() as temporary:
            _root, config, service = self.make_service(
                temporary, credential_store=store
            )

            with self.assertRaisesRegex(TunnelBoardError, "uncertain credential replace"):
                service.create(
                    ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
                )

            self.assertEqual(json.loads(config.read_text())["clients"], [])
            self.assertEqual(store.items, {})

    def test_uncertain_replace_restores_the_previous_credential(self):
        store = self.UncertainStore()
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(
                temporary, credential_store=store
            )
            created, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "old secret")
            )
            store.replace_failures = 1

            with self.assertRaisesRegex(TunnelBoardError, "uncertain credential replace"):
                service.update(
                    "alpha",
                    ClientUpdate(
                        name="alpha",
                        authentication="password",
                        credentials="replace",
                        username="bob",
                        password="new secret",
                    ),
                )

            restored = store.get(created.credential_ref)
            self.assertEqual(restored.username, "alice")
            self.assertEqual(restored.password, "old secret")

    def test_uncertain_delete_restores_the_previous_credential(self):
        store = self.UncertainStore()
        with tempfile.TemporaryDirectory() as temporary:
            _root, config, service = self.make_service(
                temporary, credential_store=store
            )
            created, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
            )
            before = config.read_bytes()
            store.delete_failures = 1

            with self.assertRaisesRegex(TunnelBoardError, "uncertain credential delete"):
                service.update(
                    "alpha",
                    ClientUpdate(
                        name="alpha",
                        authentication="password",
                        credentials="remove",
                    ),
                )

            self.assertEqual(config.read_bytes(), before)
            self.assertEqual(store.get(created.credential_ref).password, "secret")

    def test_uncertain_write_with_failed_reconciliation_reports_cleanup(self):
        store = self.UncertainStore()
        store.replace_failures = 1
        store.delete_failures = 1
        with tempfile.TemporaryDirectory() as temporary:
            _root, config, service = self.make_service(
                temporary, credential_store=store
            )

            with self.assertRaisesRegex(TunnelBoardError, "cleanup failed.*manual recovery"):
                service.create(
                    ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
                )

            self.assertEqual(json.loads(config.read_text())["clients"], [])

    def test_corrupt_item_can_be_replaced_and_removed_explicitly(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            created, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "old secret")
            )
            service.credentials.items[created.credential_ref] = "{corrupt"

            updated, _warnings = service.update(
                "alpha",
                ClientUpdate(
                    name="alpha",
                    authentication="password",
                    credentials="replace",
                    username="bob",
                    password="new secret",
                ),
            )
            self.assertEqual(
                service.credentials.get(updated.credential_ref).password,
                "new secret",
            )

            service.credentials.items[updated.credential_ref] = "{corrupt"
            removed, _warnings = service.update(
                "alpha",
                ClientUpdate(
                    name="alpha",
                    authentication="password",
                    credentials="remove",
                ),
            )
            self.assertIsNone(removed.credential_ref)
            self.assertEqual(service.credentials.items, {})

    def test_credentials_must_be_complete_and_preserve_supported_characters(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            with self.assertRaisesRegex(TunnelBoardError, "both be provided"):
                service.create(ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", ""))
            client, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "line one\nline two")
            )
            self.assertEqual(
                service.credentials.get(client.credential_ref).password,
                "line one\nline two",
            )

    def test_transaction_inputs_have_secret_free_representations(self):
        imported = ClientImport(
            "alpha", "alpha.ovpn", PROFILE, "private-user", "private-password"
        )
        update = ClientUpdate(
            name="alpha",
            authentication="password",
            credentials="replace",
            username="private-user",
            password="private-password",
        )

        rendered = repr(imported) + repr(update)
        self.assertNotIn("private-user", rendered)
        self.assertNotIn("private-password", rendered)
        self.assertNotIn("test certificate data", rendered)

    def test_gateway_configuration_can_change_to_saml_without_touching_local_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            service.create(
                ClientImport(
                    "customer-a",
                    username="alice",
                    password="secret value",
                    driver="fortinet",
                    driver_options={"gateway": "vpn.example", "port": 443},
                )
            )
            document = json.loads(config.read_text(encoding="utf-8"))
            document["clients"][0]["routes"] = [
                {"type": "domain", "value": "service.internal.example"}
            ]
            config.write_text(json.dumps(document), encoding="utf-8")
            reference = document["clients"][0]["credential_ref"]
            before_credentials = service.credentials.get(reference)

            updated, warnings = service.update_gateway(
                "customer-a",
                "saml",
                {"gateway": "vpn.example", "port": 443, "sso_port": 8020},
            )

            self.assertEqual(updated.authentication.value, "saml")
            self.assertEqual(updated.domains, ("service.internal.example",))
            self.assertEqual(updated.driver_options["sso_port"], 8020)
            self.assertEqual(service.credentials.get(reference), before_credentials)
            self.assertEqual(warnings, [])

    def test_gateway_configuration_update_rolls_back_on_generation_failure(self):
        calls = 0

        def fail_update(_settings, skip_host_checks):
            nonlocal calls
            self.assertTrue(skip_host_checks)
            calls += 1
            if calls > 1:
                raise TunnelBoardError("generation failed")
            return []

        with tempfile.TemporaryDirectory() as temporary:
            _root, config, service = self.make_service(temporary, fail_update)
            service.create(
                ClientImport(
                    "customer-a",
                    driver="fortinet",
                    driver_options={"gateway": "vpn.example"},
                )
            )
            before = config.read_bytes()

            with self.assertRaisesRegex(TunnelBoardError, "generation failed"):
                service.update_gateway(
                    "customer-a",
                    "saml",
                    {"gateway": "vpn.example", "sso_port": 8020},
                )

            self.assertEqual(config.read_bytes(), before)

    def test_connection_edit_renames_profile_and_replaces_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            created, _warnings = service.create(
                ClientImport(
                    "alpha",
                    "company.ovpn",
                    PROFILE + b"ca support.pem\n",
                    "alice",
                    "old secret",
                    support_files=(("support.pem", b"certificate authority"),),
                )
            )
            document = json.loads(config.read_text(encoding="utf-8"))
            document["clients"][0]["routes"] = [
                {"type": "domain", "value": "service.internal.example"}
            ]
            config.write_text(json.dumps(document), encoding="utf-8")

            updated, warnings = service.update(
                "alpha",
                ClientUpdate(
                    name="renamed",
                    authentication="otp",
                    credentials="replace",
                    username="bob",
                    password="new secret",
                ),
            )

            self.assertEqual(updated.name, "renamed")
            self.assertEqual(updated.index, created.index)
            self.assertEqual(updated.socks_port, created.socks_port)
            self.assertEqual(updated.authentication.value, "otp")
            self.assertEqual(updated.domains, ("service.internal.example",))
            self.assertEqual(updated.config, "renamed.ovpn")
            self.assertEqual(warnings, [])
            self.assertFalse((root / "clients/alpha").exists())
            self.assertTrue((root / "clients/renamed/renamed.ovpn").is_file())
            self.assertTrue((root / "clients/renamed/support.pem").is_file())
            self.assertEqual(updated.credential_ref, created.credential_ref)
            credentials = service.credentials.get(updated.credential_ref)
            self.assertEqual(credentials.username, "bob")
            self.assertEqual(credentials.password, "new secret")
            self.assertFalse((root / "clients/renamed/.env").exists())
            self.assertFalse((root / "generated/clients/alpha").exists())
            self.assertTrue((root / "generated/clients/renamed/compose.yaml").is_file())

    def test_connection_edit_can_remove_credentials_without_renaming(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
            )

            updated, _warnings = service.update(
                "alpha",
                ClientUpdate(
                    name="alpha",
                    authentication="certificate",
                    credentials="remove",
                ),
            )

            self.assertFalse((root / "clients/alpha/.env").exists())
            self.assertIsNone(updated.credential_ref)

    def test_connection_edit_replaces_the_complete_profile_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            service.create(
                ClientImport(
                    "alpha",
                    "old.ovpn",
                    PROFILE + b"ca old.pem\n",
                    "alice",
                    "secret",
                    support_files=(("old.pem", b"old certificate"),),
                )
            )
            document = json.loads(config.read_text(encoding="utf-8"))
            document["clients"][0]["routes"] = [
                {"type": "domain", "value": "service.internal.example"}
            ]
            config.write_text(json.dumps(document), encoding="utf-8")

            updated, _warnings = service.update(
                "alpha",
                ClientUpdate(
                    name="alpha",
                    authentication="password",
                    credentials="keep",
                    profile_filename="replacement.ovpn",
                    profile=PROFILE + b"ca replacement.pem\n",
                    support_files=(("replacement.pem", b"new certificate"),),
                ),
            )

            self.assertEqual(service.credentials.read_count, 0)
            self.assertEqual(updated.domains, ("service.internal.example",))
            self.assertTrue((root / "clients/alpha/alpha.ovpn").is_file())
            self.assertTrue((root / "clients/alpha/replacement.pem").is_file())
            self.assertFalse((root / "clients/alpha/old.pem").exists())
            self.assertIsNotNone(updated.credential_ref)
            credentials = service.credentials.get(updated.credential_ref)
            self.assertEqual(credentials.username, "alice")
            self.assertEqual(credentials.password, "secret")

    def test_azure_connection_edit_replaces_the_vendor_profile_verbatim(self):
        replacement = AZURE_PROFILE.replace(
            b"<transportprotocol>TCP", b"<transportprotocol>UDP"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            service.create(
                ClientImport(
                    "azure-a",
                    "azurevpnconfig.xml",
                    AZURE_PROFILE,
                    driver="azure",
                    authentication="oidc",
                )
            )

            updated, _warnings = service.update(
                "azure-a",
                ClientUpdate(
                    name="azure-a",
                    authentication="oidc",
                    profile_filename="replacement.xml",
                    profile=replacement,
                ),
            )

            self.assertEqual(updated.driver, "azure")
            self.assertEqual(
                (root / "clients/azure-a/azure-a.xml").read_bytes(), replacement
            )

    def test_profile_replacement_rolls_back_the_original_bundle(self):
        calls = 0

        def fail_update(settings, skip_host_checks):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise TunnelBoardError("generation failed")
            from tunnelboard.core import generate

            return generate(settings, skip_host_checks=skip_host_checks)

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_update)
            service.create(
                ClientImport(
                    "alpha",
                    "old.ovpn",
                    PROFILE + b"ca old.pem\n",
                    support_files=(("old.pem", b"old certificate"),),
                )
            )
            before = config.read_bytes()

            with self.assertRaisesRegex(TunnelBoardError, "generation failed"):
                service.update(
                    "alpha",
                    ClientUpdate(
                        name="alpha",
                        authentication="password",
                        profile_filename="replacement.ovpn",
                        profile=PROFILE + b"ca replacement.pem\n",
                        support_files=(("replacement.pem", b"new certificate"),),
                    ),
                )

            self.assertEqual(config.read_bytes(), before)
            self.assertTrue((root / "clients/alpha/old.pem").is_file())
            self.assertFalse((root / "clients/alpha/replacement.pem").exists())

    def test_connection_edit_validates_before_runtime_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            created, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
            )
            reference = created.credential_ref
            cleanup_calls = []

            with self.assertRaisesRegex(TunnelBoardError, "cannot perform"):
                service.update(
                    "alpha",
                    ClientUpdate(name="alpha", authentication="saml"),
                    before_commit=lambda client: cleanup_calls.append(client.name),
                )

            self.assertEqual(cleanup_calls, [])

    def test_manually_registered_field_connection_can_be_renamed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            document = json.loads(config.read_text(encoding="utf-8"))
            document["clients"] = [
                {
                    "name": "gateway-a",
                    "index": 1,
                    "driver": "fortinet",
                    "authentication": "password",
                    "driver_config": {"gateway": "vpn.example"},
                    "routes": [],
                    "internal_dns": None,
                    "test_hosts": [],
                    "databases": [],
                }
            ]
            config.write_text(json.dumps(document), encoding="utf-8")

            updated, _warnings = service.update(
                "gateway-a",
                ClientUpdate(
                    name="gateway-renamed",
                    authentication="password",
                    driver_options={"gateway": "vpn.example"},
                ),
            )

            self.assertEqual(updated.name, "gateway-renamed")
            self.assertTrue((root / "clients/gateway-renamed").is_dir())

    def test_connection_edit_rolls_back_name_profile_and_credentials(self):
        calls = 0

        def fail_update(settings, skip_host_checks):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise TunnelBoardError("generation failed")
            from tunnelboard.core import generate

            return generate(settings, skip_host_checks=skip_host_checks)

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_update)
            service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "old secret")
            )
            before = config.read_bytes()

            with self.assertRaisesRegex(TunnelBoardError, "generation failed"):
                service.update(
                    "alpha",
                    ClientUpdate(
                        name="renamed",
                        authentication="otp",
                        credentials="replace",
                        username="bob",
                        password="new secret",
                    ),
                )

            self.assertEqual(config.read_bytes(), before)
            self.assertTrue((root / "clients/alpha/alpha.ovpn").is_file())
            self.assertFalse((root / "clients/renamed").exists())
            restored = service.credentials.get(
                json.loads(config.read_text(encoding="utf-8"))["clients"][0]["credential_ref"]
            )
            self.assertEqual(restored.password, "old secret")
            self.assertTrue((root / "generated/clients/alpha/compose.yaml").is_file())

    def test_imported_profile_configuration_cannot_be_replaced_by_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            with self.assertRaisesRegex(TunnelBoardError, "imported profile"):
                service.update_gateway(
                    "alpha", "password", {"gateway": "vpn.example"}
                )

    def test_remove_deletes_registration_files_and_generated_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            created, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
            )
            reference = created.credential_ref

            removed, warnings = service.remove("alpha")

            self.assertEqual(removed.name, "alpha")
            self.assertEqual(warnings, [])
            self.assertEqual(json.loads(config.read_text())["clients"], [])
            self.assertFalse((root / "clients/alpha").exists())
            self.assertFalse((root / "generated/clients/alpha").exists())
            self.assertIsNone(service.credentials.get(reference))

    def test_a_committed_removal_reports_leftover_trash_as_a_warning(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as temporary:
            _root, config, service = self.make_service(temporary)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret"))
            with patch.object(service.files, "purge", side_effect=OSError("busy")):
                removed, warnings = service.remove("alpha")
            self.assertEqual(removed.name, "alpha")
            self.assertIn("local trash", warnings[-1])
            self.assertEqual(json.loads(config.read_text())["clients"], [])

    def test_abandoned_staging_and_trash_are_swept(self):
        import os
        import time as time_module

        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            old = root / "data/staging/alpha-old"
            fresh = root / "data/trash/beta-fresh"
            old.mkdir(parents=True)
            fresh.mkdir(parents=True)
            (old / "profile.ovpn").write_text("x", encoding="utf-8")
            stale = time_module.time() - 3 * 24 * 60 * 60
            os.utime(old, (stale, stale))
            self.assertEqual(service.files.sweep(), 1)
            self.assertFalse(old.exists())
            self.assertTrue(fresh.exists())

    def test_disabled_entries_keep_their_index_and_fail_cleanly(self):
        from tunnelboard.clients import next_client_index
        from tunnelboard.organization import ConnectionOrganizationService

        with tempfile.TemporaryDirectory() as temporary:
            _root, config, _service = self.make_service(temporary)
            document = json.loads(config.read_text())
            document["clients"] = [
                {"name": "alpha", "index": 1, "enabled": False, "driver": "openvpn", "config": "alpha.ovpn", "routes": []}
            ]
            config.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(next_client_index(document), 2)
            organization = ConnectionOrganizationService(ConfigRepository(config))
            with self.assertRaisesRegex(TunnelBoardError, "disabled"):
                organization.set_favorite("alpha", True, organization.snapshot()["revision"])

    def test_remove_rolls_back_registration_and_files_when_generation_fails(self):
        calls = 0

        def fail_second_generation(settings, skip_host_checks):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise TunnelBoardError("generation failed")
            from tunnelboard.core import generate

            return generate(settings, skip_host_checks=skip_host_checks)

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_second_generation)
            created, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
            )
            reference = created.credential_ref
            before = config.read_bytes()

            with self.assertRaisesRegex(TunnelBoardError, "generation failed"):
                service.remove("alpha")

            self.assertEqual(config.read_bytes(), before)
            self.assertTrue((root / "clients/alpha/alpha.ovpn").is_file())
            self.assertTrue((root / "generated/clients/alpha/compose.yaml").is_file())
            self.assertEqual(service.credentials.get(reference).password, "secret")

    def test_remembering_credentials_never_deadlocks_with_a_repository_action(self):
        import threading

        class SlowStore(MemoryCredentialStore):
            def __init__(self):
                super().__init__()
                self.entered = threading.Event()
                self.release = threading.Event()

            def replace(self, reference, credential):
                if credential.username == "slow":
                    self.entered.set()
                    self.release.wait(5)
                super().replace(reference, credential)

        with tempfile.TemporaryDirectory() as temporary:
            store = SlowStore()
            _root, _config, service = self.make_service(temporary, credential_store=store)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            remember = threading.Thread(
                target=service.remember_credentials,
                args=("alpha", __import__("tunnelboard.credentials", fromlist=["VpnCredential"]).VpnCredential("slow", "secret")),
                daemon=True,
            )
            remember.start()
            self.assertTrue(store.entered.wait(5))

            def create_inside_action():
                with service.repository.action("connection_created"):
                    store.release.set()
                    service.create(ClientImport("bravo", "bravo.ovpn", PROFILE))

            creator = threading.Thread(target=create_inside_action, daemon=True)
            creator.start()
            creator.join(10)
            remember.join(10)
            self.assertFalse(creator.is_alive(), "creation deadlocked")
            self.assertFalse(remember.is_alive(), "saving credentials deadlocked")
            names = [item["name"] for item in service.repository.read()["clients"]]
            self.assertEqual(sorted(names), ["alpha", "bravo"])
            alpha = next(item for item in service.repository.read()["clients"] if item["name"] == "alpha")
            self.assertEqual(store.get(alpha["credential_ref"]).username, "slow")

    def test_remembering_credentials_keeps_a_concurrent_route_edit(self):
        from tunnelboard.credentials import VpnCredential

        with tempfile.TemporaryDirectory() as temporary:
            service_box = {}

            class EditingStore(MemoryCredentialStore):
                def replace(self, reference, credential):
                    super().replace(reference, credential)

                    def add_route(document):
                        document = json.loads(json.dumps(document))
                        document["clients"][0]["routes"] = [
                            {"type": "domain", "value": "app.example.com"}
                        ]
                        return document

                    service_box["service"].repository.mutate(add_route)

            _root, _config, service = self.make_service(
                temporary, credential_store=EditingStore()
            )
            service_box["service"] = service
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            service.remember_credentials("alpha", VpnCredential("alice", "secret"))
            entry = service.repository.read()["clients"][0]
            self.assertEqual(entry["routes"], [{"type": "domain", "value": "app.example.com"}])
            self.assertIsNotNone(entry.get("credential_ref"))

    def test_a_failed_replacing_import_keeps_the_previous_connection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            original, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "first secret")
            )
            failures = []

            def failing_generator(settings, **options):
                failures.append(True)
                raise TunnelBoardError("generation failed")

            service.generator = failing_generator
            with self.assertRaisesRegex(TunnelBoardError, "generation failed"):
                service.replace_with_import(
                    ClientImport("alpha", "alpha.ovpn", PROFILE, "bob", "second secret")
                )
            entry = service.repository.read()["clients"][0]
            self.assertEqual(entry["credential_ref"], original.credential_ref)
            self.assertEqual(service.credentials.get(original.credential_ref).username, "alice")
            self.assertTrue((root / "clients/alpha/alpha.ovpn").is_file())
            self.assertEqual(len(service.repository.read()["clients"]), 1)

    def test_a_replacing_import_swaps_the_entry_and_purges_the_old_material(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            original, _warnings = service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "first secret")
            )
            replaced, _warnings = service.replace_with_import(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "bob", "second secret")
            )
            self.assertNotEqual(replaced.credential_ref, original.credential_ref)
            self.assertEqual(service.credentials.get(replaced.credential_ref).username, "bob")
            self.assertIsNone(service.credentials.get(original.credential_ref))
            self.assertEqual(list((root / "data/trash").glob("*")) if (root / "data/trash").exists() else [], [])

    def test_editing_one_connection_keeps_the_runtime_of_running_ones(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []

            def generator(settings, **options):
                calls.append(options.get("preserve_runtime", ()))
                return []

            root, _config, service = self.make_service(temporary, generator=generator)
            service.running_clients = lambda settings: ("alpha",)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            service.create(ClientImport("bravo", "bravo.ovpn", PROFILE))
            service.remove("bravo")
            self.assertEqual(calls, [("alpha",), ("alpha",), ("alpha",)])

            def unknown(settings):
                raise TunnelBoardError("daemon busy")

            service.running_clients = unknown
            service.create(ClientImport("charlie", "charlie.ovpn", PROFILE))
            self.assertEqual(calls[-1], ("alpha", "charlie"))

    def test_remove_rejects_unknown_client_without_touching_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            before = config.read_bytes()

            with self.assertRaisesRegex(TunnelBoardError, "unknown client"):
                service.remove("missing")

            self.assertEqual(config.read_bytes(), before)
            self.assertFalse((root / "data/trash").exists())


if __name__ == "__main__":
    unittest.main()
