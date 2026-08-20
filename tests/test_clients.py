import json
import stat
import tempfile
import unittest
from pathlib import Path

from vpnhub.clients import ClientFileStore, ClientImport, ClientService, ClientUpdate
from vpnhub.errors import VpnHubError
from vpnhub.storage import ConfigRepository


BASE_CONFIG = {
    "sing_box": {
        "version": "1.13.14",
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
    def make_service(self, temporary, generator=None):
        root = Path(temporary)
        (root / "clients").mkdir()
        config = root / "clients.json"
        config.write_text(json.dumps(BASE_CONFIG), encoding="utf-8")
        arguments = {}
        if generator:
            arguments["generator"] = generator
        return root, config, ClientService(
            ConfigRepository(config), ClientFileStore(root), **arguments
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
            credentials = root / "clients/alpha/.env"
            self.assertTrue(profile.is_file())
            self.assertNotIn("secret value", profile.read_text(encoding="utf-8"))
            self.assertIn('VPN_PASSWORD="secret value"', credentials.read_text())
            self.assertEqual(stat.S_IMODE(credentials.stat().st_mode), 0o600)
            document = json.loads(config.read_text(encoding="utf-8"))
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

    def test_azure_profile_without_a_gateway_is_rejected_at_import(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            before = config.read_bytes()
            with self.assertRaisesRegex(VpnHubError, "no <fqdn>"):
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
            with self.assertRaisesRegex(VpnHubError, r"must use the \.xml extension"):
                service.create(
                    ClientImport("customer-a", "customer-a.ovpn", AZURE_PROFILE, driver="azure")
                )
            with self.assertRaisesRegex(VpnHubError, r"must use the \.ovpn extension"):
                service.create(ClientImport("alpha", "alpha.xml", PROFILE))

    def test_profile_with_missing_external_reference_is_rejected(self):
        profile = PROFILE + b"ca missing-ca.pem\n"
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            before = config.read_bytes()
            with self.assertRaisesRegex(VpnHubError, "missing file"):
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
            self.assertIn("ca /vpnhub/config/corp-ca.pem", normalized)
            self.assertIn("cert /vpnhub/config/client.crt", normalized)
            self.assertIn("key /vpnhub/config/client.key", normalized)
            self.assertTrue(
                (root / "generated/clients/alpha/config/client.key").is_file()
            )

    def test_external_bundle_rejects_unsafe_and_duplicate_names(self):
        profile = PROFILE + b"ca ca.pem\n"
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            with self.assertRaisesRegex(VpnHubError, "safe base name"):
                service.create(
                    ClientImport(
                        "alpha",
                        "alpha.ovpn",
                        profile,
                        support_files=(("../ca.pem", b"ca"),),
                    )
                )
            with self.assertRaisesRegex(VpnHubError, "duplicate bundle filename"):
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
            raise VpnHubError("generation failed")

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_generation)
            before = config.read_bytes()
            with self.assertRaisesRegex(VpnHubError, "generation failed"):
                service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            self.assertEqual(json.loads(config.read_bytes()), json.loads(before))
            self.assertFalse((root / "clients/alpha").exists())

    def test_credentials_must_be_complete_and_single_line(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            with self.assertRaisesRegex(VpnHubError, "both be provided"):
                service.create(ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", ""))
            with self.assertRaisesRegex(VpnHubError, "line breaks"):
                service.create(
                    ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "bad\nvalue")
                )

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
            credentials = root / "clients/customer-a/.env"
            before_credentials = credentials.read_bytes()

            updated, warnings = service.update_gateway(
                "customer-a",
                "saml",
                {"gateway": "vpn.example", "port": 443, "sso_port": 8020},
            )

            self.assertEqual(updated.authentication.value, "saml")
            self.assertEqual(updated.domains, ("service.internal.example",))
            self.assertEqual(updated.driver_options["sso_port"], 8020)
            self.assertEqual(credentials.read_bytes(), before_credentials)
            self.assertEqual(warnings, [])

    def test_gateway_configuration_update_rolls_back_on_generation_failure(self):
        calls = 0

        def fail_update(_settings, skip_host_checks):
            nonlocal calls
            self.assertTrue(skip_host_checks)
            calls += 1
            if calls > 1:
                raise VpnHubError("generation failed")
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

            with self.assertRaisesRegex(VpnHubError, "generation failed"):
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
            credentials = (root / "clients/renamed/.env").read_text(encoding="utf-8")
            self.assertIn('VPN_USERNAME="bob"', credentials)
            self.assertIn('VPN_PASSWORD="new secret"', credentials)
            self.assertNotIn("old secret", credentials)
            self.assertFalse((root / "generated/clients/alpha").exists())
            self.assertTrue((root / "generated/clients/renamed/compose.yaml").is_file())

    def test_connection_edit_can_remove_credentials_without_renaming(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _config, service = self.make_service(temporary)
            service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "secret")
            )

            service.update(
                "alpha",
                ClientUpdate(
                    name="alpha",
                    authentication="certificate",
                    credentials="remove",
                ),
            )

            self.assertFalse((root / "clients/alpha/.env").exists())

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

            self.assertEqual(updated.domains, ("service.internal.example",))
            self.assertTrue((root / "clients/alpha/alpha.ovpn").is_file())
            self.assertTrue((root / "clients/alpha/replacement.pem").is_file())
            self.assertFalse((root / "clients/alpha/old.pem").exists())
            credentials = (root / "clients/alpha/.env").read_text(encoding="utf-8")
            self.assertIn('VPN_USERNAME="alice"', credentials)
            self.assertIn('VPN_PASSWORD="secret"', credentials)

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
                raise VpnHubError("generation failed")
            from vpnhub.core import generate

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

            with self.assertRaisesRegex(VpnHubError, "generation failed"):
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
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            cleanup_calls = []

            with self.assertRaisesRegex(VpnHubError, "cannot perform"):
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
                raise VpnHubError("generation failed")
            from vpnhub.core import generate

            return generate(settings, skip_host_checks=skip_host_checks)

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_update)
            service.create(
                ClientImport("alpha", "alpha.ovpn", PROFILE, "alice", "old secret")
            )
            before = config.read_bytes()

            with self.assertRaisesRegex(VpnHubError, "generation failed"):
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
            credentials = (root / "clients/alpha/.env").read_text(encoding="utf-8")
            self.assertIn("old secret", credentials)
            self.assertNotIn("new secret", credentials)
            self.assertTrue((root / "generated/clients/alpha/compose.yaml").is_file())

    def test_imported_profile_configuration_cannot_be_replaced_by_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            _root, _config, service = self.make_service(temporary)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            with self.assertRaisesRegex(VpnHubError, "imported profile"):
                service.update_gateway(
                    "alpha", "password", {"gateway": "vpn.example"}
                )

    def test_remove_deletes_registration_files_and_generated_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))

            removed, warnings = service.remove("alpha")

            self.assertEqual(removed.name, "alpha")
            self.assertEqual(warnings, [])
            self.assertEqual(json.loads(config.read_text())["clients"], [])
            self.assertFalse((root / "clients/alpha").exists())
            self.assertFalse((root / "generated/clients/alpha").exists())

    def test_remove_rolls_back_registration_and_files_when_generation_fails(self):
        calls = 0

        def fail_second_generation(settings, skip_host_checks):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise VpnHubError("generation failed")
            from vpnhub.core import generate

            return generate(settings, skip_host_checks=skip_host_checks)

        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary, fail_second_generation)
            service.create(ClientImport("alpha", "alpha.ovpn", PROFILE))
            before = config.read_bytes()

            with self.assertRaisesRegex(VpnHubError, "generation failed"):
                service.remove("alpha")

            self.assertEqual(config.read_bytes(), before)
            self.assertTrue((root / "clients/alpha/alpha.ovpn").is_file())
            self.assertTrue((root / "generated/clients/alpha/compose.yaml").is_file())

    def test_remove_rejects_unknown_client_without_touching_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, config, service = self.make_service(temporary)
            before = config.read_bytes()

            with self.assertRaisesRegex(VpnHubError, "unknown client"):
                service.remove("missing")

            self.assertEqual(config.read_bytes(), before)
            self.assertFalse((root / "data/trash").exists())


if __name__ == "__main__":
    unittest.main()
