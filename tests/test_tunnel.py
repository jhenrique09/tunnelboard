# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The host adapter, the driver document it writes, and the Compose it renders."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tunnelboard.core import (
    Client,
    bootstrap_domains,
    build_driver_config,
    host_timezone,
    load_settings,
    parse_clients,
    render_driver_compose,
)
from tunnelboard.errors import TunnelBoardError, operator_message_of
from tunnelboard.images import record_store
from tunnelboard.runtime import RuntimeAdapter
from tunnelboard.tunnel import (
    DRIVER_AUTH_ERROR_CODES,
    TunnelAdapter,
    container_status_from_driver,
    operator_message,
    prepare_runtime_configuration,
    profile_endpoints,
    resolve_endpoints,
)
from tunnelboard_tunnel_contract import (
    CONTRACT_VERSION,
    ENDPOINT_ROLE_GATEWAY,
    ENDPOINT_ROLE_IDENTITY,
    AuthMethod,
    Challenge,
    Endpoint,
    ErrorCode,
    Observation,
    TunnelState,
)


PROFILE = """
client
dev tun
remote vpn.example 1194 udp
remote 203.0.113.20 443 tcp
<ca>
remote should-be-ignored 1
</ca>
"""


def observation(**overrides) -> Observation:
    values = {
        "state": TunnelState.CONNECTED,
        "kind": "openvpn",
        "client": "customer-a",
        "killswitch_active": True,
        "proxy_listening": True,
        "tunnel_interface": "tun0",
    }
    values.update(overrides)
    return Observation(**values)


class ClientConfigurationTest(unittest.TestCase):
    def parse(self, entry: dict) -> Client:
        base = {"name": "customer-a", "index": 1}
        return parse_clients([{**base, **entry}])[0]

    def test_the_old_type_field_is_refused_rather_than_mapped(self):
        # Reading it would resolve an old value to whatever this build's default
        # happens to be, which is right by accident at best.
        with self.assertRaises(TunnelBoardError) as raised:
            self.parse({"type": "openvpn", "config": "customer-a.ovpn"})
        self.assertIn("driver", str(raised.exception))

    def test_the_driver_defaults_when_none_is_declared(self):
        self.assertEqual(self.parse({"config": "customer-a.ovpn"}).driver, "openvpn")

    def test_a_driver_entry_is_authoritative(self):
        client = self.parse({"driver": "openvpn", "config": "customer-a.ovpn"})
        self.assertEqual(client.driver, "openvpn")

    def test_a_gateway_driver_needs_no_profile(self):
        client = self.parse(
            {
                "driver": "fortinet",
                "driver_config": {"gateway": "vpn.example"},
            }
        )
        self.assertIsNone(client.config)
        self.assertEqual(client.driver_options["gateway"], "vpn.example")

    def test_a_gateway_must_be_a_bare_host_with_a_valid_port(self):
        for gateway, port in (
            ("vpn.example.com:443", None),
            ("https://vpn.example.com", None),
            ("vpn example.com", None),
            ("vpn.example.com", "443"),
            ("vpn.example.com", 70000),
        ):
            options = {"gateway": gateway}
            if port is not None:
                options["port"] = port
            with self.subTest(gateway=gateway, port=port), self.assertRaises(TunnelBoardError):
                self.parse({"driver": "fortinet", "driver_config": options})

    def test_routes_that_cannot_work_are_refused(self):
        def route(kind, value):
            return {"driver": "openvpn", "config": "customer-a.ovpn", "routes": [{"type": kind, "value": value}]}

        for kind, value in (
            ("ip", "fe80::1%en0"),
            ("ip", "::ffff:10.0.0.1"),
            ("network", "0.0.0.0/0"),
            ("ip", "127.0.0.1"),
            ("network", "224.0.0.0/4"),
            ("network", "169.254.0.0/16"),
            ("network", "198.18.0.0/16"),
        ):
            with self.subTest(value=value), self.assertRaises(TunnelBoardError):
                self.parse(route(kind, value))
        with self.assertRaisesRegex(TunnelBoardError, "own gateway"):
            self.parse(
                {
                    "driver": "fortinet",
                    "driver_config": {"gateway": "203.0.113.10"},
                    "routes": [{"type": "network", "value": "203.0.113.0/24"}],
                }
            )
        import ipaddress

        from tunnelboard.core import validate_routes_outside_tun

        with self.assertRaisesRegex(TunnelBoardError, "tun_address"):
            validate_routes_outside_tun(
                (self.parse(route("network", "172.16.255.0/24")),),
                ipaddress.ip_interface("172.16.255.253/30"),
            )
        client = self.parse(route("domain", "*.bücher.example"))
        self.assertEqual(client.routes[0].value, "*.xn--bcher-kva.example")

    def test_the_saml_sign_in_url_brackets_an_ipv6_gateway(self):
        client = self.parse(
            {
                "driver": "fortinet",
                "authentication": "saml",
                "driver_config": {"gateway": "2001:db8::1", "port": 10443},
            }
        )
        self.assertEqual(
            TunnelAdapter().sign_in_url(client),
            "https://[2001:db8::1]:10443/remote/saml/start?redirect=1",
        )

    def test_pangolin_is_configured_by_an_https_server_url(self):
        client = self.parse(
            {
                "driver": "pangolin",
                "driver_config": {"endpoint": "https://pangolin.example"},
            }
        )
        self.assertIs(client.authentication, AuthMethod.DEVICE)
        self.assertIsNone(client.config)
        self.assertEqual(
            client.driver_options["endpoint"], "https://pangolin.example"
        )

    def test_pangolin_rejects_a_login_page_instead_of_a_server_origin(self):
        with self.assertRaisesRegex(TunnelBoardError, "HTTPS URL"):
            self.parse(
                {
                    "driver": "pangolin",
                    "driver_config": {
                        "endpoint": "https://pangolin.example/auth/login/device"
                    },
                }
            )

    def test_a_gateway_driver_that_is_given_a_profile_is_refused(self):
        with self.assertRaises(TunnelBoardError) as raised:
            self.parse(
                {
                    "driver": "fortinet",
                    "config": "a.ovpn",
                    "driver_config": {"gateway": "vpn.example"},
                }
            )
        self.assertIn("imported profile", str(raised.exception))

    def test_a_required_driver_option_is_enforced(self):
        with self.assertRaises(TunnelBoardError) as raised:
            self.parse({"driver": "fortinet", "driver_config": {}})
        self.assertIn("gateway", str(raised.exception))

    def test_fortinet_saml_defaults_its_gateway_callback_port(self):
        defaulted = self.parse(
            {
                "driver": "fortinet",
                "authentication": "saml",
                "driver_config": {"gateway": "vpn.example"},
            }
        )
        self.assertEqual(defaulted.driver_options["sso_port"], 8020)

        overridden = self.parse(
            {
                "driver": "fortinet",
                "authentication": "saml",
                "driver_config": {"gateway": "vpn.example", "sso_port": 8021},
            }
        )
        self.assertEqual(overridden.driver_options["sso_port"], 8021)

    def test_fortinet_saml_rejects_an_invalid_callback_port_override(self):
        for port in (0, 65536, "8020", True):
            with self.subTest(port=port), self.assertRaisesRegex(
                TunnelBoardError, "sso_port"
            ):
                self.parse(
                    {
                        "driver": "fortinet",
                        "authentication": "saml",
                        "driver_config": {
                            "gateway": "vpn.example",
                            "sso_port": port,
                        },
                    }
                )

    def test_fortinet_reconnect_interval_is_validated_for_every_authentication(self):
        accepted = self.parse(
            {
                "driver": "fortinet",
                "driver_config": {
                    "gateway": "vpn.example",
                    "persistent_interval": 0,
                },
            }
        )
        self.assertEqual(accepted.driver_options["persistent_interval"], 0)

        for interval in (-1, 61, "5", True):
            with self.subTest(interval=interval), self.assertRaisesRegex(
                TunnelBoardError, "persistent_interval"
            ):
                self.parse(
                    {
                        "driver": "fortinet",
                        "driver_config": {
                            "gateway": "vpn.example",
                            "persistent_interval": interval,
                        },
                    }
                )

    def test_an_authentication_method_outside_the_driver_is_refused(self):
        with self.assertRaises(TunnelBoardError):
            self.parse(
                {
                    "driver": "openvpn",
                    "config": "customer-a.ovpn",
                    "authentication": "saml",
                }
            )

    def test_a_profile_driver_still_requires_a_matching_suffix(self):
        with self.assertRaises(TunnelBoardError):
            self.parse({"driver": "openvpn", "config": "customer-a.conf"})


class DriverDocumentTest(unittest.TestCase):
    def client(self, **overrides) -> Client:
        base = {
            "name": "customer-a",
            "index": 1,
            "driver": "fortinet",
            "driver_config": {"gateway": "vpn.example", "port": 443},
            "authentication": "saml",
        }
        base.update(overrides)
        base.setdefault("driver_config", {}).setdefault("sso_port", 8020)
        return parse_clients([base])[0]

    def test_the_document_never_has_a_place_for_a_secret(self):
        payload = build_driver_config(self.client()).to_dict()
        self.assertNotIn("password", json.dumps(payload))
        self.assertEqual(payload["contract_version"], CONTRACT_VERSION)

    def test_the_internal_dns_server_becomes_the_in_tunnel_health_probe(self):
        client = self.client(
            internal_dns="10.20.0.10",
            routes=[{"type": "network", "value": "10.20.0.0/24"}],
        )
        payload = build_driver_config(client).to_dict()
        self.assertEqual(payload["internal_probe"], {"host": "10.20.0.10", "port": 53})

    def test_a_client_without_internal_dns_declares_no_probe(self):
        self.assertIsNone(build_driver_config(self.client()).to_dict()["internal_probe"])

    def test_resolved_endpoints_reach_the_document(self):
        payload = build_driver_config(
            self.client(), [Endpoint("203.0.113.10", 443)]
        ).to_dict()
        self.assertEqual(payload["endpoints"][0]["address"], "203.0.113.10")

    def test_a_profile_driver_names_its_profile_in_the_options(self):
        client = parse_clients(
            [
                {
                    "name": "customer-a",
                    "index": 1,
                    "driver": "openvpn",
                    "config": "customer-a.ovpn",
                }
            ]
        )[0]
        self.assertEqual(
            build_driver_config(client).to_dict()["options"]["profile"],
            "customer-a.ovpn",
        )


class EndpointResolutionTest(unittest.TestCase):
    def test_every_remote_is_read_with_its_port_and_protocol(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text(PROFILE, encoding="utf-8")
        self.assertEqual(
            profile_endpoints(profile),
            (("vpn.example", 1194, "udp"), ("203.0.113.20", 443, "tcp")),
        )

    def test_directives_inside_an_inline_block_are_not_endpoints(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text(PROFILE, encoding="utf-8")
        self.assertNotIn(
            "should-be-ignored", [host for host, _, _ in profile_endpoints(profile)]
        )

    def test_global_proto_port_and_rport_apply_wherever_they_appear(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text(
            "client\nremote vpn.example.com\nremote 203.0.113.5 1195 udp # backup\n"
            "proto tcp-client\nport 443\n",
            encoding="utf-8",
        )
        self.assertEqual(
            profile_endpoints(profile),
            (("vpn.example.com", 443, "tcp"), ("203.0.113.5", 1195, "udp")),
        )
        profile.write_text("client\nrport 8443\nport 443\nremote vpn.example.com\n", encoding="utf-8")
        self.assertEqual(profile_endpoints(profile), (("vpn.example.com", 8443, "udp"),))

    def test_remotes_inside_connection_blocks_use_block_values_first(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text(
            "client\nproto tcp\n"
            "<connection>\nremote vpn.example.com 443\n</connection>\n"
            "<connection>\nremote vpn.example.net\nproto udp\nport 1195\n</connection>\n"
            "<ca>\nremote should-be-ignored 1\n</ca>\n",
            encoding="utf-8",
        )
        self.assertEqual(
            profile_endpoints(profile),
            (("vpn.example.com", 443, "tcp"), ("vpn.example.net", 1195, "udp")),
        )

    def test_a_profile_with_remotes_only_in_connection_blocks_is_normalized(self):
        from tunnelboard.core import normalize_openvpn_profile

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text(
            "client\n<connection>\nremote 203.0.113.5 443 tcp\n</connection>\n",
            encoding="utf-8",
        )
        normalize_openvpn_profile(profile, directory / "out.ovpn", directory)
        self.assertIn("remote 203.0.113.5 443 tcp", (directory / "out.ovpn").read_text())

    def test_normalisation_replaces_only_the_rewritten_argument(self):
        from tunnelboard.core import normalize_openvpn_profile, parse_clients

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "certs").mkdir()
        (directory / "certs/ca.crt").write_text("ca", encoding="utf-8")
        (directory / "my key.pem").write_text("key", encoding="utf-8")
        profile = directory / "a.ovpn"
        profile.write_text(
            "client\n"
            "remote vpn.example.com 1194 udp # primary\n"
            "ca certs/ca.crt   # authority\n"
            'key "my key.pem" # quoted\n',
            encoding="utf-8",
        )
        normalize_openvpn_profile(
            profile,
            directory / "out.ovpn",
            directory,
            remote_resolver=lambda _host: ("192.0.2.10",),
        )
        self.assertEqual(
            (directory / "out.ovpn").read_text(encoding="utf-8").splitlines()[1:],
            [
                "remote 192.0.2.10 1194 udp # primary",
                "ca /tunnelboard/config/certs/ca.crt   # authority",
                "key '/tunnelboard/config/my key.pem' # quoted",
            ],
        )

        for path in ("C:/keys/ca.crt", "C:ca.crt", "keys\\\\ca.crt", "/etc/ca.crt"):
            with self.subTest(path=path):
                profile.write_text(f"remote 192.0.2.10\nca {path}\n", encoding="utf-8")
                with self.assertRaisesRegex(TunnelBoardError, "non-portable path"):
                    normalize_openvpn_profile(profile, directory / "out.ovpn", directory)

        with self.assertRaisesRegex(TunnelBoardError, "directly in the client directory"):
            parse_clients(
                [{"name": "alpha", "index": 1, "driver": "openvpn", "config": "sub/alpha.ovpn", "routes": []}]
            )

    def test_a_profile_without_a_remote_is_refused(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text("client\ndev tun\n", encoding="utf-8")
        with self.assertRaises(TunnelBoardError):
            profile_endpoints(profile)


class RuntimePreparationTest(unittest.TestCase):
    """The firewall must be given the addresses that are current at start time."""

    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "clients").mkdir()
        (self.root / "clients.json").write_text(
            json.dumps(
                {
                    "sing_box": {
                        "version": "1.14.10",
                        "tun_address": "172.19.0.1/30",
                        "public_dns": "https://1.1.1.1/dns-query",
                        "clash_api": "127.0.0.1:9090",
                    },
                    "clients": [
                        {
                            "name": "customer-a",
                            "index": 1,
                            "driver": "fortinet",
                            "authentication": "saml",
                            "driver_config": {
                                "gateway": "vpn.example",
                                "port": 443,
                                "sso_port": 8020,
                            },
                            "internal_dns": "10.20.0.10",
                            "routes": [
                                {"type": "network", "value": "10.20.0.0/24"}
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.settings = load_settings(self.root / "clients.json")
        self.client = self.settings.clients[0]
        self.destination = self.root / "generated/clients/customer-a/config"
        self.destination.mkdir(parents=True)

    def test_the_gateway_is_resolved_into_endpoint_holes(self):
        prepare_runtime_configuration(
            self.settings, self.client, lambda _host: ["203.0.113.10"]
        )
        document = json.loads((self.destination / "driver.json").read_text())
        self.assertEqual(
            document["endpoints"],
            [{"address": "203.0.113.10", "port": 443, "protocol": "tcp", "role": "gateway"}],
        )

    def test_the_openvpn_profile_and_kill_switch_share_one_lookup(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "clients/alpha").mkdir(parents=True)
        (root / "clients/alpha/alpha.ovpn").write_text(
            "client\nremote vpn.example.com 1194 udp\n", encoding="utf-8"
        )
        (root / "clients.json").write_text(
            json.dumps(
                {
                    "sing_box": {
                        "version": "1.14.10",
                        "tun_address": "172.19.0.1/30",
                        "public_dns": "https://1.1.1.1/dns-query",
                        "clash_api": "127.0.0.1:9090",
                    },
                    "clients": [
                        {"name": "alpha", "index": 1, "driver": "openvpn", "config": "alpha.ovpn", "routes": []}
                    ],
                }
            ),
            encoding="utf-8",
        )
        settings = load_settings(root / "clients.json")
        (root / "generated/clients/alpha/config").mkdir(parents=True)
        answers = iter((["203.0.113.10"], ["203.0.113.99"]))

        prepare_runtime_configuration(settings, settings.clients[0], lambda _host: next(answers))

        config = root / "generated/clients/alpha/config"
        self.assertIn("remote 203.0.113.10 1194 udp", (config / "alpha.ovpn").read_text())
        self.assertEqual(
            json.loads((config / "driver.json").read_text())["endpoints"],
            [{"address": "203.0.113.10", "port": 1194, "protocol": "udp", "role": "gateway"}],
        )

    def test_the_transport_record_matches_the_kill_switch_answers(self):
        answers = iter((["203.0.113.10"], ["203.0.113.99"]))

        prepare_runtime_configuration(
            self.settings, self.client, lambda _host: next(answers)
        )

        document = json.loads((self.destination / "driver.json").read_text())
        record = json.loads(
            (self.root / "generated/clients/customer-a/transport.json").read_text()
        )
        # One lookup serves both, so a second, different answer is never recorded.
        self.assertEqual(document["endpoints"][0]["address"], "203.0.113.10")
        self.assertEqual(record["addresses"], ["203.0.113.10"])
        self.assertFalse(record["discovered_at_runtime"])
        # The record is host-only state beside, not inside, the mounted directory.
        self.assertFalse((self.destination / "transport.json").exists())

    def test_a_pangolin_origin_is_resolved_without_its_url_syntax(self):
        client = self.client.__class__(
            **{
                **self.client.__dict__,
                "driver": "pangolin",
                "authentication": AuthMethod.DEVICE,
                "driver_options": {"endpoint": "https://pangolin.example"},
            }
        )
        seen: list[str] = []

        endpoints = resolve_endpoints(
            self.settings,
            client,
            lambda host: seen.append(host) or ["203.0.113.30"],
        )

        self.assertEqual(seen, ["pangolin.example"])
        self.assertEqual(endpoints, (Endpoint("203.0.113.30", 443, "tcp"),))

    def test_a_gateway_that_does_not_resolve_stops_the_start(self):
        # Starting anyway would mean a kill switch with nothing to allow, which is
        # a tunnel that cannot connect and a failure with a confusing cause.
        with self.assertRaises(TunnelBoardError):
            prepare_runtime_configuration(self.settings, self.client, lambda _host: [])

    def test_a_missing_generated_tree_is_written_rather_than_demanded(self):
        # Everything under it is derived, so a start regenerates it instead of
        # failing with an instruction to run `gen`.
        import shutil

        shutil.rmtree(self.root / "generated")
        prepare_runtime_configuration(
            self.settings, self.client, lambda _host: ["203.0.113.10"]
        )
        self.assertTrue((self.destination / "driver.json").is_file())
        compose = self.root / "generated/clients/customer-a/compose.yaml"
        self.assertIn("container_name: tunnelboard-customer-a", compose.read_text())
        resolver = self.root / "generated/clients/customer-a/resolv.conf"
        self.assertEqual(resolver.stat().st_mode & 0o777, 0o666)
        # The generated tree holds client profiles and stays private, exactly as the
        # full generator leaves it.
        self.assertEqual((self.root / "generated").stat().st_mode & 0o777, 0o700)

    def test_the_container_can_read_its_files_inside_the_private_tree(self):
        # Docker's container root owns none of these files and has no DAC_OVERRIDE.
        keys = self.destination / "keys"
        keys.mkdir(parents=True, mode=0o700)
        (keys / "client.key").write_text("fixture", encoding="utf-8")
        (keys / "client.key").chmod(0o600)

        prepare_runtime_configuration(
            self.settings, self.client, lambda _host: ["203.0.113.10"]
        )

        mounted = [self.destination, *self.destination.rglob("*")]
        self.assertIn(self.destination / "driver.json", mounted)
        self.assertIn(keys / "client.key", mounted)
        for path in mounted:
            with self.subTest(path=path.relative_to(self.root)):
                self.assertEqual(
                    path.stat().st_mode & 0o777, 0o755 if path.is_dir() else 0o644
                )
        self.assertEqual((self.root / "generated").stat().st_mode & 0o777, 0o700)

    def test_a_symlink_cannot_be_mounted_as_the_container_resolver(self):
        output = self.root / "generated/clients/customer-a"
        resolver = output / "resolv.conf"
        resolver.symlink_to(self.root / "clients.json")

        with self.assertRaisesRegex(TunnelBoardError, "not a regular file"):
            prepare_runtime_configuration(
                self.settings, self.client, lambda _host: ["203.0.113.10"]
            )

    def test_a_literal_address_needs_no_resolver(self):
        settings = load_settings(self.root / "clients.json")
        client = settings.clients[0].__class__(
            **{
                **settings.clients[0].__dict__,
                "driver_options": {"gateway": "203.0.113.9", "port": 443},
            }
        )
        endpoints = resolve_endpoints(settings, client, lambda _host: [])
        self.assertEqual(endpoints[0].address, "203.0.113.9")


AZURE_XML = (
    "<AzVpnProfile><fqdn>azuregateway-11111111-2222-3333-4444-555555555555-a"
    ".vpn.azure.com</fqdn><transportprotocol>TCP</transportprotocol>"
    "<serversecret>" + "ab" * 256 + "</serversecret>"
    "<tenant>https://login.microsoftonline.com/t</tenant>"
    "<audience>aud</audience></AzVpnProfile>"
)


class AzureEndpointTest(unittest.TestCase):
    """The kill switch needs the gateway address before any name can be resolved."""

    def profile(self, raw: str) -> Path:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = directory / "azurevpnconfig.xml"
        path.write_text(raw, encoding="utf-8")
        return path

    def test_the_gateway_is_read_from_the_vendor_profile(self):
        from tunnelboard.tunnel import azure_endpoint

        host, port, protocol = azure_endpoint(self.profile(AZURE_XML))
        self.assertTrue(host.startswith("azuregateway-"))
        self.assertEqual((port, protocol), (443, "tcp"))

    def test_the_entra_token_service_is_a_pre_tunnel_endpoint(self):
        from tunnelboard.tunnel import azure_endpoints

        self.assertEqual(
            azure_endpoints(self.profile(AZURE_XML))[1],
            ("login.microsoftonline.com", 443, "tcp"),
        )

    def test_azure_gateway_and_identity_service_are_direct_bootstrap_domains(self):
        client = parse_clients(
            [
                {
                    "name": "azure",
                    "index": 4,
                    "driver": "azure",
                    "config": "azurevpnconfig.xml",
                    "routes": [
                        {"type": "domain", "value": "*.vpn.azure.com"},
                        {"type": "domain", "value": "*.microsoftonline.com"},
                    ],
                }
            ]
        )[0]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = root / "clients/azure/azurevpnconfig.xml"
        profile.parent.mkdir(parents=True)
        profile.write_text(AZURE_XML, encoding="utf-8")

        class Stub:
            source = root / "clients.json"
            clients = (client,)

        self.assertEqual(
            bootstrap_domains(Stub()),
            (
                "azuregateway-11111111-2222-3333-4444-555555555555-a.vpn.azure.com",
                "login.microsoftonline.com",
            ),
        )

    def test_a_udp_profile_is_read_as_udp(self):
        from tunnelboard.tunnel import azure_endpoint

        raw = AZURE_XML.replace("TCP", "UDP")
        self.assertEqual(azure_endpoint(self.profile(raw))[2], "udp")

    def test_a_profile_without_a_gateway_is_refused(self):
        from tunnelboard.tunnel import azure_endpoint

        with self.assertRaises(TunnelBoardError):
            azure_endpoint(self.profile("<AzVpnProfile></AzVpnProfile>"))

    def test_a_profile_without_an_entra_tenant_is_refused(self):
        from tunnelboard.tunnel import azure_endpoints

        raw = AZURE_XML.replace(
            "<tenant>https://login.microsoftonline.com/t</tenant>", ""
        )
        with self.assertRaises(TunnelBoardError):
            azure_endpoints(self.profile(raw))

    def test_the_azure_endpoint_reaches_the_resolved_hole(self):
        client = parse_clients(
            [
                {
                    "name": "azure",
                    "index": 4,
                    "driver": "azure",
                    "config": "azurevpnconfig.xml",
                }
            ]
        )[0]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "clients" / "azure").mkdir(parents=True)
        (root / "clients" / "azure" / "azurevpnconfig.xml").write_text(
            AZURE_XML, encoding="utf-8"
        )

        class Stub:
            source = root / "clients.json"

        def resolver(host: str) -> list[str]:
            return [
                "203.0.113.7"
                if host.startswith("azuregateway-")
                else "203.0.113.8"
            ]

        endpoints = resolve_endpoints(Stub(), client, resolver)
        # Both are kill-switch holes; only the gateway carries the tunnel, and the
        # Entra token service is handed over as identity so the driver dials these
        # addresses rather than resolving the name again.
        self.assertEqual(
            endpoints,
            (
                Endpoint("203.0.113.7", 443, "tcp", ENDPOINT_ROLE_GATEWAY),
                Endpoint("203.0.113.8", 443, "tcp", ENDPOINT_ROLE_IDENTITY),
            ),
        )


class HostTimezoneTest(unittest.TestCase):
    def test_an_iana_name_is_recovered_from_the_localtime_link(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        zone = root / "zoneinfo" / "Etc" / "UTC"
        zone.parent.mkdir(parents=True)
        zone.touch()
        localtime = root / "localtime"
        localtime.symlink_to(zone)

        self.assertEqual(
            host_timezone(
                environment={},
                localtime_path=localtime,
                timezone_path=root / "missing-timezone",
            ),
            "Etc/UTC",
        )

    def test_a_fixed_offset_is_used_when_no_timezone_name_is_available(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        current = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=-3)))

        self.assertEqual(
            host_timezone(
                environment={},
                localtime_path=root / "missing-localtime",
                timezone_path=root / "missing-timezone",
                current=current,
            ),
            "<UTC-0300>3",
        )


class ComposeRenderingTest(unittest.TestCase):
    def client(self, **overrides) -> Client:
        base = {
            "name": "customer-a",
            "index": 3,
            "driver": "fortinet",
            "authentication": "saml",
            "driver_config": {"gateway": "vpn.example", "sso_port": 8020},
        }
        base.update(overrides)
        return parse_clients([base])[0]

    def test_the_endpoint_is_published_on_loopback_only(self):
        rendered = render_driver_compose(self.client())
        self.assertIn('"127.0.0.1:1083:1080/tcp"', rendered)
        self.assertNotIn("0.0.0.0", rendered)

    def test_the_host_timezone_is_passed_to_the_driver(self):
        rendered = render_driver_compose(self.client(), timezone_name="Etc/UTC")
        self.assertIn('TZ: "Etc/UTC"', rendered)

    def test_every_capability_is_dropped_before_any_is_added(self):
        rendered = render_driver_compose(self.client())
        self.assertIn("cap_drop:\n      - ALL", rendered)
        self.assertIn("- NET_ADMIN", rendered)
        # Only the separate diagnostics container needs raw sockets.
        self.assertNotIn("NET_RAW", rendered)

    def test_a_driver_only_receives_the_devices_it_documents(self):
        fortinet = render_driver_compose(self.client())
        self.assertIn('"c 108:* rmw"', fortinet)
        self.assertNotIn("/dev/net/tun", fortinet)

        openvpn = render_driver_compose(
            self.client(driver="openvpn", config="customer-a.ovpn",
                        authentication="password", driver_config={})
        )
        self.assertIn("/dev/net/tun:/dev/net/tun", openvpn)
        self.assertNotIn("device_cgroup_rules", openvpn)

    def test_selinux_hosts_label_the_mounts_and_the_device(self):
        openvpn = self.client(driver="openvpn", config="customer-a.ovpn",
                              authentication="password", driver_config={})
        rendered = render_driver_compose(openvpn, selinux=True)
        self.assertIn("- ./config:/tunnelboard/config:ro,Z\n", rendered)
        self.assertIn("- ./resolv.conf:/etc/resolv.conf:rw,z\n", rendered)
        self.assertIn(
            "    security_opt:\n      - no-new-privileges:true\n"
            "      - label=type:container_engine_t\n",
            rendered,
        )
        # Confinement is never switched off, and a driver without a host device
        # keeps the default type.
        self.assertNotIn("label=disable", rendered)
        self.assertNotIn("label=", render_driver_compose(self.client(), selinux=True))

    def test_other_hosts_get_no_selinux_options(self):
        rendered = render_driver_compose(
            self.client(driver="openvpn", config="customer-a.ovpn",
                        authentication="password", driver_config={}),
            selinux=False,
        )
        self.assertIn("- ./config:/tunnelboard/config:ro\n", rendered)
        self.assertIn("- ./resolv.conf:/etc/resolv.conf:rw\n", rendered)
        self.assertNotIn("label=", rendered)

    def test_nothing_is_ever_privileged(self):
        for client in (self.client(),):
            self.assertNotIn("privileged", render_driver_compose(client))

    def test_the_sign_in_callback_port_is_published_only_for_saml(self):
        self.assertIn('"127.0.0.1:8020:8020/tcp"', render_driver_compose(self.client()))
        password = self.client(
            authentication="password",
            driver_config={"gateway": "vpn.example", "username": "ana"},
        )
        self.assertNotIn("8020", render_driver_compose(password))

    def test_the_entra_redirect_port_is_published_for_an_azure_connection(self):
        # Fixed by the Microsoft application registration, so it is published rather
        # than chosen, and two Azure sign-ins cannot run at once.
        azure = parse_clients(
            [
                {
                    "name": "azure",
                    "index": 5,
                    "driver": "azure",
                    "config": "azurevpnconfig.xml",
                }
            ]
        )[0]
        self.assertIn('"127.0.0.1:2023:2023/tcp"', render_driver_compose(azure))

    def test_the_health_check_asks_the_driver_rather_than_the_process(self):
        rendered = render_driver_compose(self.client())
        self.assertIn('"tunnelboard-driver", "health"', rendered)

    def test_the_root_filesystem_is_read_only(self):
        self.assertIn("read_only: true", render_driver_compose(self.client()))

    def test_the_configuration_mount_is_read_only(self):
        self.assertIn("./config:/tunnelboard/config:ro", render_driver_compose(self.client()))

    def test_every_container_hostname_matches_its_stable_container_name(self):
        rendered = render_driver_compose(self.client())
        self.assertIn("container_name: tunnelboard-customer-a", rendered)
        self.assertIn("hostname: tunnelboard-customer-a", rendered)

    def test_only_pangolin_mounts_persistent_driver_state(self):
        pangolin = self.client(
            driver="pangolin",
            authentication="device",
            driver_config={"endpoint": "https://pangolin.example"},
        )
        rendered = render_driver_compose(pangolin)
        self.assertIn("driver-state:/tunnelboard/state:rw", rendered)
        self.assertIn('name: "tunnelboard-pangolin-3-state"', rendered)

        self.assertNotIn("driver-state", render_driver_compose(self.client()))


TRUSTED_IMAGE = "sha256:" + "e" * 64


class StubSettings:
    """Only what the adapter reads: the runtime, and where local state lives."""

    container_runtime = "docker"

    def __init__(self, root: Path) -> None:
        self.source = root / "clients.json"


class FakeRuntimeResolver:
    def __init__(self) -> None:
        self.adapter = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")

    def __call__(self, _preference: str) -> RuntimeAdapter:
        return self.adapter


class TunnelAdapterTest(unittest.TestCase):
    def settings(self, *, trusted: bool = True) -> StubSettings:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        if trusted:
            record_store(root).record("fortinet", TRUSTED_IMAGE)
        return StubSettings(root)

    def adapter(self, returncode: int = 0, stdout: str = "", stderr: str = "",
                *, image: str = TRUSTED_IMAGE, project: str = "tunnelboard-customer-a",
                release_image_ids=None):
        self.calls: list[dict] = []
        inspection = json.dumps(
            {
                "state": {"Running": True},
                "image": image,
                "labels": {"com.docker.compose.project": project},
            }
        )

        def runner(arguments, *, stdin=None, timeout=None):
            self.calls.append({"arguments": list(arguments), "stdin": stdin})
            if "inspect" in arguments:
                return subprocess.CompletedProcess(arguments, 0, inspection, "")
            return subprocess.CompletedProcess(arguments, returncode, stdout, stderr)

        return TunnelAdapter(
            runner=runner,
            runtime_resolver=FakeRuntimeResolver(),
            release_image_ids=release_image_ids,
        )

    def client(self) -> Client:
        return parse_clients(
            [
                {
                    "name": "customer-a",
                    "index": 1,
                    "driver": "fortinet",
                    "authentication": "saml",
                    "driver_config": {
                        "gateway": "vpn.example",
                        "port": 443,
                        "sso_port": 8020,
                    },
                }
            ]
        )[0]

    def openvpn_client(self) -> Client:
        return parse_clients(
            [{"name": "plain", "index": 2, "driver": "openvpn", "config": "plain.ovpn"}]
        )[0]

    def test_status_is_read_as_typed_json(self):
        adapter = self.adapter(stdout=json.dumps(observation().to_dict()))
        status = adapter.status(self.settings(), self.client())
        self.assertTrue(status.reachable)
        self.assertIs(status.observation.state, TunnelState.CONNECTED)

    def test_only_a_container_the_runtime_calls_ended_is_stopped(self):
        for state, returncode, expected in (
            ("exited", 0, True),
            ("dead", 0, True),
            ("running", 0, False),
            ("restarting", 0, False),
            ("exited", 1, False),
        ):
            with self.subTest(state=state, returncode=returncode):
                adapter = self.adapter()
                adapter.runner = lambda arguments, **_options: (
                    subprocess.CompletedProcess(
                        arguments, returncode, json.dumps({"state": {"Status": state}}), ""
                    )
                )
                self.assertIs(adapter.stopped(self.settings(), self.client()), expected)

    def test_a_challenge_starting_with_a_dash_reaches_the_driver(self):
        challenge = "-" + "c" * 21
        adapter = self.adapter()
        adapter.submit_auth(self.settings(), self.client(), challenge, {"password": "x"})
        adapter.cancel_auth(self.settings(), self.client(), challenge)
        commands = [
            call["arguments"][call["arguments"].index("tunnelboard-driver") + 1 :]
            for call in self.calls
            if "tunnelboard-driver" in call["arguments"]
        ]
        self.assertEqual([command[0] for command in commands], ["auth-submit", "auth-cancel"])
        for command in commands:
            # `--challenge -ccc` would leave the driver's parser without a value.
            self.assertEqual(command[1:], [f"--challenge={challenge}"])

    def test_the_status_command_is_an_argument_array(self):
        adapter = self.adapter(stdout=json.dumps(observation().to_dict()))
        adapter.status(self.settings(), self.client())
        arguments = self.calls[-1]["arguments"]
        self.assertEqual(arguments[:3], ["/usr/bin/docker", "exec", "tunnelboard-customer-a"])
        self.assertIn("tunnelboard-driver", arguments)

    def test_an_unreachable_driver_is_reported_rather_than_raised(self):
        adapter = self.adapter(
            returncode=1,
            stderr='{"code": "control.status.unavailable", "arguments": {}}',
        )
        status = adapter.status(self.settings(), self.client())
        self.assertFalse(status.reachable)
        self.assertEqual(status.error, "control.status.unavailable")

    def test_an_unusable_wire_format_is_refused_rather_than_guessed(self):
        payload = observation().to_dict()
        payload["contract_version"] = "99"
        adapter = self.adapter(stdout=json.dumps(payload))
        status = adapter.status(self.settings(), self.client())
        self.assertFalse(status.reachable)
        self.assertIn("unusable status", status.error)

    def test_an_answer_travels_on_stdin_and_never_in_the_argument_list(self):
        adapter = self.adapter(stdout='{"accepted": true}')
        adapter.submit_auth(self.settings(), self.client(), "c" * 22, {"password": "hunter2"})
        call = self.calls[-1]
        self.assertIn("hunter2", call["stdin"])
        self.assertNotIn("hunter2", " ".join(call["arguments"]))
        self.assertIn("-i", call["arguments"])

    def test_a_rejected_answer_raises_with_the_sanitized_reason(self):
        adapter = self.adapter(
            returncode=1,
            stderr='{"code": "control.auth.expired", "arguments": {}}',
        )
        with self.assertRaises(TunnelBoardError) as raised:
            adapter.submit_auth(self.settings(), self.client(), "c" * 22, {"password": "x"})
        self.assertEqual(str(raised.exception), "control.auth.expired")

    def test_a_known_driver_refusal_carries_its_code_to_the_operator(self):
        for code in ("control.auth.invalid_response", "control.auth.failed"):
            with self.subTest(code=code):
                adapter = self.adapter(
                    returncode=1, stderr=json.dumps({"code": code, "arguments": {}})
                )
                with self.assertRaises(TunnelBoardError) as raised:
                    adapter.submit_auth(
                        self.settings(), self.client(), "c" * 22, {"password": "x"}
                    )
                message = operator_message_of(raised.exception)
                self.assertIsNotNone(message)
                self.assertEqual(message.code, code)
                self.assertEqual(dict(message.arguments), {})

    def test_a_cancellation_refusal_carries_its_code_to_the_operator(self):
        adapter = self.adapter(
            returncode=1, stderr='{"code": "control.auth.not_pending", "arguments": {}}'
        )
        with self.assertRaises(TunnelBoardError) as raised:
            adapter.cancel_auth(self.settings(), self.client(), "c" * 22)
        self.assertEqual(
            operator_message_of(raised.exception).code, "control.auth.not_pending"
        )

    def test_an_unknown_driver_code_stays_the_generic_error(self):
        for stderr in (
            '{"code": "control.auth.unheard_of", "arguments": {}}',
            '{"code": "error.internal", "arguments": {}}',
            "a free-form vendor complaint",
            "",
        ):
            with self.subTest(stderr=stderr):
                adapter = self.adapter(returncode=1, stderr=stderr)
                with self.assertRaises(TunnelBoardError) as raised:
                    adapter.submit_auth(
                        self.settings(), self.client(), "c" * 22, {"password": "x"}
                    )
                self.assertIsNone(operator_message_of(raised.exception))

    def test_every_allowlisted_auth_code_is_localized_and_emitted_by_the_agent(self):
        root = Path(__file__).resolve().parents[1]
        catalogues = {
            locale: json.loads(
                (root / "tunnelboard/localization/catalogues" / f"{locale}.json").read_text(
                    encoding="utf-8"
                )
            )
            for locale in ("en", "pt-BR")
        }
        web = {
            locale: json.loads(
                (root / "web/messages" / f"{locale}.json").read_text(encoding="utf-8")
            )
            for locale in ("en", "pt-BR")
        }
        mapping = (root / "web/src/lib/i18n.ts").read_text(encoding="utf-8")
        agent = (
            root / "drivers/agent/src/tunnelboard_tunnel_agent/agent.py"
        ).read_text(encoding="utf-8")
        for code in sorted(DRIVER_AUTH_ERROR_CODES):
            with self.subTest(code=code):
                key = code.replace(".", "_")
                for locale in ("en", "pt-BR"):
                    self.assertTrue(catalogues[locale].get(code))
                    self.assertTrue(web[locale].get(key))
                self.assertIn(f"'{code}': '{key}',", mapping)
                self.assertIn(f'"code": "{code}"', agent)

    def test_an_empty_answer_is_refused_before_it_reaches_the_container(self):
        adapter = self.adapter()
        with self.assertRaises(TunnelBoardError):
            adapter.submit_auth(self.settings(), self.client(), "c" * 22, {})
        self.assertEqual(self.calls, [])

    def test_an_identified_status_skips_only_the_repeated_identity_inspection(self):
        adapter = self.adapter(stdout=json.dumps(observation().to_dict()))
        resolutions = []
        adapter.runtime_resolver = lambda preference: resolutions.append(preference) or (
            FakeRuntimeResolver().adapter
        )
        settings = self.settings()
        adapter.status(settings, self.client())
        adapter.status(settings, self.client())
        # The runtime is resolved once and reused for the next command.
        self.assertEqual(len(resolutions), 1)
        self.calls.clear()
        runtime = FakeRuntimeResolver().adapter
        status = adapter.status(settings, self.client(), runtime=runtime, identified=True)
        self.assertTrue(status.reachable)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("exec", self.calls[0]["arguments"])
        # An answer never skips the identity check, whatever the caller claims.
        self.calls.clear()
        adapter._exec(
            settings, self.client(), ["auth-submit"], stdin="{}",
            runtime=runtime, identified=True,
        )
        self.assertIn("inspect", self.calls[0]["arguments"])

    def test_a_container_running_another_image_is_never_spoken_to(self):
        # This is the gate that matters: the next line down pipes a credential into
        # `exec`, and a name is not proof of whose container it is.
        adapter = self.adapter(image="sha256:" + "f" * 64)
        status = adapter.status(self.settings(), self.client())
        self.assertFalse(status.reachable)
        self.assertIn("driver image required", status.error)
        self.assertFalse([call for call in self.calls if "exec" in call["arguments"]])

    def test_a_previous_release_image_is_never_spoken_to(self):
        current_release_image = "sha256:" + "b" * 64
        adapter = self.adapter(
            release_image_ids={"fortinet": current_release_image}
        )

        status = adapter.status(self.settings(), self.client())

        self.assertFalse(status.reachable)
        self.assertIn("driver image required", status.error)
        self.assertFalse([call for call in self.calls if "exec" in call["arguments"]])

    def test_an_answer_is_never_piped_into_an_unidentified_container(self):
        adapter = self.adapter(image="sha256:" + "f" * 64)
        with self.assertRaises(TunnelBoardError):
            adapter.submit_auth(
                self.settings(), self.client(), "c" * 22, {"password": "hunter2"}
            )
        self.assertFalse([call for call in self.calls if call["stdin"]])

    def test_an_image_never_built_here_is_not_trusted_by_its_tag(self):
        adapter = self.adapter()
        status = adapter.status(self.settings(trusted=False), self.client())
        self.assertFalse(status.reachable)

    def test_the_sign_in_url_is_built_from_configuration_not_scraped(self):
        adapter = self.adapter()
        self.assertEqual(
            adapter.sign_in_url(self.client()),
            "https://vpn.example:443/remote/saml/start?redirect=1",
        )

    def test_a_connection_that_signs_in_no_browser_has_no_sign_in_url(self):
        adapter = self.adapter()
        self.assertIsNone(adapter.sign_in_url(self.openvpn_client()))


class StatusMappingTest(unittest.TestCase):
    def test_a_healthy_driver_is_connected(self):
        self.assertEqual(container_status_from_driver(observation()), "connected")

    def test_connected_without_a_kill_switch_is_degraded_not_connected(self):
        self.assertEqual(
            container_status_from_driver(observation(killswitch_active=False)),
            "degraded",
        )

    def test_connected_without_an_open_endpoint_is_degraded(self):
        self.assertEqual(
            container_status_from_driver(observation(proxy_listening=False)), "degraded"
        )

    def test_a_pending_sign_in_has_its_own_status(self):
        pending = observation(
            state=TunnelState.AUTH_REQUIRED,
            proxy_listening=False,
            challenge=Challenge(
                "c" * 22,
                AuthMethod.SAML,
                "driver.auth.browser_required",
                expires_in=300,
                callback_port=8020,
            ),
        )
        self.assertEqual(container_status_from_driver(pending), "auth_required")

    def test_every_error_code_has_an_operator_explanation(self):
        for code in ErrorCode:
            if code is ErrorCode.NONE:
                continue
            with self.subTest(code=code):
                self.assertTrue(
                    operator_message(
                        observation(
                            error_code=code,
                            message_code=f"driver.error.{code.value}",
                        )
                    )
                )

    def test_a_healthy_driver_reports_no_fault(self):
        # "Tunnel established" is a driver saying what it is doing, not a fault. It
        # reached the UI through a field named error and was rendered as one.
        self.assertEqual(
            operator_message(observation(message_code="driver.state.connected")), ""
        )

    def test_the_explanation_comes_from_the_stable_error_code(self):
        message = operator_message(
            observation(
                error_code=ErrorCode.TUNNEL_LOST,
                message_code="driver.error.tunnel_lost",
            )
        )
        self.assertEqual(message, "The established tunnel was lost.")


if __name__ == "__main__":
    unittest.main()
