"""The host adapter, the driver document it writes, and the Compose it renders."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from vpnhub.core import (
    Client,
    build_driver_config,
    load_settings,
    parse_clients,
    render_compose,
    render_driver_compose,
)
from vpnhub.errors import VpnHubError
from vpnhub.runtime import RuntimeAdapter
from vpnhub.tunnel import (
    TunnelAdapter,
    container_status_from_driver,
    operator_message,
    prepare_runtime_configuration,
    profile_endpoints,
    resolve_endpoints,
)
from vpnhub_tunnel_contract import (
    CONTRACT_VERSION,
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
        "kind": "openvpn3-linux",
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

    def test_a_legacy_type_entry_maps_onto_the_gluetun_driver(self):
        client = self.parse({"type": "openvpn", "config": "customer-a.ovpn"})
        self.assertEqual(client.driver, "gluetun-openvpn")
        # And it still emits the legacy alias, so the v1 contract is unchanged.
        self.assertEqual(client.vpn_type, "openvpn")

    def test_a_driver_entry_is_authoritative(self):
        client = self.parse({"driver": "openvpn3-linux", "config": "customer-a.ovpn"})
        self.assertEqual(client.driver, "openvpn3-linux")
        self.assertTrue(client.uses_contract_driver)

    def test_the_legacy_gluetun_path_is_not_a_contract_driver(self):
        self.assertFalse(
            self.parse({"type": "openvpn", "config": "customer-a.ovpn"}).uses_contract_driver
        )

    def test_declaring_both_fields_in_disagreement_is_named_rather_than_resolved(self):
        with self.assertRaises(VpnHubError) as raised:
            self.parse(
                {"driver": "openvpn3-linux", "type": "openvpn", "config": "a.ovpn"}
            )
        self.assertIn("disagree", str(raised.exception))

    def test_declaring_both_fields_in_agreement_is_accepted(self):
        client = self.parse(
            {"driver": "gluetun-openvpn", "type": "openvpn", "config": "customer-a.ovpn"}
        )
        self.assertEqual(client.driver, "gluetun-openvpn")

    def test_a_gateway_driver_needs_no_profile(self):
        client = self.parse(
            {
                "driver": "fortinet-openfortivpn",
                "driver_config": {"gateway": "vpn.example"},
            }
        )
        self.assertIsNone(client.config)
        self.assertEqual(client.driver_options["gateway"], "vpn.example")

    def test_a_gateway_driver_that_is_given_a_profile_is_refused(self):
        with self.assertRaises(VpnHubError) as raised:
            self.parse(
                {
                    "driver": "fortinet-openfortivpn",
                    "config": "a.ovpn",
                    "driver_config": {"gateway": "vpn.example"},
                }
            )
        self.assertIn("imported profile", str(raised.exception))

    def test_a_required_driver_option_is_enforced(self):
        with self.assertRaises(VpnHubError) as raised:
            self.parse({"driver": "fortinet-openfortivpn", "driver_config": {}})
        self.assertIn("gateway", str(raised.exception))

    def test_an_authentication_method_outside_the_driver_is_refused(self):
        with self.assertRaises(VpnHubError):
            self.parse(
                {
                    "driver": "openvpn3-linux",
                    "config": "customer-a.ovpn",
                    "authentication": "saml",
                }
            )

    def test_a_profile_driver_still_requires_a_matching_suffix(self):
        with self.assertRaises(VpnHubError):
            self.parse({"driver": "openvpn3-linux", "config": "customer-a.conf"})


class DriverDocumentTest(unittest.TestCase):
    def client(self, **overrides) -> Client:
        base = {
            "name": "customer-a",
            "index": 1,
            "driver": "fortinet-openfortivpn",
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
        client = self.client(internal_dns="10.20.0.10", subnets=["10.20.0.0/24"])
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
                    "driver": "openvpn3-linux",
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

    def test_a_profile_without_a_remote_is_refused(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        profile = directory / "a.ovpn"
        profile.write_text("client\ndev tun\n", encoding="utf-8")
        with self.assertRaises(VpnHubError):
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
                        "version": "1.13.12",
                        "tun_address": "172.19.0.1/30",
                        "public_dns": "https://1.1.1.1/dns-query",
                        "clash_api": "127.0.0.1:9090",
                    },
                    "clients": [
                        {
                            "name": "customer-a",
                            "index": 1,
                            "driver": "fortinet-openfortivpn",
                            "authentication": "saml",
                            "driver_config": {
                                "gateway": "vpn.example",
                                "port": 443,
                                "sso_port": 8020,
                            },
                            "internal_dns": "10.20.0.10",
                            "subnets": ["10.20.0.0/24"],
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
            [{"address": "203.0.113.10", "port": 443, "protocol": "tcp"}],
        )

    def test_a_gateway_that_does_not_resolve_stops_the_start(self):
        # Starting anyway would mean a kill switch with nothing to allow, which is
        # a tunnel that cannot connect and a failure with a confusing cause.
        with self.assertRaises(VpnHubError):
            prepare_runtime_configuration(self.settings, self.client, lambda _host: [])

    def test_generation_must_have_run_first(self):
        import shutil

        shutil.rmtree(self.destination)
        with self.assertRaises(VpnHubError) as raised:
            prepare_runtime_configuration(
                self.settings, self.client, lambda _host: ["203.0.113.10"]
            )
        self.assertIn("run gen first", str(raised.exception))

    def test_the_document_is_written_owner_only(self):
        prepare_runtime_configuration(
            self.settings, self.client, lambda _host: ["203.0.113.10"]
        )
        self.assertEqual((self.destination / "driver.json").stat().st_mode & 0o777, 0o600)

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
        from vpnhub.tunnel import azure_endpoint

        host, port, protocol = azure_endpoint(self.profile(AZURE_XML))
        self.assertTrue(host.startswith("azuregateway-"))
        self.assertEqual((port, protocol), (443, "tcp"))

    def test_a_udp_profile_is_read_as_udp(self):
        from vpnhub.tunnel import azure_endpoint

        raw = AZURE_XML.replace("TCP", "UDP")
        self.assertEqual(azure_endpoint(self.profile(raw))[2], "udp")

    def test_a_profile_without_a_gateway_is_refused(self):
        from vpnhub.tunnel import azure_endpoint

        with self.assertRaises(VpnHubError):
            azure_endpoint(self.profile("<AzVpnProfile></AzVpnProfile>"))

    def test_the_azure_endpoint_reaches_the_resolved_hole(self):
        client = parse_clients(
            [
                {
                    "name": "azure",
                    "index": 4,
                    "driver": "azure-openvpn",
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

        endpoints = resolve_endpoints(Stub(), client, lambda _host: ["203.0.113.7"])
        self.assertEqual(endpoints[0].address, "203.0.113.7")
        self.assertEqual(endpoints[0].port, 443)


class ComposeRenderingTest(unittest.TestCase):
    def client(self, **overrides) -> Client:
        base = {
            "name": "customer-a",
            "index": 3,
            "driver": "fortinet-openfortivpn",
            "authentication": "saml",
            "driver_config": {"gateway": "vpn.example", "sso_port": 8020},
        }
        base.update(overrides)
        return parse_clients([base])[0]

    def test_the_endpoint_is_published_on_loopback_only(self):
        rendered = render_driver_compose(self.client())
        self.assertIn('"127.0.0.1:1083:1080/tcp"', rendered)
        self.assertNotIn("0.0.0.0", rendered)

    def test_every_capability_is_dropped_before_any_is_added(self):
        rendered = render_driver_compose(self.client())
        self.assertIn("cap_drop:\n      - ALL", rendered)
        self.assertIn("- NET_ADMIN", rendered)

    def test_a_driver_only_receives_the_devices_it_documents(self):
        fortinet = render_driver_compose(self.client())
        self.assertIn('"c 108:* rmw"', fortinet)
        self.assertNotIn("/dev/net/tun", fortinet)

        openvpn = render_driver_compose(
            self.client(driver="openvpn3-linux", config="customer-a.ovpn",
                        authentication="password", driver_config={})
        )
        self.assertIn("/dev/net/tun:/dev/net/tun", openvpn)
        self.assertNotIn("device_cgroup_rules", openvpn)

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
                    "driver": "azure-openvpn",
                    "config": "azurevpnconfig.xml",
                }
            ]
        )[0]
        self.assertIn('"127.0.0.1:2023:2023/tcp"', render_driver_compose(azure))

    def test_the_health_check_asks_the_driver_rather_than_the_process(self):
        rendered = render_driver_compose(self.client())
        self.assertIn('"vpnhub-driver", "health"', rendered)

    def test_the_root_filesystem_is_read_only(self):
        self.assertIn("read_only: true", render_driver_compose(self.client()))

    def test_the_configuration_mount_is_read_only(self):
        self.assertIn("./config:/vpnhub/config:ro", render_driver_compose(self.client()))


class StubSettings:
    """Only what the adapter reads: which container runtime to talk to."""

    container_runtime = "docker"


class FakeRuntimeResolver:
    def __init__(self) -> None:
        self.adapter = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")

    def __call__(self, _preference: str) -> RuntimeAdapter:
        return self.adapter


class TunnelAdapterTest(unittest.TestCase):
    def adapter(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
        self.calls: list[dict] = []

        def runner(arguments, *, stdin=None, timeout=None):
            self.calls.append({"arguments": list(arguments), "stdin": stdin})
            return subprocess.CompletedProcess(arguments, returncode, stdout, stderr)

        return TunnelAdapter(runner=runner, runtime_resolver=FakeRuntimeResolver())

    def client(self) -> Client:
        return parse_clients(
            [
                {
                    "name": "customer-a",
                    "index": 1,
                    "driver": "fortinet-openfortivpn",
                    "authentication": "saml",
                    "driver_config": {
                        "gateway": "vpn.example",
                        "port": 443,
                        "sso_port": 8020,
                    },
                }
            ]
        )[0]

    def legacy_client(self) -> Client:
        return parse_clients(
            [{"name": "legacy", "index": 2, "type": "openvpn", "config": "legacy.ovpn"}]
        )[0]

    def test_status_is_read_as_typed_json(self):
        adapter = self.adapter(stdout=json.dumps(observation().to_dict()))
        status = adapter.status(StubSettings(), self.client())
        self.assertTrue(status.reachable)
        self.assertIs(status.observation.state, TunnelState.CONNECTED)

    def test_the_status_command_is_an_argument_array(self):
        adapter = self.adapter(stdout=json.dumps(observation().to_dict()))
        adapter.status(StubSettings(), self.client())
        arguments = self.calls[0]["arguments"]
        self.assertEqual(arguments[:3], ["/usr/bin/docker", "exec", "vpnhub-customer-a"])
        self.assertIn("vpnhub-driver", arguments)

    def test_an_unreachable_driver_is_reported_rather_than_raised(self):
        adapter = self.adapter(returncode=1, stderr='{"error": "not running"}')
        status = adapter.status(StubSettings(), self.client())
        self.assertFalse(status.reachable)
        self.assertEqual(status.error, "not running")

    def test_an_unusable_wire_format_is_refused_rather_than_guessed(self):
        payload = observation().to_dict()
        payload["contract_version"] = "99"
        adapter = self.adapter(stdout=json.dumps(payload))
        status = adapter.status(StubSettings(), self.client())
        self.assertFalse(status.reachable)
        self.assertIn("unusable status", status.error)

    def test_the_legacy_driver_has_no_status_contract(self):
        adapter = self.adapter()
        self.assertFalse(adapter.status(StubSettings(), self.legacy_client()).reachable)
        self.assertEqual(self.calls, [])

    def test_an_answer_travels_on_stdin_and_never_in_the_argument_list(self):
        adapter = self.adapter(stdout='{"accepted": true}')
        adapter.submit_auth(StubSettings(), self.client(), "c" * 22, {"password": "hunter2"})
        call = self.calls[0]
        self.assertIn("hunter2", call["stdin"])
        self.assertNotIn("hunter2", " ".join(call["arguments"]))
        self.assertIn("-i", call["arguments"])

    def test_a_rejected_answer_raises_with_the_sanitized_reason(self):
        adapter = self.adapter(returncode=1, stderr='{"error": "challenge expired"}')
        with self.assertRaises(VpnHubError) as raised:
            adapter.submit_auth(StubSettings(), self.client(), "c" * 22, {"password": "x"})
        self.assertEqual(str(raised.exception), "challenge expired")

    def test_an_empty_answer_is_refused_before_it_reaches_the_container(self):
        adapter = self.adapter()
        with self.assertRaises(VpnHubError):
            adapter.submit_auth(StubSettings(), self.client(), "c" * 22, {})
        self.assertEqual(self.calls, [])

    def test_the_sign_in_url_is_built_from_configuration_not_scraped(self):
        adapter = self.adapter()
        self.assertEqual(
            adapter.sign_in_url(self.client()),
            "https://vpn.example:443/remote/saml/start?redirect=1",
        )

    def test_a_non_saml_connection_has_no_sign_in_url(self):
        adapter = self.adapter()
        self.assertIsNone(adapter.sign_in_url(self.legacy_client()))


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
            challenge=Challenge("c" * 22, AuthMethod.SAML, "Sign in", 300, 8020),
        )
        self.assertEqual(container_status_from_driver(pending), "auth_required")

    def test_every_error_code_has_an_operator_explanation(self):
        for code in ErrorCode:
            if code is ErrorCode.NONE:
                continue
            with self.subTest(code=code):
                self.assertTrue(
                    operator_message(observation(error_code=code, message=""))
                )

    def test_the_explanation_keeps_the_driver_detail(self):
        message = operator_message(
            observation(error_code=ErrorCode.TUNNEL_LOST, message="ppp0 disappeared")
        )
        self.assertIn("ppp0 disappeared", message)


class LegacyComposeTest(unittest.TestCase):
    def test_the_gluetun_path_still_renders_its_own_project(self):
        client = parse_clients(
            [{"name": "legacy", "index": 1, "type": "openvpn", "config": "legacy.ovpn"}]
        )[0]

        class Stub:
            gluetun_image = "qmcgaw/gluetun:v3.41.3"

        rendered = render_compose(client, Stub(), False)
        self.assertIn("qmcgaw/gluetun", rendered)
        self.assertIn("socks:", rendered)


if __name__ == "__main__":
    unittest.main()
