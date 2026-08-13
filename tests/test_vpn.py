import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vpn


LOCAL_SING_BOX = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "runtime"
    / "sing-box"
    / "1.13.12"
    / "sing-box"
)
SING_BOX_BINARY = shutil.which("sing-box") or (
    str(LOCAL_SING_BOX) if LOCAL_SING_BOX.is_file() else None
)


class Socks5ProbeSocket:
    def __init__(self, responses):
        self.responses = list(responses)
        self.sent = []
        self.timeout = None
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, _exception_type, _exception, _traceback):
        self.close()

    def settimeout(self, timeout):
        self.timeout = timeout

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _length):
        return self.responses.pop(0) if self.responses else b""

    def close(self):
        self.closed = True


def base_config(clients=None):
    return {
        "sing_box": {
            "version": "1.13.12",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
        },
        "gluetun": {"image": "qmcgaw/gluetun:v3.41.3"},
        "clients": clients or [],
    }


def valid_client(name="acme", index=1):
    return {
        "name": name,
        "index": index,
        "type": "openvpn",
        "config": f"{name}.ovpn",
        "domains": [f"internal.{name}.example"],
        "internal_dns": "10.20.0.10",
        "subnets": ["10.20.0.0/24"],
        "databases": [
            {
                "name": "postgres-main",
                "type": "postgres",
                "host": f"db.internal.{name}.example",
                "port": 5432,
            }
        ],
    }


class VpnHubTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.config_path = self.root / "clients.json"

    def tearDown(self):
        self.temporary.cleanup()

    def write_config(self, data):
        self.config_path.write_text(json.dumps(data), encoding="utf-8")
        return vpn.load_settings(self.config_path)

    def write_client_files(self, name="acme", profile=None, with_env=True):
        directory = self.root / "clients" / name
        directory.mkdir(parents=True)
        (directory / "ca.crt").write_text("test certificate\n", encoding="utf-8")
        profile = profile or "client\r\nremote 192.0.2.10 1194\r\nca ca.crt\r\n"
        (directory / f"{name}.ovpn").write_bytes(profile.encode("utf-8"))
        if with_env:
            (directory / ".env").write_text(
                "OPENVPN_USER=test\nOPENVPN_PASSWORD=test\n", encoding="utf-8"
            )

    def test_local_configuration_is_initialized_from_the_versioned_template(self):
        template = self.root / "clients.example.json"
        template.write_text(json.dumps(base_config()), encoding="utf-8")

        created = vpn.ensure_local_config(self.config_path, template)

        self.assertTrue(created)
        self.assertEqual(
            json.loads(self.config_path.read_text(encoding="utf-8")), base_config()
        )
        self.assertEqual(self.config_path.stat().st_mode & 0o777, 0o600)

    def test_default_configuration_is_initialized_implicitly(self):
        template = self.root / "clients.example.json"
        template.write_text(json.dumps(base_config()), encoding="utf-8")
        with (
            patch("vpnhub.core.DEFAULT_CONFIG", self.config_path),
            patch("vpnhub.core.DEFAULT_CONFIG_TEMPLATE", template),
        ):
            settings = vpn.load_settings(self.config_path)

        self.assertEqual(settings.clients, ())
        self.assertTrue(self.config_path.is_file())

    def test_versioned_configuration_template_is_valid_and_empty(self):
        template = Path(__file__).resolve().parents[1] / "clients.example.json"

        settings = vpn.load_settings(template)

        self.assertEqual(settings.clients, ())
        self.assertEqual(settings.sing_box_version, "1.13.12")

    def test_local_configuration_initialization_never_overwrites_existing_state(self):
        existing = base_config([valid_client()])
        self.config_path.write_text(json.dumps(existing), encoding="utf-8")
        template = self.root / "clients.example.json"
        template.write_text(json.dumps(base_config()), encoding="utf-8")

        created = vpn.ensure_local_config(self.config_path, template)

        self.assertFalse(created)
        self.assertEqual(
            json.loads(self.config_path.read_text(encoding="utf-8")), existing
        )

    def test_missing_custom_configuration_is_not_initialized_implicitly(self):
        with self.assertRaisesRegex(vpn.VpnHubError, "configuration file not found"):
            vpn.load_settings(self.config_path)

    def test_empty_configuration_generates_valid_json(self):
        settings = self.write_config(base_config())
        self.assertEqual(
            settings.install_path,
            self.root.resolve() / "data/runtime/sing-box/config.json",
        )
        warnings = vpn.generate(settings, skip_host_checks=True)
        generated = json.loads(
            (self.root / "generated/sing-box/config.json").read_text(encoding="utf-8")
        )
        self.assertEqual(generated["route"]["default_domain_resolver"], "dns-public")
        public_dns = generated["dns"]["servers"][0]
        self.assertNotIn("detour", public_dns)
        self.assertEqual(warnings, [])
        self.assertEqual(generated["route"]["final"], "direct")
        self.assertEqual(generated["outbounds"], [{"type": "direct", "tag": "direct"}])
        manifest = json.loads(
            (self.root / "generated/manifest.json").read_text(encoding="utf-8")
        )
        self.assertFalse(manifest["host_checks_passed"])
        self.assertEqual(manifest["socks5_image"], vpn.SOCKS5_IMAGE)

    def test_install_rejects_offline_generation(self):
        data = base_config()
        data["sing_box"]["install_path"] = str(self.root / "installed/config.json")
        settings = self.write_config(data)
        vpn.generate(settings, skip_host_checks=True)
        with self.assertRaisesRegex(vpn.VpnHubError, "cannot be installed"):
            vpn.command_install(settings)

    def test_client_generation_normalizes_profile_and_rewrites_paths(self):
        self.write_client_files()
        settings = self.write_config(base_config([valid_client()]))
        warnings = vpn.generate(settings, skip_host_checks=True)

        profile = (self.root / "generated/clients/acme/config/acme.ovpn").read_bytes()
        self.assertNotIn(b"\r", profile)
        self.assertIn(b"ca /vpnhub/ca.crt\n", profile)
        self.assertEqual(warnings, [])

        compose = (self.root / "generated/clients/acme/compose.yaml").read_text()
        self.assertIn('127.0.0.1:1081:1080/tcp', compose)
        self.assertIn('OPENVPN_CUSTOM_CONFIG: /vpnhub/acme.ovpn', compose)
        self.assertIn('../../../clients/acme/.env', compose)
        self.assertNotIn('FIREWALL_OUTBOUND_SUBNETS', compose)
        self.assertNotIn('SOCKS5_ENABLED', compose)
        self.assertIn('HEALTH_RESTART_VPN: "off"', compose)
        self.assertIn('DNS_SERVER: "off"', compose)
        self.assertIn('ip link show up dev tun0', compose)
        self.assertIn('network_mode: "service:tunnel"', compose)
        self.assertIn('condition: service_healthy', compose)
        self.assertIn(vpn.SOCKS5_IMAGE, compose)
        self.assertIn('restart: "on-failure:3"', compose)

        generated = json.loads(
            (self.root / "generated/sing-box/config.json").read_text(encoding="utf-8")
        )
        internal_dns = next(server for server in generated["dns"]["servers"] if server["tag"] == "dns-acme")
        self.assertEqual(internal_dns["type"], "tcp")
        self.assertEqual(internal_dns["detour"], "vpn-acme")
        route_rules = generated["route"]["rules"]
        domain_position = next(i for i, rule in enumerate(route_rules) if "domain" in rule)
        cidr_position = next(i for i, rule in enumerate(route_rules) if "ip_cidr" in rule)
        private_position = next(i for i, rule in enumerate(route_rules) if rule.get("ip_is_private"))
        self.assertLess(domain_position, cidr_position)
        self.assertLess(cidr_position, private_position)
        socks = next(outbound for outbound in generated["outbounds"] if outbound["tag"] == "vpn-acme")
        self.assertEqual(socks["network"], "tcp")

    @unittest.skipUnless(shutil.which("docker"), "Docker CLI is not installed")
    def test_generated_compose_is_accepted_by_docker_compose(self):
        self.write_client_files()
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        compose = self.root / "generated/clients/acme/compose.yaml"
        result = subprocess.run(
            ["docker", "compose", "--file", str(compose), "config", "--quiet"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(SING_BOX_BINARY, "sing-box is not installed")
    def test_generated_sing_box_config_is_accepted_by_binary(self):
        self.write_client_files()
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        generated = self.root / "generated/sing-box/config.json"
        result = subprocess.run(
            [SING_BOX_BINARY, "check", "-c", str(generated)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_compose_omits_missing_env_file(self):
        self.write_client_files(with_env=False)
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        compose = (self.root / "generated/clients/acme/compose.yaml").read_text()
        self.assertNotIn("env_file:", compose)

    def test_overlapping_cidrs_are_rejected(self):
        first = valid_client("alpha", 1)
        second = valid_client("beta", 2)
        second["subnets"] = ["10.20.0.128/25"]
        with self.assertRaisesRegex(vpn.VpnHubError, "ambiguous CIDR overlap"):
            self.write_config(base_config([first, second]))

    def test_parent_and_child_domains_across_clients_are_rejected(self):
        first = valid_client("alpha", 1)
        second = valid_client("beta", 2)
        first["domains"] = ["example.internal"]
        second["domains"] = ["api.example.internal"]
        second["subnets"] = ["10.30.0.0/24"]
        second["internal_dns"] = "10.30.0.10"
        with self.assertRaisesRegex(vpn.VpnHubError, "ambiguous domain overlap"):
            self.write_config(base_config([first, second]))

    def test_domain_route_can_use_public_dns_without_internal_resolver(self):
        client = valid_client()
        client["domains"] = ["service.example.com"]
        client["internal_dns"] = None
        client["databases"] = []
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)

        self.assertEqual(
            [server["tag"] for server in generated["dns"]["servers"]],
            ["dns-public"],
        )
        domain_route = next(
            rule for rule in generated["route"]["rules"] if "domain" in rule
        )
        self.assertEqual(domain_route["outbound"], "vpn-acme")

    def test_macos_lets_the_operating_system_select_the_tun_name(self):
        settings = self.write_config(base_config())

        generated = vpn.build_sing_box_config(settings, system="Darwin")

        self.assertNotIn("interface_name", generated["inbounds"][0])

    def test_linux_keeps_the_stable_tun_name(self):
        settings = self.write_config(base_config())

        generated = vpn.build_sing_box_config(settings, system="Linux")

        self.assertEqual(generated["inbounds"][0]["interface_name"], "vpnhub0")

    def test_local_ip_alias_uses_the_hosts_dns_server(self):
        client = valid_client()
        client["domains"] = []
        client["internal_dns"] = None
        client["databases"] = []
        client["subnets"] = ["10.20.0.8/32"]
        client["aliases"] = [
            {"name": "database.internal", "address": "10.20.0.8"}
        ]
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)

        hosts = next(
            server
            for server in generated["dns"]["servers"]
            if server["tag"] == "dns-local-aliases"
        )
        self.assertEqual(hosts["type"], "hosts")
        self.assertEqual(hosts["predefined"], {"database.internal": "10.20.0.8"})
        dns_rule = next(
            rule
            for rule in generated["dns"]["rules"]
            if rule.get("server") == "dns-local-aliases"
        )
        self.assertEqual(dns_rule["domain"], ["database.internal"])
        alias_route = next(
            rule
            for rule in generated["route"]["rules"]
            if rule.get("domain") == ["database.internal"]
        )
        self.assertEqual(alias_route["outbound"], "vpn-acme")
        ip_route = next(
            rule
            for rule in generated["route"]["rules"]
            if rule.get("ip_cidr") == ["10.20.0.8/32"]
        )
        self.assertEqual(ip_route["outbound"], "vpn-acme")
        if SING_BOX_BINARY:
            config = self.root / "local-alias-sing-box.json"
            config.write_text(json.dumps(generated), encoding="utf-8")
            result = subprocess.run(
                [SING_BOX_BINARY, "check", "-c", str(config)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_path_traversal_is_rejected(self):
        client = valid_client()
        client["config"] = "../secret.ovpn"
        with self.assertRaisesRegex(vpn.VpnHubError, "safe path"):
            self.write_config(base_config([client]))

    def test_database_ip_must_be_covered_by_client_subnet(self):
        client = valid_client()
        client["databases"][0]["host"] = "10.30.0.5"
        with self.assertRaisesRegex(vpn.VpnHubError, "not covered"):
            self.write_config(base_config([client]))

    def test_unsafe_openvpn_reference_is_rejected_and_previous_output_survives(self):
        self.write_client_files()
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        marker = self.root / "generated/marker"
        marker.write_text("keep", encoding="utf-8")

        profile = self.root / "clients/acme/acme.ovpn"
        profile.write_text("remote 192.0.2.10 1194\nkey ../private.key\n", encoding="utf-8")
        with self.assertRaisesRegex(vpn.VpnHubError, "non-portable path"):
            vpn.generate(settings, skip_host_checks=True)
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")

    def test_remote_hostname_produces_warning(self):
        self.write_client_files(profile="client\nremote vpn.example.com 1194\nca ca.crt\n")
        settings = self.write_config(base_config([valid_client()]))
        warnings = vpn.generate(settings, skip_host_checks=True)
        self.assertTrue(any("remote hostname" in warning for warning in warnings))

    def test_runtime_profile_resolves_hostname_again_before_each_start(self):
        self.write_client_files(profile="client\nremote vpn.example.com 1194\nca ca.crt\n")
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        client = settings.clients[0]
        source = self.root / "clients/acme/acme.ovpn"
        generated = self.root / "generated/clients/acme/config/acme.ovpn"

        vpn.prepare_openvpn_runtime_profile(
            settings, client, lambda _hostname: ("192.0.2.20",)
        )
        self.assertIn("remote 192.0.2.20 1194", generated.read_text(encoding="utf-8"))
        self.assertIn("remote vpn.example.com 1194", source.read_text(encoding="utf-8"))

        vpn.prepare_openvpn_runtime_profile(
            settings, client, lambda _hostname: ("192.0.2.21",)
        )
        self.assertIn("remote 192.0.2.21 1194", generated.read_text(encoding="utf-8"))
        self.assertIn("remote vpn.example.com 1194", source.read_text(encoding="utf-8"))

    def test_failed_runtime_resolution_preserves_previous_generated_profile(self):
        self.write_client_files(profile="client\nremote vpn.example.com 1194\nca ca.crt\n")
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        generated = self.root / "generated/clients/acme/config/acme.ovpn"
        previous = generated.read_text(encoding="utf-8")

        with self.assertRaisesRegex(vpn.VpnHubError, "could not resolve"):
            vpn.prepare_openvpn_runtime_profile(
                settings, settings.clients[0], lambda _hostname: ()
            )
        self.assertEqual(generated.read_text(encoding="utf-8"), previous)

    def test_openvpn_endpoint_resolution_prefers_ipv4(self):
        answers = [
            (None, None, None, None, ("2001:db8::10", 0, 0, 0)),
            (None, None, None, None, ("192.0.2.10", 0)),
        ]
        with patch("vpnhub.core.socket.getaddrinfo", return_value=answers):
            self.assertEqual(
                vpn.resolve_openvpn_remote("vpn.example.com"),
                ("192.0.2.10", "2001:db8::10"),
            )

    def test_socks5_probe_completes_a_valid_connection(self):
        stream = Socks5ProbeSocket(
            [
                b"\x05\x00",
                b"\x05\x00\x00\x01",
                b"\x7f\x00\x00\x01",
                b"\x1f\x40",
            ]
        )
        with patch(
            "vpnhub.core.socket.create_connection", return_value=stream
        ) as connect:
            self.assertTrue(vpn.socks5_reachable("127.0.0.2", 1081, timeout=0.25))

        connect.assert_called_once_with(("127.0.0.2", 1081), timeout=0.25)
        self.assertEqual(stream.timeout, 0.25)
        self.assertEqual(
            stream.sent,
            [
                b"\x05\x01\x00",
                b"\x05\x01\x00\x01\x7f\x00\x00\x01\x1f\x40",
            ],
        )
        self.assertTrue(stream.closed)

    def test_socks5_probe_rejects_an_invalid_handshake(self):
        stream = Socks5ProbeSocket([b"\x05\xff"])
        with patch("vpnhub.core.socket.create_connection", return_value=stream):
            self.assertFalse(vpn.socks5_reachable("127.0.0.1", 1081))
        self.assertTrue(stream.closed)

    def test_version_output_parser(self):
        self.assertEqual(
            vpn.parse_sing_box_version("sing-box version 1.13.12\nEnvironment: go1.25"),
            "1.13.12",
        )

    def test_latest_gluetun_tag_is_rejected(self):
        data = base_config()
        data["gluetun"]["image"] = "qmcgaw/gluetun:latest"
        with self.assertRaisesRegex(vpn.VpnHubError, "explicit, non-latest"):
            self.write_config(data)

    def test_public_dns_must_be_https(self):
        data = base_config()
        data["sing_box"]["public_dns"] = "udp://1.1.1.1"
        with self.assertRaisesRegex(vpn.VpnHubError, "HTTPS URL"):
            self.write_config(data)


if __name__ == "__main__":
    unittest.main()
