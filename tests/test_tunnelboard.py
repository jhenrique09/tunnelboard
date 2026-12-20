# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import tunnelboard.core as vpn


LOCAL_SING_BOX = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "runtime"
    / "sing-box"
    / "1.14.10"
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
            "version": "1.14.10",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
        },
        "clients": clients or [],
    }


def vpn_status(observation):
    from tunnelboard.tunnel import DriverStatus

    return DriverStatus(observation, None if observation else "not answering")


def auth_required_observation(method="password"):
    from tunnelboard_tunnel_contract import AuthMethod, Challenge, Observation, TunnelState

    return Observation(
        state=TunnelState.AUTH_REQUIRED,
        kind="openvpn",
        client="acme",
        killswitch_active=True,
        proxy_listening=False,
        challenge=Challenge(
            "c" * 22,
            AuthMethod(method),
            "driver.auth.credentials_required",
        ),
    )


def connected_observation():
    from tunnelboard_tunnel_contract import Observation, TunnelState

    return Observation(
        state=TunnelState.CONNECTED,
        kind="openvpn",
        client="acme",
        killswitch_active=True,
        proxy_listening=True,
    )


def valid_client(name="acme", index=1):
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": [
            {"type": "domain", "value": f"internal.{name}.example"},
            {"type": "network", "value": "10.20.0.0/24"},
        ],
        "internal_dns": "10.20.0.10",
        "databases": [
            {
                "name": "postgres-main",
                "type": "postgres",
                "host": f"db.internal.{name}.example",
                "port": 5432,
            }
        ],
    }


class TunnelBoardTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.config_path = self.root / "clients.json"

    def tearDown(self):
        self.temporary.cleanup()

    def write_config(self, data):
        self.config_path.write_text(json.dumps(data), encoding="utf-8")
        return vpn.load_settings(self.config_path)

    def write_client_files(self, name="acme", profile=None, with_env=False):
        directory = self.root / "clients" / name
        directory.mkdir(parents=True)
        (directory / "ca.crt").write_text("test certificate\n", encoding="utf-8")
        profile = profile or "client\r\nremote 192.0.2.10 1194\r\nca ca.crt\r\n"
        (directory / f"{name}.ovpn").write_bytes(profile.encode("utf-8"))
        if with_env:
            (directory / ".env").write_text(
                "OPENVPN_USER=test\nOPENVPN_PASSWORD=test\n", encoding="utf-8"
            )

    def test_tun_network_reserves_the_next_address_for_dns(self):
        configured = base_config()
        configured["sing_box"]["tun_address"] = "172.19.0.1/32"

        with self.assertRaisesRegex(vpn.TunnelBoardError, "TUN DNS endpoint"):
            self.write_config(configured)

    def sign_in_adapter(self, observations):
        """A tunnel adapter that answers with a queued observation, then records."""

        class FakeAdapter:
            def __init__(self) -> None:
                self.queue = list(observations)
                self.submitted = []

            def status(self, _settings, _client):
                observation = self.queue.pop(0) if self.queue else None
                return vpn_status(observation)

            def submit_auth(self, _settings, _client, challenge, fields):
                self.submitted.append((challenge, dict(fields)))

        return FakeAdapter()

    def test_a_stored_credential_completes_the_sign_in_a_start_paused_on(self):
        # Without this the CLI reports a started container that is holding a closed
        # endpoint, waiting for a credential nobody is going to deliver.
        from tunnelboard.credentials import MemoryCredentialStore, VpnCredential

        reference = "vpn_" + "c" * 32
        configured = valid_client()
        configured["credential_ref"] = reference
        settings = self.write_config(base_config([configured]))
        self.write_client_files(with_env=False)
        store = MemoryCredentialStore()
        store.replace(reference, VpnCredential("test", "test"))
        adapter = self.sign_in_adapter([auth_required_observation()])
        with (
            patch("tunnelboard.core._tunnel_adapter", return_value=adapter),
            patch("tunnelboard.credentials.create_credential_store", return_value=store),
        ):
            vpn.complete_sign_in(settings, settings.clients[0], sleep=lambda _s: None)
        self.assertEqual(len(adapter.submitted), 1)
        challenge, fields = adapter.submitted[0]
        self.assertEqual(challenge, "c" * 22)
        self.assertEqual(sorted(fields), ["password", "username"])

    def test_a_sign_in_only_the_operator_can_answer_names_the_command(self):
        settings = self.write_config(base_config([valid_client()]))
        self.write_client_files(with_env=False)
        adapter = self.sign_in_adapter([auth_required_observation(method="otp")])
        with (
            patch("tunnelboard.core._tunnel_adapter", return_value=adapter),
            patch("builtins.print") as printed,
        ):
            vpn.complete_sign_in(settings, settings.clients[0], sleep=lambda _s: None)
        self.assertEqual(adapter.submitted, [])
        printout = " ".join(str(call.args[0]) for call in printed.call_args_list)
        self.assertIn("auth submit acme " + "c" * 22, printout)

    def test_missing_optional_vault_support_keeps_cli_manual_auth_available(self):
        from tunnelboard.credentials import (
            CredentialStoreError,
            CredentialStoreReadiness,
        )

        reference = "vpn_" + "d" * 32
        configured = valid_client()
        configured["credential_ref"] = reference
        settings = self.write_config(base_config([configured]))
        self.write_client_files()
        adapter = self.sign_in_adapter([auth_required_observation()])

        class MissingStore:
            def get(self, _reference):
                raise CredentialStoreError(
                    CredentialStoreReadiness.DEPENDENCY_MISSING, "get"
                )

        with (
            patch("tunnelboard.core._tunnel_adapter", return_value=adapter),
            patch("tunnelboard.credentials.create_credential_store", return_value=MissingStore()),
            patch("builtins.print") as printed,
        ):
            vpn.complete_sign_in(settings, settings.clients[0], sleep=lambda _s: None)

        output = "\n".join(str(call) for call in printed.call_args_list)
        self.assertIn("dependency_missing", output)
        self.assertIn("auth submit", output)
        self.assertEqual(adapter.submitted, [])

    def test_a_start_that_needs_no_sign_in_waits_for_nothing(self):
        settings = self.write_config(base_config([valid_client()]))
        self.write_client_files()
        adapter = self.sign_in_adapter([connected_observation()])
        with patch("tunnelboard.core._tunnel_adapter", return_value=adapter):
            vpn.complete_sign_in(settings, settings.clients[0], sleep=lambda _s: None)
        self.assertEqual(adapter.submitted, [])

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
            patch("tunnelboard.core.DEFAULT_CONFIG", self.config_path),
            patch("tunnelboard.core.DEFAULT_CONFIG_TEMPLATE", template),
        ):
            settings = vpn.load_settings(self.config_path)

        self.assertEqual(settings.clients, ())
        self.assertTrue(self.config_path.is_file())

    def test_versioned_configuration_template_is_valid_and_empty(self):
        template = Path(__file__).resolve().parents[1] / "clients.example.json"

        settings = vpn.load_settings(template)

        self.assertEqual(settings.clients, ())
        self.assertEqual(settings.sing_box_version, "1.14.10")
        document = json.loads(template.read_text(encoding="utf-8"))
        self.assertNotIn("version", document["sing_box"])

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

    def test_configuration_loads_whatever_sing_box_version_it_names(self):
        for version in (None, "1.13.14", "1.14.10", "9.0.0", "1.14.0-beta.1", "", 113):
            with self.subTest(version=version):
                configured = base_config([valid_client()])
                if version is None:
                    del configured["sing_box"]["version"]
                else:
                    configured["sing_box"]["version"] = version
                content = json.dumps(configured)
                self.config_path.write_text(content, encoding="utf-8")
                if not (self.root / "clients" / "acme").exists():
                    self.write_client_files()

                settings = vpn.load_settings(self.config_path)

                self.assertEqual(settings.sing_box_version, vpn.SUPPORTED_SING_BOX_VERSION)
                self.assertEqual(self.config_path.read_text(encoding="utf-8"), content)

    def test_missing_custom_configuration_is_not_initialized_implicitly(self):
        with self.assertRaisesRegex(vpn.TunnelBoardError, "configuration file not found"):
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
        self.assertEqual(manifest["sing_box_version"], "1.14.10")

    def test_install_rejects_offline_generation(self):
        data = base_config()
        data["sing_box"]["install_path"] = str(self.root / "installed/config.json")
        settings = self.write_config(data)
        vpn.generate(settings, skip_host_checks=True)
        with self.assertRaisesRegex(vpn.TunnelBoardError, "cannot be installed"):
            vpn.command_install(settings)

    def test_client_generation_normalizes_profile_and_rewrites_paths(self):
        self.write_client_files()
        settings = self.write_config(base_config([valid_client()]))
        warnings = vpn.generate(settings, skip_host_checks=True)

        profile = (self.root / "generated/clients/acme/config/acme.ovpn").read_bytes()
        self.assertNotIn(b"\r", profile)
        # Every driver image mounts the bundle read-only under /tunnelboard/config.
        self.assertIn(b"ca /tunnelboard/config/ca.crt\n", profile)
        self.assertEqual(warnings, [])

        compose = (self.root / "generated/clients/acme/compose.yaml").read_text()
        self.assertIn('127.0.0.1:1081:1080/tcp', compose)
        self.assertIn('./config:/tunnelboard/config:ro', compose)
        self.assertIn('./resolv.conf:/etc/resolv.conf:rw', compose)
        self.assertIn('tunnelboard-driver", "health"', compose)
        self.assertIn('cap_drop:\n      - ALL', compose)
        self.assertIn('restart: "on-failure:3"', compose)
        # One container per connection now: the agent inside it serves the endpoint.
        self.assertNotIn('network_mode: "service:tunnel"', compose)
        self.assertNotIn('socks:', compose)

        driver = json.loads(
            (self.root / "generated/clients/acme/config/driver.json").read_text()
        )
        self.assertEqual(driver["kind"], "openvpn")
        self.assertEqual(driver["options"]["profile"], "acme.ovpn")
        resolver = self.root / "generated/clients/acme/resolv.conf"
        self.assertEqual(resolver.stat().st_mode & 0o777, 0o666)
        self.assertEqual(resolver.parent.parent.parent.stat().st_mode & 0o777, 0o700)
        self.assertIn("nameserver 127.0.0.11", resolver.read_text())

        generated = json.loads(
            (self.root / "generated/sing-box/config.json").read_text(encoding="utf-8")
        )
        internal_dns = next(server for server in generated["dns"]["servers"] if server["tag"] == "dns-acme")
        self.assertEqual(internal_dns["type"], "tcp")
        # Internal DNS uses the container directly; only routed traffic is parkable.
        self.assertEqual(internal_dns["detour"], "socks-acme")
        route_rules = generated["route"]["rules"]
        # Ahead of the first sniff, only TCP to the client's own private network.
        sniff_position = route_rules.index({"action": "sniff"})
        self.assertEqual(
            route_rules[:sniff_position],
            [
                {"network": "tcp", "port": 53, "action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"network": "tcp", "ip_cidr": ["10.20.0.0/24"], "action": "route", "outbound": "vpn-acme"},
            ],
        )
        sniffed = list(enumerate(route_rules))[sniff_position:]
        domain_position = next(i for i, rule in sniffed if "domain" in rule)
        cidr_position = next(i for i, rule in sniffed if "ip_cidr" in rule)
        private_position = next(i for i, rule in enumerate(route_rules) if rule.get("ip_is_private"))
        self.assertLess(domain_position, cidr_position)
        self.assertLess(cidr_position, private_position)
        socks = next(outbound for outbound in generated["outbounds"] if outbound["tag"] == "socks-acme")
        self.assertNotIn("network", socks)
        self.assertEqual(socks["udp_over_tcp"], {"enabled": True, "version": 2})
        # Every rule routes through a selector that can park the connection on the
        # unavailable page, live, without reloading sing-box.
        self.assertIn(
            {
                "type": "selector",
                "tag": "vpn-acme",
                "outbounds": ["socks-acme", "tunnelboard-unavailable"],
                "default": "socks-acme",
                "interrupt_exist_connections": True,
            },
            generated["outbounds"],
        )
        self.assertIn(
            {
                "type": "socks",
                "tag": "tunnelboard-unavailable",
                "server": "127.0.0.1",
                "server_port": 9091,
                "version": "5",
                "network": "tcp",
            },
            generated["outbounds"],
        )
        self.assertTrue(
            all(
                rule.get("outbound") in {None, "direct", "vpn-acme"}
                for rule in route_rules
            )
        )

    def test_unavailable_page_address_is_validated(self):
        for value, message in (
            ("0.0.0.0:9091", "must bind to 127.0.0.1"),
            ("localhost:9091", "must bind to 127.0.0.1"),
            ("127.0.0.1:9090", "clash_api port"),
            ("127.0.0.1:1081", "SOCKS5 port"),
        ):
            with self.subTest(value=value):
                data = base_config([valid_client()])
                data["sing_box"]["unavailable_page"] = value
                with self.assertRaisesRegex(vpn.TunnelBoardError, message):
                    self.write_config(data)
        data = base_config([valid_client()])
        data["sing_box"]["unavailable_page"] = "127.0.0.1:9191"
        self.assertEqual(self.write_config(data).unavailable_page, "127.0.0.1:9191")

    def test_cli_up_uses_the_application_start_path_and_keeps_running_runtimes(self):
        settings = self.write_config(base_config([valid_client()]))
        calls = []

        class Containers:
            def start(self, _settings, client):
                calls.append(("start", client.name))

        with (
            patch.object(vpn, "running_client_names", return_value=("acme",)),
            patch.object(
                vpn, "generate",
                side_effect=lambda *_a, **options: calls.append(("generate", options)) or [],
            ),
            patch("tunnelboard.build.ensure_image", side_effect=lambda _s, client, **_o: calls.append(("image", client.name))),
            patch("tunnelboard.containers.ContainerService", return_value=Containers()),
            patch.object(vpn, "complete_sign_in"),
        ):
            vpn.command_up(settings, ["acme"])

        self.assertEqual(calls[0][0], "generate")
        self.assertEqual(calls[0][1]["preserve_runtime"], ("acme",))
        self.assertEqual(calls[1:], [("image", "acme"), ("start", "acme")])

    def test_cli_gen_preserves_running_connections(self):
        settings = self.write_config(base_config([valid_client()]))
        with (
            patch.object(vpn, "running_client_names", return_value=("acme",)),
            patch.object(vpn, "generate", return_value=[]) as generate,
        ):
            vpn.command_gen(settings, True)
        self.assertEqual(generate.call_args.kwargs["preserve_runtime"], ("acme",))

    def test_every_domain_rule_precedes_every_cidr_rule_across_clients(self):
        network_owner = valid_client("alpha", 1)
        network_owner["routes"] = [{"type": "network", "value": "10.30.0.0/16"}]
        network_owner["internal_dns"] = None
        network_owner["databases"] = []
        domain_owner = valid_client("bravo", 2)
        domain_owner["routes"] = [{"type": "domain", "value": "app.example.net"}]
        domain_owner["internal_dns"] = None
        domain_owner["databases"] = []
        settings = self.write_config(base_config([network_owner, domain_owner]))

        rules = vpn.build_sing_box_config(settings, system="Linux")["route"]["rules"]

        domain_index = next(
            index for index, rule in enumerate(rules)
            if rule.get("outbound") == "vpn-bravo" and "domain" in rule
        )
        cidr_index = max(
            index for index, rule in enumerate(rules)
            if rule.get("outbound") == "vpn-alpha" and "ip_cidr" in rule
            and "action" in rule and rule.get("network") is None
        )
        self.assertLess(domain_index, cidr_index)
        self.assertEqual(rules[-1], {"ip_is_private": True, "action": "route", "outbound": "direct"})

    def test_sing_box_logs_warnings_not_every_destination(self):
        settings = self.write_config(base_config([valid_client()]))
        config = vpn.build_sing_box_config(settings, system="Linux")
        self.assertEqual(config["log"], {"level": "warn", "timestamp": True})

    def test_the_clash_api_secret_is_generated_once_private_and_sent_as_a_bearer(self):
        import os
        import stat

        settings = self.write_config(base_config([valid_client()]))
        self.assertEqual(vpn.clash_api_headers(settings), {})
        self.assertIsNone(vpn.clash_api_secret(settings, create=False))
        generated = vpn.build_sing_box_config(settings, system="Linux")
        again = vpn.build_sing_box_config(settings, system="Linux")
        secret = generated["experimental"]["clash_api"]["secret"]
        self.assertRegex(secret, r"^[A-Za-z0-9_-]{32,}$")
        self.assertEqual(again["experimental"]["clash_api"]["secret"], secret)
        path = vpn.clash_api_secret_path(settings)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            vpn.clash_api_headers(settings), {"Authorization": f"Bearer {secret}"}
        )

    def test_routes_under_the_reserved_probe_domain_are_rejected(self):
        from tunnelboard.routes import normalize_routes

        for value in ("tunnelboard.invalid", "trust-check.tunnelboard.invalid", "*.tunnelboard.invalid"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(vpn.TunnelBoardError, "reserved"):
                    normalize_routes("domain", value)
                with self.assertRaisesRegex(vpn.TunnelBoardError, "reserved"):
                    vpn.normalized_domain_pattern(value, "route.value")

    def test_an_absent_unavailable_page_never_fails_a_configuration(self):
        data = base_config([valid_client()])
        data["sing_box"]["clash_api"] = "127.0.0.1:9091"
        data["sing_box"].pop("unavailable_page", None)
        self.assertEqual(self.write_config(data).unavailable_page, "127.0.0.1:9092")
        data = base_config([valid_client()])
        data["sing_box"].pop("unavailable_page", None)
        self.assertEqual(self.write_config(data).unavailable_page, "127.0.0.1:9091")

    def test_unavailable_page_must_not_use_a_sign_in_callback_port(self):
        from dataclasses import replace

        settings = self.write_config(base_config([valid_client()]))
        client = replace(settings.clients[0], authentication=vpn.AuthMethod.OIDC)
        with self.assertRaisesRegex(vpn.TunnelBoardError, "callback port"):
            vpn.parse_unavailable_page("127.0.0.1:2023", settings.clash_api, (client,))
        self.assertEqual(
            vpn.default_unavailable_page("127.0.0.1:9091", (client,)), "127.0.0.1:9092"
        )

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

    def test_legacy_env_file_never_enters_generated_configuration(self):
        self.write_client_files(with_env=True)
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        compose = (self.root / "generated/clients/acme/compose.yaml").read_text()
        self.assertNotIn("env_file:", compose)

    def test_credential_reference_never_enters_driver_or_compose_documents(self):
        reference = "vpn_" + "e" * 32
        configured = valid_client()
        configured["credential_ref"] = reference
        self.write_client_files()
        settings = self.write_config(base_config([configured]))

        vpn.generate(settings, skip_host_checks=True)

        generated = self.root / "generated"
        rendered = "\n".join(
            path.read_text(encoding="utf-8")
            for path in generated.rglob("*")
            if path.is_file()
        )
        self.assertNotIn(reference, rendered)
        self.assertNotIn("credential_ref", rendered)

    def test_overlapping_cidrs_are_rejected(self):
        first = valid_client("alpha", 1)
        second = valid_client("beta", 2)
        second["routes"][-1] = {"type": "network", "value": "10.20.0.128/25"}
        with self.assertRaisesRegex(vpn.TunnelBoardError, "ambiguous CIDR overlap"):
            self.write_config(base_config([first, second]))

    def test_parent_and_child_domains_across_clients_are_rejected(self):
        first = valid_client("alpha", 1)
        second = valid_client("beta", 2)
        first["routes"][0] = {"type": "domain", "value": "*.example.internal"}
        second["routes"] = [
            {"type": "domain", "value": "api.example.internal"},
            {"type": "network", "value": "10.30.0.0/24"},
        ]
        second["internal_dns"] = "10.30.0.10"
        with self.assertRaisesRegex(vpn.TunnelBoardError, "ambiguous domain overlap"):
            self.write_config(base_config([first, second]))

    def early_tcp_rules(self, clients):
        settings = self.write_config(base_config(clients))
        rules = vpn.build_sing_box_config(settings)["route"]["rules"]
        return rules[: rules.index({"action": "sniff"})]

    def test_tcp_to_a_private_network_is_routed_before_sniffing_so_a_refusal_reaches_the_caller(self):
        client = valid_client()
        client["internal_dns"] = None
        client["routes"].append({"type": "network", "value": "9.9.9.0/24"})

        early = self.early_tcp_rules([client])

        # The public network keeps the sniffed path: a public name may resolve there.
        self.assertEqual(
            early[2:],
            [{"network": "tcp", "ip_cidr": ["10.20.0.0/24"], "action": "route", "outbound": "vpn-acme"}],
        )
        # DNS over TCP is still sniffed and hijacked before any early route.
        self.assertEqual(
            early[:2],
            [{"network": "tcp", "port": 53, "action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}],
        )

    def test_another_clients_internal_dns_domains_keep_sniffing_first(self):
        # beta's internal DNS may answer with an address inside alpha's network; the
        # domain must still win, and only a sniffed connection carries the domain.
        alpha = valid_client("alpha", 1)
        alpha["internal_dns"] = None
        alpha["routes"] = [{"type": "network", "value": "10.20.0.0/24"}]
        beta = valid_client("beta", 2)
        beta["routes"] = [
            {"type": "domain", "value": "internal.beta.example"},
            {"type": "network", "value": "10.30.0.0/24"},
        ]
        beta["internal_dns"] = "10.30.0.10"
        beta["databases"] = []

        early = self.early_tcp_rules([alpha, beta])

        self.assertEqual(
            [rule for rule in early if "ip_cidr" in rule],
            [{"network": "tcp", "ip_cidr": ["10.30.0.0/24"], "action": "route", "outbound": "vpn-beta"}],
        )

    def test_no_early_rules_without_an_eligible_private_network(self):
        client = valid_client()
        client["internal_dns"] = None
        client["routes"] = [
            {"type": "domain", "value": "service.example.com"},
            {"type": "network", "value": "9.9.9.0/24"},
        ]
        client["databases"] = []

        self.assertEqual(self.early_tcp_rules([client]), [])

    def test_domain_route_uses_fakeip_without_a_manual_internal_resolver(self):
        client = valid_client()
        client["routes"] = [{"type": "domain", "value": "service.example.com"}]
        client["internal_dns"] = None
        client["databases"] = []
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)

        self.assertEqual(
            [server["tag"] for server in generated["dns"]["servers"]],
            ["dns-public", "dns-vpn-domains"],
        )
        dns_rule = next(
            rule for rule in generated["dns"]["rules"] if "domain" in rule
        )
        self.assertEqual(dns_rule["server"], "dns-vpn-domains")
        domain_route = next(
            rule for rule in generated["route"]["rules"] if "domain" in rule
        )
        self.assertEqual(domain_route["outbound"], "vpn-acme")
        self.assertNotIn("domain_suffix", domain_route)
        self.assertEqual(
            generated["experimental"]["cache_file"],
            {
                "enabled": True,
                "path": "cache.db",
                "store_fakeip": True,
            },
        )

    def test_database_hostname_needs_no_manual_internal_resolver(self):
        client = valid_client()
        client["routes"] = [
            route for route in client["routes"] if route["type"] != "domain"
        ]
        client["internal_dns"] = None

        settings = self.write_config(base_config([client]))

        self.assertEqual(settings.clients[0].databases[0].host, "db.internal.acme.example")
        self.assertIn(
            "dns-vpn-domains",
            [server["tag"] for server in vpn.build_sing_box_config(settings)["dns"]["servers"]],
        )

    def test_wildcard_domain_routes_only_subdomains(self):
        client = valid_client()
        client["routes"] = [
            {"type": "domain", "value": "*.service.example.com"},
            {"type": "network", "value": "10.20.0.0/24"},
        ]
        client["databases"] = []
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)

        domain_route = next(
            rule for rule in generated["route"]["rules"] if "domain_suffix" in rule
        )
        self.assertEqual(domain_route["domain_suffix"], [".service.example.com"])
        self.assertNotIn("domain", domain_route)

    def test_fortinet_gateway_bypasses_its_own_wildcard_before_sign_in(self):
        client = {
            "name": "customer-a",
            "index": 3,
            "driver": "fortinet",
            "authentication": "saml",
            "driver_config": {
                "gateway": "vpn.department.example",
                "sso_port": 8020,
            },
            "routes": [
                {"type": "domain", "value": "*.department.example"}
            ],
            "internal_dns": None,
        }
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)
        dns_rules = generated["dns"]["rules"]
        route_rules = generated["route"]["rules"]
        direct_dns = next(
            index
            for index, rule in enumerate(dns_rules)
            if rule.get("domain") == ["vpn.department.example"]
        )
        wildcard_dns = next(
            index for index, rule in enumerate(dns_rules) if "domain_suffix" in rule
        )
        direct_route = next(
            index
            for index, rule in enumerate(route_rules)
            if rule.get("domain") == ["vpn.department.example"]
        )
        wildcard_route = next(
            index for index, rule in enumerate(route_rules) if "domain_suffix" in rule
        )

        self.assertEqual(dns_rules[direct_dns]["server"], "dns-public")
        self.assertEqual(route_rules[direct_route]["outbound"], "direct")
        self.assertLess(direct_dns, wildcard_dns)
        self.assertLess(direct_route, wildcard_route)

    def test_fortinet_certificate_pin_is_validated_before_container_generation(self):
        client = {
            "name": "customer-a",
            "index": 3,
            "driver": "fortinet",
            "authentication": "saml",
            "driver_config": {
                "gateway": "vpn.department.example",
                "trusted_cert": "not-a-sha256-digest",
            },
            "routes": [],
            "internal_dns": None,
        }

        with self.assertRaisesRegex(vpn.TunnelBoardError, "trusted_cert.*64 hexadecimal"):
            self.write_config(base_config([client]))

    def test_profile_gateway_uses_the_same_direct_bootstrap_rule(self):
        self.write_client_files(
            profile="client\nremote vpn.service.example.com 443 tcp\n"
        )
        client = valid_client()
        client["routes"] = [
            {"type": "domain", "value": "*.service.example.com"},
            {"type": "network", "value": "10.20.0.0/24"},
        ]
        client["internal_dns"] = None
        client["databases"] = []
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)

        self.assertIn(
            {
                "domain": ["vpn.service.example.com"],
                "action": "route",
                "server": "dns-public",
            },
            generated["dns"]["rules"],
        )
        self.assertIn(
            {
                "domain": ["vpn.service.example.com"],
                "action": "route",
                "outbound": "direct",
            },
            generated["route"]["rules"],
        )

    def test_macos_lets_the_operating_system_select_the_tun_name(self):
        settings = self.write_config(base_config())

        generated = vpn.build_sing_box_config(settings, system="Darwin")

        self.assertNotIn("interface_name", generated["inbounds"][0])

    def test_linux_keeps_the_stable_tun_name(self):
        settings = self.write_config(base_config())

        generated = vpn.build_sing_box_config(settings, system="Linux")

        self.assertEqual(generated["inbounds"][0]["interface_name"], "tunnelboard0")

    def test_tun_completes_tcp_handshakes_only_after_the_outbound_connects(self):
        # The system and mixed stacks let the host kernel accept every SYN before
        # the SOCKS5 CONNECT runs, so a closed remote port looks open. gVisor
        # holds the SYN until the outbound succeeds and answers a failure with RST.
        settings = self.write_config(base_config())

        for system in ("Darwin", "Linux", "Windows"):
            with self.subTest(system=system):
                generated = vpn.build_sing_box_config(settings, system=system)
                self.assertEqual(generated["inbounds"][0]["stack"], "gvisor")

    def test_local_ip_alias_uses_fakeip_then_overrides_the_socks_destination(self):
        client = valid_client()
        client["internal_dns"] = None
        client["databases"] = []
        client["routes"] = [
            {
                "type": "ip",
                "value": "10.20.0.8",
                "alias": "database.internal",
            }
        ]
        settings = self.write_config(base_config([client]))

        generated = vpn.build_sing_box_config(settings)

        fakeip = next(
            server
            for server in generated["dns"]["servers"]
            if server["tag"] == "dns-vpn-domains"
        )
        self.assertEqual(fakeip["type"], "fakeip")
        dns_rule = next(
            rule
            for rule in generated["dns"]["rules"]
            if rule.get("domain") == ["database.internal"]
        )
        self.assertEqual(dns_rule["server"], "dns-vpn-domains")
        alias_route = next(
            rule
            for rule in generated["route"]["rules"]
            if rule.get("domain") == ["database.internal"]
        )
        self.assertEqual(alias_route["outbound"], "vpn-acme")
        self.assertEqual(alias_route["override_address"], "10.20.0.8")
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
        with self.assertRaisesRegex(vpn.TunnelBoardError, "safe path"):
            self.write_config(base_config([client]))

    def test_database_ip_must_be_covered_by_client_subnet(self):
        client = valid_client()
        client["databases"][0]["host"] = "10.30.0.5"
        with self.assertRaisesRegex(vpn.TunnelBoardError, "not covered"):
            self.write_config(base_config([client]))

    def test_unsafe_openvpn_reference_is_rejected_and_previous_output_survives(self):
        self.write_client_files()
        settings = self.write_config(base_config([valid_client()]))
        vpn.generate(settings, skip_host_checks=True)
        marker = self.root / "generated/marker"
        marker.write_text("keep", encoding="utf-8")

        profile = self.root / "clients/acme/acme.ovpn"
        profile.write_text("remote 192.0.2.10 1194\nkey ../private.key\n", encoding="utf-8")
        with self.assertRaisesRegex(vpn.TunnelBoardError, "non-portable path"):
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

        with self.assertRaisesRegex(vpn.TunnelBoardError, "could not resolve"):
            vpn.prepare_openvpn_runtime_profile(
                settings, settings.clients[0], lambda _hostname: ()
            )
        self.assertEqual(generated.read_text(encoding="utf-8"), previous)

    def test_connectivity_test_without_internal_dns_connects_by_name(self):
        import contextlib
        import io
        import socket as socket_module

        def client(internal_dns):
            entry = {
                "name": "alpha",
                "index": 1,
                "driver": "openvpn",
                "config": "alpha.ovpn",
                "routes": [{"type": "domain", "value": "example.com"}],
                "test_hosts": ["app.example.com"],
                "databases": [
                    {"name": "orders", "type": "postgres", "host": "db.example.com", "port": 5432}
                ],
            }
            if internal_dns:
                entry["internal_dns"] = internal_dns
            return vpn.parse_clients([entry])[0]

        connected = []

        @contextlib.contextmanager
        def connect(_port, host, port):
            connected.append((host, port))
            yield None

        settings = SimpleNamespace(clients=(client(None),))
        with patch.object(vpn, "socks5_reachable", return_value=True), patch.object(
            vpn, "socks5_connect", connect
        ), patch.object(
            vpn, "dns_query_via_socks_endpoint", side_effect=AssertionError("no DNS server")
        ), contextlib.redirect_stdout(io.StringIO()):
            vpn.command_test(settings, "alpha")
        self.assertEqual(connected, [("db.example.com", 5432)])

        # A DNS timeout is one failed check, reported with the rest.
        settings = SimpleNamespace(clients=(client("10.20.0.53"),))
        with patch.object(vpn, "socks5_reachable", return_value=True), patch.object(
            vpn, "dns_query_via_socks_endpoint", side_effect=socket_module.timeout("timed out")
        ), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(vpn.TunnelBoardError, "app.example.com DNS: timed out"):
                vpn.command_test(settings, "alpha")

    def test_openvpn_endpoint_resolution_prefers_ipv4(self):
        answers = [
            (None, None, None, None, ("2001:db8::10", 0, 0, 0)),
            (None, None, None, None, ("192.0.2.10", 0)),
        ]
        with patch("tunnelboard.core.socket.getaddrinfo", return_value=answers):
            self.assertEqual(
                vpn.resolve_openvpn_remote("vpn.example.com"),
                ("192.0.2.10", "2001:db8::10"),
            )

    def test_socks5_probe_asks_only_whether_the_endpoint_is_open(self):
        # The greeting, and nothing through the proxy: what is reachable through the
        # tunnel is the driver's own health conjunction to answer, from inside the
        # container. Asking for a target here meant naming one, and the one this
        # probe used to name was Gluetun's control server.
        stream = Socks5ProbeSocket([b"\x05\x00"])
        with patch(
            "tunnelboard.core.socket.create_connection", return_value=stream
        ) as connect:
            self.assertTrue(vpn.socks5_reachable("127.0.0.2", 1081, timeout=0.25))

        connect.assert_called_once_with(("127.0.0.2", 1081), timeout=0.25)
        self.assertEqual(stream.timeout, 0.25)
        self.assertEqual(stream.sent, [b"\x05\x01\x00"])
        self.assertTrue(stream.closed)

    def test_socks5_probe_rejects_an_invalid_handshake(self):
        stream = Socks5ProbeSocket([b"\x05\xff"])
        with patch("tunnelboard.core.socket.create_connection", return_value=stream):
            self.assertFalse(vpn.socks5_reachable("127.0.0.1", 1081))
        self.assertTrue(stream.closed)

    def test_version_output_parser(self):
        self.assertEqual(
            vpn.parse_sing_box_version("sing-box version 1.14.10\nEnvironment: go1.25"),
            "1.14.10",
        )

    def test_public_dns_must_be_https(self):
        data = base_config()
        data["sing_box"]["public_dns"] = "udp://1.1.1.1"
        with self.assertRaisesRegex(vpn.TunnelBoardError, "HTTPS URL"):
            self.write_config(data)

    def test_resolver_and_listener_addresses_are_validated_strictly(self):
        for value, message in (
            ("https://1.1.1.1:70000/dns-query", "invalid port"),
            ("https://dns.example.com/dns-query", "by IP address"),
        ):
            with self.subTest(value=value), self.assertRaisesRegex(vpn.TunnelBoardError, message):
                vpn.parse_public_dns(value)
        self.assertEqual(
            vpn.parse_public_dns("https://[2606:4700:4700::1111]:443/dns-query"),
            "https://[2606:4700:4700::1111]:443/dns-query",
        )
        for value in ("127.0.0.1:9_090", "127.0.0.1: 9090", "127.0.0.1:+90", "127.0.0.1:９０９０"):
            with self.subTest(value=value), self.assertRaisesRegex(vpn.TunnelBoardError, "invalid port"):
                vpn.parse_host_port(value, "sing_box.clash_api")
        self.assertEqual(vpn.parse_host_port("127.0.0.1:9090", "sing_box.clash_api"), "127.0.0.1:9090")



class RunProcessTimeoutTestCase(unittest.TestCase):
    def test_a_bounded_command_that_hangs_is_reported_not_waited_for(self):
        sleep = shutil.which("sleep")
        if sleep is None:  # pragma: no cover - every supported host has sleep
            self.skipTest("sleep is not available")
        with self.assertRaisesRegex(vpn.TunnelBoardError, "did not finish within"):
            vpn.run_process([sleep, "5"], capture=True, timeout=0.1)

if __name__ == "__main__":
    unittest.main()
