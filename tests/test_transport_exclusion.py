# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import ipaddress
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tunnelboard.core as core
from tunnelboard.errors import TunnelBoardError
from tunnelboard.transport_exclusion import (
    NOT_GLOBAL_UNICAST,
    PLATFORM_DEFAULTS,
    ROUTE_OVERLAP,
    TRANSPORT_EXCLUSION_LIMIT,
    address_rejection,
    default_enabled,
    exclusion_enabled,
    exclusion_prefixes,
    literal_transport_exclusions,
    routed_conflict,
    transport_hosts,
)


def base_config(clients=None, **sing_box):
    return {
        "sing_box": {
            "version": "1.13.14",
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
            **sing_box,
        },
        "clients": clients or [],
    }


def openvpn_client(name="customer-a", index=1, routes=None):
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": routes
        if routes is not None
        else [{"type": "network", "value": "10.20.0.0/24"}],
        "internal_dns": None,
    }


def fortinet_client(gateway, name="customer-b", index=2):
    return {
        "name": name,
        "index": index,
        "driver": "fortinet",
        "driver_config": {"gateway": gateway},
        "routes": [{"type": "network", "value": "10.30.0.0/24"}],
        "internal_dns": None,
    }


def pangolin_client(name="customer-c", index=3):
    return {
        "name": name,
        "index": index,
        "driver": "pangolin",
        "authentication": "device",
        "driver_config": {"endpoint": "https://pangolin.example.net"},
        "routes": [{"type": "network", "value": "10.40.0.0/24"}],
        "internal_dns": None,
    }


class TransportExclusionTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config_path = self.root / "clients.json"

    def write_profile(self, name, remotes):
        directory = self.root / "clients" / name
        directory.mkdir(parents=True, exist_ok=True)
        lines = ["client"] + [f"remote {remote}" for remote in remotes]
        (directory / f"{name}.ovpn").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def write_azure_profile(self, name, gateway):
        directory = self.root / "clients" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"{name}.xml").write_text(
            "<AzVpnProfile><fqdn>"
            f"{gateway}"
            "</fqdn><transportprotocol>tcp</transportprotocol>"
            "<tenant>https://login.example.org/tenant/</tenant></AzVpnProfile>",
            encoding="utf-8",
        )

    def load(self, document):
        self.config_path.write_text(json.dumps(document), encoding="utf-8")
        return core.load_settings(self.config_path)


class DefaultsAndSettingTestCase(TransportExclusionTestCase):
    def test_every_platform_default_is_disabled(self):
        self.assertEqual(
            dict(PLATFORM_DEFAULTS), {"Darwin": False, "Linux": False, "Windows": False}
        )
        for system in ("Darwin", "Linux", "Windows", "FreeBSD"):
            self.assertFalse(default_enabled(system))

    def test_unset_setting_follows_the_platform_default(self):
        settings = self.load(base_config())

        self.assertIsNone(settings.transport_endpoint_exclusion)
        self.assertFalse(exclusion_enabled(settings, "Darwin"))

    def test_explicit_setting_overrides_the_platform_default(self):
        enabled = self.load(base_config(transport_endpoint_exclusion=True))
        disabled = self.load(base_config(transport_endpoint_exclusion=False))

        self.assertTrue(exclusion_enabled(enabled, "Linux"))
        self.assertFalse(exclusion_enabled(disabled, "Darwin"))

    def test_setting_must_be_boolean(self):
        with self.assertRaisesRegex(TunnelBoardError, "transport_endpoint_exclusion"):
            self.load(base_config(transport_endpoint_exclusion="yes"))

    def test_example_configuration_leaves_the_platform_default_in_charge(self):
        example = json.loads(
            (Path(__file__).resolve().parent.parent / "clients.example.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertNotIn("transport_endpoint_exclusion", example["sing_box"])


class AddressValidationTestCase(TransportExclusionTestCase):
    def test_public_unicast_hosts_are_excludable(self):
        for text in ("203.0.113.10", "198.51.100.1", "8.8.8.8", "2001:db8::1"):
            self.assertIsNone(address_rejection(ipaddress.ip_address(text)), text)

    def test_every_rejected_range_matches_the_routing_service(self):
        rejected = (
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "::1",
            "::",
            "10.1.2.3",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.1.1",
            "fe80::1",
            "224.0.0.251",
            "ff02::fb",
            "240.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "198.19.255.254",
            "fc00::1",
            "fc00:0:3fff::1",
            "fd00::1",
            "64:ff9b::cb00:710a",
            "::ffff:203.0.113.10",
        )
        for text in rejected:
            self.assertEqual(
                address_rejection(ipaddress.ip_address(text)), NOT_GLOBAL_UNICAST, text
            )

    def test_routed_cidrs_aliases_and_the_tun_range_conflict(self):
        client = openvpn_client(
            routes=[
                {"type": "network", "value": "203.0.113.0/28"},
                {"type": "network", "value": "2001:db8:1::/64"},
                {
                    "type": "ip",
                    "value": "203.0.113.200",
                    "alias": "db.internal.example.com",
                },
            ]
        )
        settings = self.load(base_config([client]))

        for text in ("203.0.113.5", "2001:db8:1::10", "203.0.113.200"):
            self.assertEqual(
                routed_conflict(ipaddress.ip_address(text), settings), ROUTE_OVERLAP, text
            )
        self.assertIsNone(routed_conflict(ipaddress.ip_address("198.51.100.7"), settings))

    def test_exclusion_prefixes_render_canonical_host_prefixes(self):
        settings = self.load(base_config())

        self.assertEqual(
            exclusion_prefixes(settings, ("203.0.113.10", "2001:DB8:0:0:1:0:0:1")),
            ["203.0.113.10/32", "2001:db8::1:0:0:1/128"],
        )

    def test_exclusion_prefixes_reject_invalid_sets(self):
        settings = self.load(
            base_config([openvpn_client(routes=[{"type": "network", "value": "203.0.113.0/24"}])])
        )
        cases = (
            (("not-an-address",), "invalid address"),
            (("10.0.0.1",), "public unicast"),
            (("203.0.113.10",), "routed VPN destination"),
            (("198.51.100.1", "198.51.100.1"), "duplicate"),
            (tuple(f"198.51.100.{i}" for i in range(1, TRANSPORT_EXCLUSION_LIMIT + 2)), "exceeds"),
        )
        for addresses, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(TunnelBoardError, message):
                    exclusion_prefixes(settings, addresses)


class TransportHostTestCase(TransportExclusionTestCase):
    def test_openvpn_uses_every_remote(self):
        self.write_profile("customer-a", ["203.0.113.10 1194", "vpn.example.com 443 tcp"])
        settings = self.load(base_config([openvpn_client()]))

        self.assertEqual(
            transport_hosts(settings, settings.clients[0]),
            ("203.0.113.10", "vpn.example.com"),
        )

    def test_azure_excludes_the_identity_service(self):
        self.write_azure_profile("customer-a", "gateway.example.net")
        client = {
            "name": "customer-a",
            "index": 1,
            "driver": "azure",
            "authentication": "oidc",
            "config": "customer-a.xml",
            "routes": [],
            "internal_dns": None,
        }
        settings = self.load(base_config([client]))

        self.assertEqual(
            transport_hosts(settings, settings.clients[0]), ("gateway.example.net",)
        )

    def test_fortinet_uses_the_configured_gateway(self):
        settings = self.load(base_config([fortinet_client("198.51.100.20")]))

        self.assertEqual(transport_hosts(settings, settings.clients[0]), ("198.51.100.20",))

    def test_pangolin_transport_is_discovered_only_at_runtime(self):
        settings = self.load(base_config([pangolin_client()]))

        self.assertIsNone(transport_hosts(settings, settings.clients[0]))


class GenerationTestCase(TransportExclusionTestCase):
    def test_disabled_exclusion_leaves_the_inbound_unchanged(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.load(base_config([openvpn_client()]))

        core.generate(settings, skip_host_checks=True)

        generated = json.loads(
            (self.root / "generated" / "sing-box" / "config.json").read_text(encoding="utf-8")
        )
        self.assertNotIn("route_exclude_address", generated["inbounds"][0])

    def test_offline_generation_uses_only_literal_endpoints_and_never_resolves(self):
        self.write_profile("customer-a", ["203.0.113.10 1194", "vpn.example.com 1194"])
        settings = self.load(
            base_config(
                [
                    openvpn_client(),
                    fortinet_client("10.99.0.1"),
                    pangolin_client(),
                ],
                transport_endpoint_exclusion=True,
            )
        )

        with patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("generation resolved a name")
        ):
            core.generate(settings, skip_host_checks=True)

        generated = json.loads(
            (self.root / "generated" / "sing-box" / "config.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            generated["inbounds"][0]["route_exclude_address"], ["203.0.113.10/32"]
        )

    def test_literal_exclusions_skip_routed_addresses(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        routed = openvpn_client(
            name="customer-b",
            index=2,
            routes=[{"type": "network", "value": "203.0.113.0/24"}],
        )
        routed["config"] = None
        routed["driver"] = "fortinet"
        routed["driver_config"] = {"gateway": "198.51.100.20"}
        settings = self.load(base_config([openvpn_client(), routed]))

        self.assertEqual(literal_transport_exclusions(settings), ("198.51.100.20",))

    def test_exclusions_are_emitted_only_when_present(self):
        settings = self.load(base_config())

        without = core.build_sing_box_config(settings, system="Linux")
        with_exclusions = core.build_sing_box_config(
            settings, system="Darwin", transport_exclusions=("203.0.113.10", "2001:db8::10")
        )

        self.assertNotIn("route_exclude_address", without["inbounds"][0])
        inbound = with_exclusions["inbounds"][0]
        self.assertEqual(
            inbound["route_exclude_address"], ["203.0.113.10/32", "2001:db8::10/128"]
        )
        # The exclusion never weakens the strict auto-routed TUN.
        self.assertTrue(inbound["auto_route"])
        self.assertTrue(inbound["strict_route"])

    def test_a_moved_gateway_falls_back_to_the_existing_tun_and_direct_path(self):
        """A stale excluded address only bypasses the TUN for that address.

        When a gateway moves, its new address is not excluded, so its transport
        takes the same TUN path and final direct route it uses today.
        """
        settings = self.load(base_config([openvpn_client()]))
        baseline = core.build_sing_box_config(settings, system="Darwin")
        stale = core.build_sing_box_config(
            settings, system="Darwin", transport_exclusions=("203.0.113.10",)
        )

        self.assertEqual(stale["route"], baseline["route"])
        self.assertEqual(stale["dns"], baseline["dns"])
        self.assertEqual(stale["route"]["final"], "direct")
        moved = ipaddress.ip_address("203.0.113.99")
        self.assertNotIn(
            moved,
            [
                ipaddress.ip_network(prefix).network_address
                for prefix in stale["inbounds"][0]["route_exclude_address"]
            ],
        )


if __name__ == "__main__":
    unittest.main()
