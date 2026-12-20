# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import io
import ipaddress
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import tunnelboard.core as core
from tunnelboard.errors import TunnelBoardError
from tunnelboard.transport_exclusion import (
    COVERAGE_REASONS,
    INVALID_ENDPOINT,
    LIMIT_EXCEEDED,
    NO_RUNTIME_RECORD,
    CONFIGURATION_CHANGED,
    NOT_ACTIVE,
    NOT_GLOBAL_UNICAST,
    PLATFORM_DEFAULTS,
    ROUTE_OVERLAP,
    ROUTED_DOMAIN,
    RUNTIME_ENDPOINT,
    TRANSPORT_EXCLUSION_LIMIT,
    UNRESOLVED,
    active_transport_exclusions,
    address_rejection,
    bounded_resolver,
    configuration_fingerprint,
    default_enabled,
    exclusion_enabled,
    exclusion_prefixes,
    literal_transport_exclusions,
    plan_transport_exclusions,
    read_runtime_record,
    routed_conflict,
    runtime_record_path,
    transport_hosts,
    write_runtime_record,
)


def base_config(clients=None, **sing_box):
    return {
        "sing_box": {
            "version": "1.14.10",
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


def resolver_from(answers):
    def resolve(host):
        if host not in answers:
            raise TunnelBoardError(f"could not resolve {host}")
        return answers[host]

    return resolve


class PlanTestCase(TransportExclusionTestCase):
    def settings_with(self, clients, **sing_box):
        return self.load(base_config(clients, transport_endpoint_exclusion=True, **sing_box))

    def record(self, settings, name, addresses):
        client = next(item for item in settings.clients if item.name == name)
        write_runtime_record(settings, client, resolver_from({}) if not addresses else (lambda _h: addresses))
        return client

    def coverage(self, plan, name):
        return next(item for item in plan.connections if item.name == name)

    def test_a_running_connection_excluded_by_the_active_routes_is_kept(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        self.record(settings, "customer-b", ())

        plan = plan_transport_exclusions(
            settings,
            ("customer-b",),
            resolver=None,
            active_exclusions={"198.51.100.20"},
        )

        item = self.coverage(plan, "customer-b")
        self.assertTrue(item.covered, item)
        self.assertEqual(item.addresses, ("198.51.100.20",))
        self.assertEqual(plan.addresses, ("198.51.100.20",))
        self.assertTrue(plan.keeps("customer-b"))

    def test_first_activation_after_enabling_restarts_the_connection(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        self.record(settings, "customer-b", ())

        plan = plan_transport_exclusions(settings, ("customer-b",), resolver=None)

        self.assertEqual(self.coverage(plan, "customer-b").reason, NOT_ACTIVE)
        self.assertFalse(plan.keeps("customer-b"))
        # It is still excluded from now on, so the next activation can keep it.
        self.assertEqual(plan.addresses, ("198.51.100.20",))

    def test_a_disabled_plan_never_keeps_connections(self):
        settings = self.load(base_config([fortinet_client("198.51.100.20")]))
        self.record(settings, "customer-b", ())

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertFalse(plan.enabled)
        self.assertTrue(self.coverage(plan, "customer-b").covered)
        self.assertFalse(plan.keeps("customer-b"))

    def test_a_running_connection_without_a_record_is_not_covered(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertEqual(self.coverage(plan, "customer-b").reason, NO_RUNTIME_RECORD)

    def test_a_driver_input_change_restarts_an_otherwise_covered_connection(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        self.record(settings, "customer-b", ())
        changed = fortinet_client("198.51.100.20")
        changed["internal_dns"] = "10.30.0.53"
        settings = self.settings_with([changed])

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertEqual(self.coverage(plan, "customer-b").reason, CONFIGURATION_CHANGED)
        self.assertFalse(plan.keeps("customer-b"))
        # The transport address stays excluded while the old container still runs.
        self.assertEqual(plan.addresses, ("198.51.100.20",))

    def test_a_profile_change_restarts_an_otherwise_covered_connection(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.settings_with([openvpn_client()])
        self.record(settings, "customer-a", ())
        profile = self.root / "clients" / "customer-a" / "customer-a.ovpn"
        profile.write_text(profile.read_text() + "verb 4\n", encoding="utf-8")

        plan = plan_transport_exclusions(
            settings, ("customer-a",), resolver=None, active_exclusions={"203.0.113.10"}
        )

        self.assertEqual(self.coverage(plan, "customer-a").reason, CONFIGURATION_CHANGED)
        self.assertFalse(plan.keeps("customer-a"))

    def test_a_route_only_change_keeps_the_connection(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        self.record(settings, "customer-b", ())
        changed = fortinet_client("198.51.100.20")
        changed["routes"] = [
            {"type": "network", "value": "10.30.0.0/24"},
            {"type": "network", "value": "10.31.0.0/24"},
        ]
        settings = self.settings_with([changed])

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertTrue(self.coverage(plan, "customer-b").covered)
        self.assertTrue(plan.keeps("customer-b"))

    def test_a_record_without_a_configuration_fingerprint_is_not_trusted(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        client = self.record(settings, "customer-b", ())
        path = runtime_record_path(settings, client)
        document = json.loads(path.read_text(encoding="utf-8"))
        document["configuration"] = None
        path.write_text(json.dumps(document), encoding="utf-8")

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertEqual(self.coverage(plan, "customer-b").reason, CONFIGURATION_CHANGED)

    def test_a_first_schema_record_is_not_trusted(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        client = self.record(settings, "customer-b", ())
        path = runtime_record_path(settings, client)
        document = json.loads(path.read_text(encoding="utf-8"))
        document["schema_version"] = 1
        del document["configuration"]
        path.write_text(json.dumps(document), encoding="utf-8")

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertEqual(self.coverage(plan, "customer-b").reason, NO_RUNTIME_RECORD)

    def test_pangolin_is_not_covered_and_contributes_no_address(self):
        settings = self.settings_with([pangolin_client()])

        plan = plan_transport_exclusions(settings, ("customer-c",), resolver=resolver_from({}))

        self.assertEqual(self.coverage(plan, "customer-c").reason, RUNTIME_ENDPOINT)
        self.assertEqual(plan.addresses, ())

    def test_a_gateway_sharing_a_routed_address_is_never_excluded(self):
        routed = openvpn_client(
            name="customer-a",
            index=1,
            routes=[{"type": "network", "value": "198.51.100.0/24"}],
        )
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.settings_with([routed, fortinet_client("198.51.100.20")])
        self.record(settings, "customer-b", ())

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertEqual(self.coverage(plan, "customer-b").reason, ROUTE_OVERLAP)
        self.assertNotIn("198.51.100.20", plan.addresses)
        self.assertEqual(plan.addresses, ("203.0.113.10",))

    def test_a_gateway_name_inside_a_routed_domain_is_never_excluded(self):
        self.write_profile("customer-a", ["vpn.example.com 443 tcp"])
        client = openvpn_client(routes=[{"type": "domain", "value": "*.example.com"}])
        settings = self.settings_with([client])

        plan = plan_transport_exclusions(
            settings, (), resolver=resolver_from({"vpn.example.com": ("203.0.113.10",)})
        )

        self.assertEqual(self.coverage(plan, "customer-a").reason, ROUTED_DOMAIN)
        self.assertEqual(plan.addresses, ())

    def test_unresolved_names_are_reported_for_stopped_connections(self):
        self.write_profile("customer-a", ["vpn.example.net 1194"])
        settings = self.settings_with([openvpn_client()])

        offline = plan_transport_exclusions(settings, (), resolver=None)
        failed = plan_transport_exclusions(settings, (), resolver=resolver_from({}))
        resolved = plan_transport_exclusions(
            settings, (), resolver=resolver_from({"vpn.example.net": ("203.0.113.10", "2001:db8::10")})
        )

        self.assertEqual(self.coverage(offline, "customer-a").reason, UNRESOLVED)
        self.assertEqual(self.coverage(failed, "customer-a").reason, UNRESOLVED)
        self.assertTrue(self.coverage(resolved, "customer-a").covered)
        self.assertEqual(resolved.addresses, ("203.0.113.10", "2001:db8::10"))

    def test_a_profile_that_cannot_be_read_is_an_invalid_endpoint(self):
        settings = self.settings_with([openvpn_client()])

        plan = plan_transport_exclusions(settings, (), resolver=None)

        self.assertEqual(self.coverage(plan, "customer-a").reason, INVALID_ENDPOINT)

    def test_running_records_take_priority_within_the_limit(self):
        clients = [
            fortinet_client(f"198.51.100.{index}", name=f"customer-{index}", index=index)
            for index in range(1, TRANSPORT_EXCLUSION_LIMIT + 3)
        ]
        for client in clients:
            client["routes"] = []
        settings = self.settings_with(clients)
        last = f"customer-{TRANSPORT_EXCLUSION_LIMIT + 2}"
        self.record(settings, last, ())

        plan = plan_transport_exclusions(
            settings,
            (last,),
            resolver=None,
            active_exclusions={f"198.51.100.{TRANSPORT_EXCLUSION_LIMIT + 2}"},
        )

        self.assertEqual(len(plan.addresses), TRANSPORT_EXCLUSION_LIMIT)
        self.assertTrue(self.coverage(plan, last).covered)
        self.assertEqual(
            self.coverage(plan, f"customer-{TRANSPORT_EXCLUSION_LIMIT + 1}").reason,
            LIMIT_EXCEEDED,
        )

    def test_a_stale_gateway_address_is_kept_only_while_its_container_runs(self):
        """A gateway that moved keeps its old address excluded until restart.

        The running container still uses the address it was started with. Once it
        is no longer running, the stale address leaves the exclusion set and any
        traffic to it falls back to the existing TUN and direct path.
        """
        self.write_profile("customer-a", ["vpn.example.net 1194"])
        settings = self.settings_with([openvpn_client()])
        moved = resolver_from({"vpn.example.net": ("203.0.113.99",)})
        self.record(settings, "customer-a", ("203.0.113.10",))

        running = plan_transport_exclusions(
            settings, ("customer-a",), resolver=moved, active_exclusions={"203.0.113.10"}
        )
        stopped = plan_transport_exclusions(settings, (), resolver=moved)

        self.assertTrue(self.coverage(running, "customer-a").covered)
        self.assertEqual(running.addresses, ("203.0.113.10", "203.0.113.99"))
        self.assertEqual(stopped.addresses, ("203.0.113.99",))
        generated = core.build_sing_box_config(
            settings, system="Darwin", transport_exclusions=stopped.addresses
        )
        self.assertEqual(
            generated["inbounds"][0]["route_exclude_address"], ["203.0.113.99/32"]
        )
        self.assertEqual(generated["route"]["final"], "direct")

    def test_a_tampered_record_never_widens_the_exclusion(self):
        settings = self.settings_with([fortinet_client("198.51.100.20")])
        client = settings.clients[0]
        path = runtime_record_path(settings, client)
        path.parent.mkdir(parents=True)
        path.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "discovered_at_runtime": False,
                    "addresses": ["10.0.0.1", "198.51.100.20"],
                    "configuration": configuration_fingerprint(settings, client),
                }
            ),
            encoding="utf-8",
        )

        plan = plan_transport_exclusions(
            settings, ("customer-b",), resolver=None, active_exclusions={"198.51.100.20"}
        )

        self.assertEqual(self.coverage(plan, "customer-b").reason, NOT_GLOBAL_UNICAST)
        self.assertEqual(plan.addresses, ("198.51.100.20",))

    def test_every_reported_reason_is_documented(self):
        self.assertEqual(
            set(COVERAGE_REASONS),
            {
                "runtime_endpoint",
                "invalid_endpoint",
                "unresolved",
                "no_runtime_record",
                "not_global_unicast",
                "route_overlap",
                "routed_domain",
                "limit_exceeded",
                "not_active",
                "configuration_changed",
            },
        )


class RuntimeRecordTestCase(TransportExclusionTestCase):
    def test_records_round_trip_privately(self):
        settings = self.load(base_config([fortinet_client("198.51.100.20")]))
        client = settings.clients[0]

        write_runtime_record(settings, client, resolver_from({}))

        path = runtime_record_path(settings, client)
        self.assertEqual(read_runtime_record(settings, client), ("198.51.100.20",))
        if os.name != "nt":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_runtime_discovered_transport_is_recorded_as_unknown(self):
        settings = self.load(base_config([pangolin_client()]))
        client = settings.clients[0]

        write_runtime_record(settings, client, resolver_from({}))

        self.assertIsNone(read_runtime_record(settings, client))

    def test_a_failed_resolution_removes_the_previous_record(self):
        self.write_profile("customer-a", ["vpn.example.net 1194"])
        settings = self.load(base_config([openvpn_client()]))
        client = settings.clients[0]
        write_runtime_record(settings, client, lambda _host: ("203.0.113.10",))

        write_runtime_record(settings, client, resolver_from({}))

        self.assertFalse(runtime_record_path(settings, client).exists())

    def test_invalid_records_are_ignored(self):
        settings = self.load(base_config([fortinet_client("198.51.100.20")]))
        client = settings.clients[0]
        path = runtime_record_path(settings, client)
        path.parent.mkdir(parents=True)
        for content in ("not json", "[]", json.dumps({"schema_version": 2}), "x" * 20000):
            path.write_text(content, encoding="utf-8")
            self.assertIsNone(read_runtime_record(settings, client))

    def test_active_exclusions_are_read_from_the_installed_configuration(self):
        target = self.root / "installed" / "config.json"
        target.parent.mkdir()
        settings = self.load(base_config(install_path=str(target)))
        self.assertEqual(active_transport_exclusions(settings), frozenset())

        target.write_text(
            json.dumps(
                {
                    "inbounds": [
                        {"route_exclude_address": ["203.0.113.10/32", "2001:db8::10/128", "198.51.100.0/24", 3]}
                    ]
                }
            ),
            encoding="utf-8",
        )

        self.assertEqual(
            active_transport_exclusions(settings), frozenset({"203.0.113.10", "2001:db8::10"})
        )

    def test_resolution_is_bounded(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def blocked(*_args, **_kwargs):
            release.wait(5)
            return []

        with patch.object(socket, "getaddrinfo", side_effect=blocked):
            with self.assertRaisesRegex(TunnelBoardError, "could not resolve"):
                bounded_resolver(0.05)("vpn.example.net")

    def test_resolution_returns_distinct_addresses(self):
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
        ]
        with patch.object(socket, "getaddrinfo", return_value=answers):
            self.assertEqual(
                bounded_resolver(1)("vpn.example.net"), ("203.0.113.10", "2001:db8::10")
            )


class CommandLineTestCase(TransportExclusionTestCase):
    def test_the_report_command_is_offline_and_read_only(self):
        self.load(
            base_config([fortinet_client("198.51.100.20"), pangolin_client()])
        )
        output = io.StringIO()

        with patch.object(
            core, "settings_runtime", side_effect=TunnelBoardError("no runtime")
        ), patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("the report resolved a name")
        ), patch.object(core, "system_locale", return_value="en"), contextlib.redirect_stdout(output):
            status = core.main(["--config", str(self.config_path), "transport-exclusion"])

        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("disabled", text)
        self.assertIn("customer-b", text)
        self.assertIn("customer-c", text)
        self.assertIn("discovered only at runtime", text)
        self.assertFalse((self.root / "generated").exists())


class GenerationPreservationTestCase(TransportExclusionTestCase):
    def test_generation_keeps_records_and_the_runtime_of_kept_connections(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.load(
            base_config([openvpn_client(), fortinet_client("198.51.100.20")])
        )
        core.generate(settings, skip_host_checks=True)
        for client in settings.clients:
            write_runtime_record(settings, client, resolver_from({}))
        kept = self.root / "generated" / "clients" / "customer-a"
        (kept / "config" / "marker").write_text("running container state\n", encoding="utf-8")
        inode = kept.stat().st_ino

        core.generate(
            settings,
            skip_host_checks=True,
            transport_exclusions=("203.0.113.10",),
            preserve_runtime=("customer-a",),
        )

        self.assertEqual(kept.stat().st_ino, inode)
        self.assertTrue((kept / "config" / "marker").is_file())
        other = settings.clients[1]
        self.assertEqual(read_runtime_record(settings, other), ("198.51.100.20",))
        self.assertFalse(
            (self.root / "generated" / "clients" / "customer-b" / "config" / "marker").exists()
        )

        core.generate(settings, skip_host_checks=True)

        self.assertFalse((kept / "config" / "marker").exists())
        self.assertEqual(read_runtime_record(settings, settings.clients[0]), ("203.0.113.10",))

    def test_a_failed_replacement_returns_the_preserved_runtime(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.load(base_config([openvpn_client()]))
        core.generate(settings, skip_host_checks=True)
        kept = self.root / "generated" / "clients" / "customer-a"
        inode = kept.stat().st_ino

        with patch.object(
            core, "replace_generated_directory", side_effect=OSError("replace failed")
        ):
            with self.assertRaisesRegex(OSError, "replace failed"):
                core.generate(
                    settings, skip_host_checks=True, preserve_runtime=("customer-a",)
                )

        self.assertEqual(kept.stat().st_ino, inode)
        self.assertFalse(list(self.root.glob(".tunnelboard-generated-*")))
        self.assertFalse(list((self.root / "data/staging").glob(".tunnelboard-generated-*")))

    def test_an_interrupted_generation_leaves_no_staged_copy_behind(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.load(base_config([openvpn_client()]))
        core.generate(settings, skip_host_checks=True)
        kept = self.root / "generated" / "clients" / "customer-a"
        inode = kept.stat().st_ino

        for patched, failure in (
            ("write_driver_config", KeyboardInterrupt()),
            ("carry_runtime_state", OSError("disk full")),
        ):
            original = getattr(core, patched)

            def interrupt(*arguments, original=original, failure=failure, **options):
                original(*arguments, **options)
                raise failure

            with self.subTest(patched=patched), patch.object(core, patched, interrupt):
                with self.assertRaises(type(failure)):
                    core.generate(
                        settings, skip_host_checks=True, preserve_runtime=("customer-a",)
                    )
                self.assertEqual(kept.stat().st_ino, inode, "the running container's files return")
                self.assertEqual(list((self.root / "data/staging").iterdir()), [])
                self.assertFalse(list(self.root.glob(".tunnelboard-*")))

    def test_the_old_tree_stays_whole_when_installing_the_new_one_fails(self):
        self.write_profile("customer-a", ["203.0.113.10 1194"])
        settings = self.load(base_config([openvpn_client()]))
        core.generate(settings, skip_host_checks=True)
        manifest = (self.root / "generated" / "manifest.json").read_bytes()
        original = core.os.replace
        calls = []

        def replace(source, destination):
            calls.append((Path(source).name, Path(destination).name))
            if len(calls) == 2:
                raise OSError("rename refused")
            return original(source, destination)

        with patch.object(core.os, "replace", replace):
            with self.assertRaisesRegex(OSError, "rename refused"):
                core.generate(settings, skip_host_checks=True)
        self.assertEqual((self.root / "generated" / "manifest.json").read_bytes(), manifest)
        self.assertEqual(list((self.root / "data/staging").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
