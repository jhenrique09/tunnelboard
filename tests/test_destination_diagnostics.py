# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.containers import ContainerObservation
from tunnelboard.destination_diagnostics import (
    ClashObservedPathInspector,
    ControllerObservation,
    DefaultInstalledRouteInspector,
    DefaultRouteIntentInspector,
    DestinationDiagnosticService,
    DnsProbeResult,
    HostDnsResult,
    InstalledRouteState,
    parse_destination,
)
from tunnelboard.errors import TunnelBoardError
from tunnelboard.core import build_sing_box_config, load_settings
from tunnelboard.network_probes import dns_query_via_socks_endpoint, socks5_connect
from tunnelboard.routing_service import routing_service_config_sha256


def client(name="customer-a", *, domains=(), subnets=(), aliases=(), internal_dns="10.0.0.53"):
    return SimpleNamespace(
        name=name,
        tag=f"vpn-{name}",
        domains=tuple(domains),
        subnets=tuple(__import__("ipaddress").ip_network(value) for value in subnets),
        aliases=tuple(SimpleNamespace(name=item[0], address=item[1]) for item in aliases),
        routes=(),
        test_hosts=(),
        databases=(),
        services=(),
        internal_dns=internal_dns,
        socks_port=1081,
    )


class DestinationParserTestCase(unittest.TestCase):
    def test_normalizes_all_supported_input_kinds_without_retaining_url_path(self):
        domain = parse_destination("Service.Example.COM.", 8443)
        address = parse_destination("2001:0db8::1", "443")
        url = parse_destination("https://service.example.com:9443/private?q=secret#part")

        self.assertEqual(domain.to_dict(), {
            "input_kind": "domain", "host": "service.example.com", "port": 8443,
            "scheme": None, "display_target": "service.example.com",
        })
        self.assertEqual(address.host, "2001:db8::1")
        self.assertEqual(url.display_target, "https://service.example.com:9443")
        self.assertNotIn("private", str(url))
        self.assertNotIn("secret", str(url))

    def test_rejects_credentials_controls_schemes_and_ambiguous_ports(self):
        rejected = (
            ("https://user:password@service.example.com", None),
            ("ftp://service.example.com", None),
            ("service.example.com:443", None),
            ("service.example.com\nother", None),
            ("https://service.example.com", 443),
            ("https://service.example.com:70000", None),
        )
        for value, port in rejected:
            with self.subTest(value=value), self.assertRaises(TunnelBoardError):
                parse_destination(value, port)


class FakeSocket:
    def __init__(self, response):
        self.response = bytearray(response)
        self.sent = bytearray()
        self.closed = False

    def settimeout(self, _timeout): pass
    def sendall(self, value): self.sent.extend(value)
    def recv(self, size):
        value = bytes(self.response[:size])
        del self.response[:size]
        return value
    def close(self): self.closed = True
    def __enter__(self): return self
    def __exit__(self, *_args): self.close()


class NetworkProbeTestCase(unittest.TestCase):
    def test_socks_tcp_connect_uses_a_hostname_request_and_closes_cleanly(self):
        stream = FakeSocket(b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x39")
        with patch("tunnelboard.network_probes.socket.create_connection", return_value=stream):
            with socks5_connect(1081, "service.example.com", 443, timeout=1):
                pass

        self.assertIn(b"service.example.com", stream.sent)
        self.assertTrue(stream.closed)

    def test_socks_dns_query_returns_bounded_a_records_and_cnames(self):
        name = b"\x07service\x07example\x03com\x00"
        header = struct.pack("!HHHHHH", 7, 0x8180, 1, 2, 0, 0)
        question = name + struct.pack("!HH", 1, 1)
        a_record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\xc0\x00\x02\x0a"
        cname_value = b"\x09canonical\xc0\x14"
        cname_record = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(cname_value)) + cname_value
        dns = header + question + a_record + cname_record
        socks = b"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x35"
        stream = FakeSocket(socks + struct.pack("!H", len(dns)) + dns)
        with (
            patch("tunnelboard.network_probes.secrets.randbelow", return_value=7),
            patch("tunnelboard.network_probes.socket.create_connection", return_value=stream),
        ):
            addresses, aliases = dns_query_via_socks_endpoint(
                1081, "10.0.0.53", "service.example.com", 1, timeout=1
            )

        self.assertEqual(addresses, ["192.0.2.10"])
        self.assertEqual(aliases, ["canonical.example.com"])


class DnsAnswerTestCase(unittest.TestCase):
    name = b"\x07service\x07example\x03com\x00"

    def response(self, flags, answers=b"", count=0):
        header = struct.pack("!HHHHHH", 7, flags, 1, count, 0, 0)
        return header + self.name + struct.pack("!HH", 1, 1) + answers

    def test_nxdomain_is_an_empty_answer_not_a_failure(self):
        from tunnelboard.network_probes import parse_dns_response

        self.assertEqual(parse_dns_response(self.response(0x8183), 7), ([], []))
        with self.assertRaisesRegex(TunnelBoardError, "response code 2"):
            parse_dns_response(self.response(0x8182), 7)

    def test_a_malformed_label_is_a_typed_dns_error(self):
        from tunnelboard.network_probes import parse_dns_response

        bad = b"\x03\xff\xfe\xfd\x00"
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(bad)) + bad
        with self.assertRaisesRegex(TunnelBoardError, "DNS name is invalid"):
            parse_dns_response(self.response(0x8180, answer, 1), 7)

    def test_an_invalid_socks_hostname_is_a_typed_error(self):
        stream = FakeSocket(b"\x05\x00")
        with patch("tunnelboard.network_probes.socket.create_connection", return_value=stream):
            with self.assertRaisesRegex(TunnelBoardError, "hostname is invalid"):
                socks5_connect(1081, "a" * 64 + ".example.com", 443, timeout=1)

    def test_a_cname_without_addresses_is_not_an_answer(self):
        from tunnelboard.destination_diagnostics import DefaultSocksProbe

        with patch(
            "tunnelboard.destination_diagnostics.dns_query_via_socks_endpoint",
            return_value=([], ["canonical.example.com"]),
        ):
            result = DefaultSocksProbe().dns(client(), "service.example.com", 1)

        self.assertEqual(result.category, "no_records")
        self.assertEqual(result.cnames, ("canonical.example.com",))


class HostDnsProbeTestCase(unittest.TestCase):
    def test_a_timed_out_lookup_never_blocks_interpreter_exit(self):
        from tunnelboard.destination_diagnostics import DefaultHostProbe

        release = threading.Event()
        self.addCleanup(release.set)
        with patch(
            "tunnelboard.destination_diagnostics.socket.getaddrinfo",
            side_effect=lambda *_args: release.wait(5) and [],
        ):
            with self.assertRaisesRegex(TunnelBoardError, "timed out"):
                DefaultHostProbe().dns("service.example.com", 0.05)
            lookups = [
                thread for thread in threading.enumerate()
                if thread.name.startswith("destination-dns")
            ]

        self.assertTrue(lookups)
        self.assertTrue(all(thread.daemon for thread in lookups))


class RouteIntentInspectorTestCase(unittest.TestCase):
    def setUp(self):
        self.alpha = client(
            domains=("exact.example.com", "*.internal.example.com"),
            subnets=("10.10.0.0/16",),
            aliases=(("alias.example.com", "10.10.0.8"),),
        )
        self.settings = SimpleNamespace(clients=(self.alpha,))
        self.inspector = DefaultRouteIntentInspector()

    def test_resolves_exact_wildcard_alias_and_cidr_ownership(self):
        cases = (
            ("exact.example.com", "exact_domain"),
            ("api.internal.example.com", "wildcard_domain"),
            ("alias.example.com", "alias"),
            ("10.10.2.3", "ip_route"),
        )
        for value, match in cases:
            with self.subTest(value=value):
                result = self.inspector.inspect(self.settings, parse_destination(value))
                self.assertIs(result.client, self.alpha)
                self.assertEqual(result.match, match)

    def test_an_ip_literal_in_a_url_is_routed_by_address(self):
        for value in ("http://10.10.0.5:8080/", "https://[2001:db8::5]/"):
            with self.subTest(value=value):
                inspector_settings = SimpleNamespace(
                    clients=(
                        client(subnets=("10.10.0.0/16", "2001:db8::/32")),
                    )
                )
                result = self.inspector.inspect(
                    inspector_settings, parse_destination(value)
                )
                self.assertEqual(result.match, "ip_route")

    def test_reports_final_direct_and_private_fallbacks(self):
        self.assertEqual(
            self.inspector.inspect(self.settings, parse_destination("public.example.net")).match,
            "direct",
        )
        self.assertEqual(
            self.inspector.inspect(self.settings, parse_destination("192.168.1.2")).match,
            "private_direct",
        )


class InstalledRouteInspectorTestCase(unittest.TestCase):
    def test_detects_missing_current_and_drifted_client_slices(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "clients.json"
            source.write_text(json.dumps({
                "sing_box": {
                    "version": "1.14.10", "tun_address": "172.19.0.1/30",
                    "tun_mtu": 1500, "public_dns": "https://1.1.1.1/dns-query",
                    "clash_api": "127.0.0.1:9090", "block_quic": True,
                },
                "container_runtime": "auto",
                "clients": [{
                    "name": "customer-a", "index": 1, "driver": "openvpn",
                    "config": "customer-a.ovpn",
                    "routes": [{"type": "domain", "value": "service.example.com"}],
                    "internal_dns": "10.0.0.53", "test_hosts": [], "databases": [],
                }],
            }), encoding="utf-8")
            settings = load_settings(source)
            selected = settings.clients[0]
            inspector = DefaultInstalledRouteInspector()

            self.assertEqual(inspector.inspect(settings, selected).state, "missing")
            settings.install_path.parent.mkdir(parents=True, exist_ok=True)
            installed = build_sing_box_config(settings)
            settings.install_path.write_text(json.dumps(installed), encoding="utf-8")
            self.assertEqual(inspector.inspect(settings, selected).state, "current")
            installed["route"]["rules"] = []
            settings.install_path.write_text(json.dumps(installed), encoding="utf-8")
            self.assertEqual(inspector.inspect(settings, selected).state, "drifted")


class FakeRouteIntent:
    def __init__(self, owner): self.owner = owner
    def inspect(self, _settings, _destination):
        return SimpleNamespace(client=self.owner, match="exact_domain" if self.owner else "direct")


class FakeInstalled:
    def __init__(self, state="current"): self.state = state
    def inspect(self, _settings, _client): return InstalledRouteState(self.state)


class FakeConnections:
    def __init__(self, ready=True): self.ready = ready
    def inspect(self, _settings, _client):
        return ContainerObservation(
            "connected" if self.ready else "stopped", "healthy" if self.ready else None,
            self.ready, None, 0, driver="openvpn", identity="ours" if self.ready else "missing",
            driver_state="connected" if self.ready else "stopped",
            killswitch_active=self.ready, container_running=self.ready,
        )


class FakeSocks:
    def __init__(self, *, dns=True, tcp=True): self.dns_ready, self.tcp_ready = dns, tcp
    def dns(self, _client, _host, _timeout):
        if not self.dns_ready: raise TunnelBoardError("private destination leaked")
        return DnsProbeResult("answered", 1, ("canonical.example.com",))
    def tcp(self, _client, _host, _port, _timeout):
        if not self.tcp_ready: raise TunnelBoardError("private destination leaked")


class FakeConnection:
    def __init__(self): self.closed = False
    def close(self): self.closed = True


class FakeHost:
    def __init__(self, *, dns=True, tcp=True): self.dns_ready, self.tcp_ready = dns, tcp
    def dns(self, _host, _timeout):
        if not self.dns_ready: raise TunnelBoardError("private address leaked")
        return HostDnsResult(1)
    def tcp(self, _host, _port, _timeout):
        if not self.tcp_ready: raise TunnelBoardError("private address leaked")
        return FakeConnection()


class FakeObserved:
    def __init__(self, state="matched"): self.state = state
    def snapshot(self, _settings, _timeout): return frozenset({"old"})
    def correlate(self, _settings, _destination, expected, _previous, _started, _timeout):
        return ControllerObservation(self.state, expected if self.state == "matched" else None)


class DestinationDiagnosticServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.installed = self.root / "installed.json"
        self.installed.write_text("{}", encoding="utf-8")
        self.owner = client(domains=("service.example.com",))
        self.selected = self.owner
        self.settings = SimpleNamespace(
            clients=(self.owner,), install_path=self.installed,
            clash_api="127.0.0.1:9090",
        )

    def tearDown(self): self.temporary.cleanup()

    def service(self, *, owner=True, installed="current", provider=True, connection=True,
                socks_dns=True, socks_tcp=True, host_dns=True, host_tcp=True,
                observed="matched", clock=None):
        digest = routing_service_config_sha256({})
        provider_value = SimpleNamespace(
            ready=provider,
            details={
                "config_sha256": digest if provider else "wrong",
                "tun_ready": provider, "controller_ready": provider,
                "endpoint_ready": provider,
            },
        )
        return DestinationDiagnosticService(
            FakeRouteIntent(self.owner if owner else None), FakeInstalled(installed),
            lambda _settings: provider_value, FakeConnections(connection),
            FakeSocks(dns=socks_dns, tcp=socks_tcp), FakeHost(dns=host_dns, tcp=host_tcp),
            FakeObserved(observed), overall_timeout=10,
            **({"clock": clock} if clock else {}),
        )

    def test_success_separates_configured_installed_and_observed_evidence(self):
        result = self.service().diagnose(
            self.settings, self.selected, "https://service.example.com/private?token=hidden"
        )
        document = result.to_dict()
        self.assertEqual(result.outcome, "reachable")
        self.assertEqual(document["destination"]["display_target"], "https://service.example.com")
        self.assertEqual(document["stages"][-1]["id"], "observed_outbound")
        self.assertEqual(document["stages"][-1]["evidence"], "observed")
        self.assertNotIn("private", json.dumps(document))
        self.assertNotIn("hidden", json.dumps(document))

    def test_a_name_without_a_domain_route_belongs_to_the_network_of_its_address(self):
        service = self.service()
        owner = self.owner

        class ByAddress:
            def inspect(self, _settings, destination):
                found = destination.host == "10.20.0.5"
                return SimpleNamespace(client=owner if found else None, match="cidr")

        class Host(FakeHost):
            def dns(self, _host, _timeout): return HostDnsResult(1, ("10.20.0.5",))

        class Observed(FakeObserved):
            asked = []
            def correlate(self, _settings, destination, expected, *_rest):
                self.asked.append(destination.host)
                # sing-box records the address: nothing told it the name.
                return ControllerObservation(
                    "matched" if destination.host == "10.20.0.5" else "missing", expected
                )

        service.route_intent, service.host, service.observed_path = ByAddress(), Host(), Observed()
        result = service.diagnose(
            self.settings, self.selected, "intranet.corp.example.com", 443
        ).to_dict()
        self.assertEqual((result["owner_client"], result["outcome"]), ("customer-a", "reachable"))
        self.assertIn("10.20.0.5", Observed.asked)

    def test_each_blocking_state_stops_at_the_first_failed_stage(self):
        cases = (
            ({"owner": False}, "configured_ownership"),
            ({"installed": "missing"}, "installed_state"),
            ({"installed": "drifted"}, "installed_state"),
            ({"provider": False}, "host_routing_provider"),
            ({"connection": False}, "connection"),
            ({"socks_dns": False}, "container_dns"),
            ({"socks_tcp": False}, "container_tcp"),
            ({"host_dns": False}, "host_dns"),
            ({"host_tcp": False}, "host_tcp"),
            ({"observed": "wrong_outbound"}, "observed_outbound"),
        )
        for options, failed_stage in cases:
            with self.subTest(options=options):
                result = self.service(**options).diagnose(
                    self.settings, self.selected, "service.example.com", 443
                )
                first_failure = next(stage for stage in result.stages if stage.status == "failed")
                self.assertEqual(first_failure.id, failed_stage)
                self.assertEqual(result.outcome, "unreachable")

    def test_container_success_and_host_tcp_failure_is_unreachable(self):
        result = self.service(host_tcp=False).diagnose(
            self.settings, self.selected, "service.example.com", 443
        )
        statuses = {stage.id: stage.status for stage in result.stages}
        self.assertEqual(statuses["container_tcp"], "passed")
        self.assertEqual(statuses["host_tcp"], "failed")
        self.assertEqual(result.outcome, "unreachable")

    def test_missing_or_ambiguous_controller_evidence_is_inconclusive(self):
        for state in ("missing", "ambiguous", "unavailable"):
            with self.subTest(state=state):
                result = self.service(observed=state).diagnose(
                    self.settings, self.selected, "service.example.com", 443
                )
                self.assertEqual(result.outcome, "inconclusive")
                self.assertEqual(result.stages[-1].status, "warning")

    def test_owner_mismatch_is_a_warning_and_diagnoses_the_actual_owner(self):
        selected = client("customer-b", domains=())
        result = self.service().diagnose(
            self.settings, selected, "service.example.com", 443
        )
        self.assertEqual(result.owner_client, "customer-a")
        self.assertEqual(result.outcome, "degraded")
        self.assertEqual(result.primary_action.kind, "open_connection")

    def test_an_ip_url_skips_every_dns_stage(self):
        result = self.service().diagnose(
            self.settings, self.selected, "http://10.20.0.5:8080/"
        )
        stages = {stage.id: stage for stage in result.stages}

        self.assertEqual(stages["container_dns"].message_code, "diagnostics.stage.dns.not_needed")
        self.assertEqual(stages["host_dns"].message_code, "diagnostics.stage.dns.not_needed")
        self.assertEqual(result.outcome, "reachable")

    def test_portless_diagnosis_is_inconclusive_after_dns_and_ownership(self):
        result = self.service().diagnose(self.settings, self.selected, "service.example.com")
        self.assertEqual(result.outcome, "inconclusive")
        self.assertEqual(result.stages[-1].status, "not_run")

    def test_cancellation_and_overall_deadline_are_bounded(self):
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaisesRegex(TunnelBoardError, "cancelled"):
            self.service().diagnose(
                self.settings, self.selected, "service.example.com", 443,
                cancelled=cancelled,
            )
        values = iter((0.0, 0.0, 11.0))
        with self.assertRaisesRegex(TunnelBoardError, "deadline"):
            self.service(clock=lambda: next(values)).diagnose(
                self.settings, self.selected, "service.example.com", 443
            )


class ControllerFixtureTestCase(unittest.TestCase):
    def test_controller_requests_carry_the_clash_api_secret(self):
        captured = []

        class Response:
            def __enter__(self): return self
            def __exit__(self, *_): return False
            def read(self, _limit): return b'{"connections": []}'

        class Opener:
            def open(self, request, timeout):
                captured.append(request)
                return Response()

        settings = SimpleNamespace(clash_api="127.0.0.1:9090")
        with patch(
            "tunnelboard.destination_diagnostics.clash_api_headers",
            return_value={"Authorization": "Bearer token"},
        ) as headers, patch(
            "tunnelboard.destination_diagnostics.build_opener", return_value=Opener()
        ):
            self.assertEqual(ClashObservedPathInspector().snapshot(settings, 1), frozenset())

        headers.assert_called_once_with(settings)
        self.assertEqual(captured[0].get_header("Authorization"), "Bearer token")
        self.assertEqual(captured[0].full_url, "http://127.0.0.1:9090/connections")

    def test_pinned_sing_box_fixture_correlates_exact_destination_and_outbound(self):
        fixture = json.loads(
            (Path(__file__).parent / "fixtures/sing-box-1.14.10-connections.json").read_text(encoding="utf-8")
        )["connections"]

        class FixtureInspector(ClashObservedPathInspector):
            def _records(self, _settings, _timeout): return tuple(fixture)

        result = FixtureInspector().correlate(
            SimpleNamespace(clash_api="127.0.0.1:9090"),
            parse_destination("https://service.example.com"),
            "vpn-customer-a", frozenset(), 0, 1,
        )
        self.assertEqual(result.state, "matched")

    def test_a_connection_that_reached_the_unavailable_page_is_not_matched(self):
        fixture = json.loads(
            (Path(__file__).parent / "fixtures/sing-box-1.14.10-connections.json").read_text(encoding="utf-8")
        )["connections"]
        cases = (
            (["tunnelboard-unavailable", "vpn-customer-a"], "wrong_outbound"),
            (["socks-customer-a", "vpn-customer-a"], "matched"),
            (["direct", "vpn-customer-a"], "wrong_outbound"),
            (["socks-customer-b", "vpn-customer-b"], "wrong_outbound"),
        )
        for chains, state in cases:
            with self.subTest(chains=chains):
                records = [{**fixture[0], "chains": chains}]

                class FixtureInspector(ClashObservedPathInspector):
                    def _records(self, _settings, _timeout): return tuple(records)

                result = FixtureInspector().correlate(
                    SimpleNamespace(clash_api="127.0.0.1:9090"),
                    parse_destination("https://service.example.com"),
                    "vpn-customer-a", frozenset(), 0, 1,
                )
                self.assertEqual(result.state, state)

    def test_two_matching_records_are_ambiguous(self):
        fixture = json.loads(
            (Path(__file__).parent / "fixtures/sing-box-1.14.10-connections.json").read_text(encoding="utf-8")
        )["connections"]
        records = [fixture[0], {**fixture[0], "id": "another"}]

        class FixtureInspector(ClashObservedPathInspector):
            def _records(self, _settings, _timeout): return tuple(records)

        result = FixtureInspector().correlate(
            SimpleNamespace(clash_api="127.0.0.1:9090"),
            parse_destination("https://service.example.com"),
            "vpn-customer-a", frozenset(), 0, 1,
        )
        self.assertEqual(result.state, "ambiguous")

    def test_record_without_a_valid_start_time_is_not_correlated(self):
        fixture = json.loads(
            (Path(__file__).parent / "fixtures/sing-box-1.14.10-connections.json").read_text(encoding="utf-8")
        )["connections"]
        records = [{**fixture[0], "start": "unavailable"}]

        class FixtureInspector(ClashObservedPathInspector):
            def _records(self, _settings, _timeout): return tuple(records)

        result = FixtureInspector().correlate(
            SimpleNamespace(clash_api="127.0.0.1:9090"),
            parse_destination("https://service.example.com"),
            "vpn-customer-a", frozenset(), 0, 1,
        )
        self.assertEqual(result.state, "missing")

    def test_process_metadata_disambiguates_two_destination_matches(self):
        fixture = json.loads(
            (Path(__file__).parent / "fixtures/sing-box-1.14.10-connections.json").read_text(encoding="utf-8")
        )["connections"]
        records = [
            fixture[0],
            {
                **fixture[0],
                "id": "python-probe",
                "metadata": {
                    **fixture[0]["metadata"],
                    "processPath": sys.executable,
                },
            },
        ]

        class FixtureInspector(ClashObservedPathInspector):
            def _records(self, _settings, _timeout): return tuple(records)

        result = FixtureInspector().correlate(
            SimpleNamespace(clash_api="127.0.0.1:9090"),
            parse_destination("https://service.example.com"),
            "vpn-customer-a", frozenset(), 0, 1,
        )
        self.assertEqual(result.state, "matched")


if __name__ == "__main__":
    unittest.main()
