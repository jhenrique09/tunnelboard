# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The wire contract is the agreement between host and container images.

These tests guard the two things a contract change can silently break: the JSON
shape both sides parse, and the dependency direction that keeps the host
application out of a privileged container.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import tomllib
import unittest
from pathlib import Path

import tunnelboard  # noqa: F401  imports the contract source path in a bare checkout
from tunnelboard_tunnel_contract import (
    COMMAND_ROUTES,
    CONTRACT_VERSION,
    ENDPOINT_ROLE_GATEWAY,
    ENDPOINT_ROLE_IDENTITY,
    ENDPOINT_ROLES,
    MAX_OFFERED_DOMAINS,
    MAX_OFFERED_NETWORKS,
    AuthMethod,
    Capabilities,
    Challenge,
    ChallengeResponse,
    ContractError,
    DriverConfig,
    Endpoint,
    ErrorCode,
    Observation,
    OfferedRoutesDocument,
    OfferedRoutesState,
    OfferedRoutesSummary,
    TunnelState,
    offered_routes_fingerprint,
)


ROOT = Path(__file__).resolve().parent.parent
CONTRACT_ROOT = ROOT / "drivers" / "contract"


class ContractVersionTest(unittest.TestCase):
    def test_every_payload_declares_the_same_version(self):
        capabilities = Capabilities("openvpn", (AuthMethod.PASSWORD,))
        self.assertEqual(capabilities.contract_version, CONTRACT_VERSION)
        self.assertEqual(
            capabilities.to_dict()["contract_version"], CONTRACT_VERSION
        )

    def test_a_foreign_version_is_refused_rather_than_degraded(self):
        payload = Capabilities("openvpn", (AuthMethod.PASSWORD,)).to_dict()
        payload["contract_version"] = "2"
        with self.assertRaises(ContractError) as raised:
            Capabilities.from_dict(payload)
        self.assertIn(CONTRACT_VERSION, str(raised.exception))


class CapabilitiesTest(unittest.TestCase):
    def test_round_trip(self):
        original = Capabilities(
            "openfortivpn", (AuthMethod.PASSWORD, AuthMethod.SAML)
        )
        self.assertEqual(Capabilities.from_dict(original.to_dict()), original)

    def test_declaration_holds_only_the_closed_method_set(self):
        payload = Capabilities("openfortivpn", (AuthMethod.SAML,)).to_dict()
        self.assertEqual(
            sorted(payload), ["auth_methods", "contract_version", "kind"]
        )

    def test_unknown_method_is_rejected(self):
        with self.assertRaises(ContractError):
            Capabilities.from_dict(
                {
                    "contract_version": CONTRACT_VERSION,
                    "kind": "openfortivpn",
                    "auth_methods": ["kerberos"],
                }
            )

    def test_empty_method_list_is_rejected(self):
        with self.assertRaises(ContractError):
            Capabilities("openfortivpn", ())

    def test_interactive_is_derived_from_the_method(self):
        self.assertFalse(AuthMethod.PASSWORD.interactive)
        self.assertFalse(AuthMethod.CERTIFICATE.interactive)
        self.assertTrue(AuthMethod.OTP.interactive)
        self.assertTrue(AuthMethod.SAML.interactive)
        self.assertTrue(AuthMethod.DEVICE.interactive)


class DriverConfigTest(unittest.TestCase):
    def config(self, **overrides) -> DriverConfig:
        values = {
            "kind": "openfortivpn",
            "client": "customer-a",
            "authentication": AuthMethod.SAML,
            "endpoints": (Endpoint("203.0.113.10", 443),),
            "options": {"gateway": "vpn.example", "port": 443},
        }
        values.update(overrides)
        return DriverConfig(**values)

    def test_round_trip(self):
        original = self.config(internal_probe=("10.0.0.5", 53))
        self.assertEqual(DriverConfig.from_dict(original.to_dict()), original)

    def test_an_endpoint_role_round_trips_and_defaults_to_gateway(self):
        identity = Endpoint("203.0.113.8", 443, "tcp", ENDPOINT_ROLE_IDENTITY)
        original = self.config(endpoints=(Endpoint("203.0.113.10", 443), identity))
        document = original.to_dict()
        self.assertEqual(
            [item["role"] for item in document["endpoints"]],
            [ENDPOINT_ROLE_GATEWAY, ENDPOINT_ROLE_IDENTITY],
        )
        self.assertEqual(DriverConfig.from_dict(document), original)
        self.assertEqual(ENDPOINT_ROLES, {"gateway", "identity"})

    def test_a_document_from_an_older_host_reads_every_endpoint_as_a_gateway(self):
        # The role was added within contract version 1: its absence is today's
        # meaning, not an error.
        document = self.config().to_dict()
        for item in document["endpoints"]:
            del item["role"]
        parsed = DriverConfig.from_dict(document)
        self.assertEqual(parsed.endpoints[0].role, ENDPOINT_ROLE_GATEWAY)

    def test_an_unknown_endpoint_role_is_refused(self):
        with self.assertRaises(ContractError):
            Endpoint("203.0.113.8", 443, "tcp", "proxy")
        document = self.config().to_dict()
        document["endpoints"][0]["role"] = "proxy"
        with self.assertRaises(ContractError):
            DriverConfig.from_dict(document)

    def test_endpoints_must_be_literal_addresses(self):
        # The firewall is installed before any name can be resolved, so a hostname
        # here would mean a hole the driver cannot express.
        with self.assertRaises(ContractError):
            Endpoint("vpn.example", 443)

    def test_client_name_is_validated_before_it_reaches_a_path_or_argv(self):
        for name in ("../escape", "Customer", "", "a" * 64):
            with self.subTest(name=name), self.assertRaises(ContractError):
                self.config(client=name)

    def test_required_option_names_the_driver_that_wanted_it(self):
        with self.assertRaises(ContractError) as raised:
            self.config().require_option("realm")
        self.assertIn("openfortivpn", str(raised.exception))

    def test_configuration_carries_no_secret_field(self):
        payload = self.config().to_dict()
        self.assertNotIn("password", payload)
        self.assertNotIn("cookie", payload)


class ObservationTest(unittest.TestCase):
    def observation(self, **overrides) -> Observation:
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

    def test_round_trip(self):
        original = self.observation(
            challenge=Challenge(
                "a" * 22,
                AuthMethod.OTP,
                prompt_code="driver.auth.otp_required",
            ),
            gateway_certificate_sha256="a" * 64,
        )
        self.assertEqual(Observation.from_dict(original.to_dict()), original)

    def test_gateway_certificate_fingerprint_is_bounded(self):
        with self.assertRaises(ContractError):
            Observation.from_dict(
                {
                    **self.observation().to_dict(),
                    "gateway_certificate_sha256": "not-a-digest",
                }
            )

    def test_health_is_the_conjunction_not_the_process(self):
        self.assertTrue(self.observation().healthy)
        self.assertFalse(self.observation(killswitch_active=False).healthy)
        self.assertFalse(self.observation(proxy_listening=False).healthy)
        self.assertFalse(
            self.observation(state=TunnelState.CONNECTING).healthy
        )

    def test_message_arguments_are_bounded(self):
        with self.assertRaises(ContractError):
            Observation.from_dict(
                {
                    **self.observation().to_dict(),
                    "message_arguments": {"state": "x" * 600},
                }
            )

    def test_legacy_presentation_prose_is_rejected(self):
        with self.assertRaises(ContractError):
            Observation.from_dict(
                {**self.observation().to_dict(), "message": "Connecting"}
            )

    def test_unknown_state_is_rejected_rather_than_mapped_to_unknown(self):
        with self.assertRaises(ContractError):
            Observation.from_dict({**self.observation().to_dict(), "state": "flapping"})

    def test_error_codes_are_stable_identifiers(self):
        self.assertEqual(ErrorCode.TUNNEL_LOST.value, "tunnel_lost")

    def test_an_observation_without_offered_routes_still_parses(self):
        # Images built before route synchronization never send the field.
        document = self.observation().to_dict()
        self.assertNotIn("offered_routes", document)
        self.assertIsNone(Observation.from_dict(document).offered_routes)

    def test_offered_routes_round_trip_without_network_values(self):
        summary = OfferedRoutesSummary(
            OfferedRoutesState.READY, count=3, sha256="b" * 64
        )
        original = self.observation(offered_routes=summary)
        document = original.to_dict()
        self.assertEqual(
            document["offered_routes"],
            {
                "state": "ready",
                "count": 3,
                "full_tunnel": False,
                "truncated": False,
                "sha256": "b" * 64,
            },
        )
        self.assertEqual(Observation.from_dict(document), original)

    def test_offered_routes_summary_is_validated_strictly(self):
        valid = {
            "state": "ready",
            "count": 1,
            "full_tunnel": False,
            "truncated": False,
            "sha256": "c" * 64,
        }
        for bad in (
            {**valid, "state": "stable"},
            {**valid, "count": -1},
            {**valid, "count": True},
            {**valid, "full_tunnel": "no"},
            {**valid, "sha256": "C" * 64},
            {**valid, "sha256": None},
            {**valid, "networks": ["10.0.0.0/8"]},
            {key: value for key, value in valid.items() if key != "truncated"},
            {**valid, "state": "settling"},
            {"state": "unavailable", "count": 2, "full_tunnel": False,
             "truncated": False, "sha256": None},
            None,
        ):
            with self.subTest(bad=bad), self.assertRaises(ContractError):
                Observation.from_dict(
                    {**self.observation().to_dict(), "offered_routes": bad}
                )


class ObservationNumberTest(unittest.TestCase):
    def test_a_non_integer_restart_count_is_a_contract_error(self):
        payload = Observation(
            state=TunnelState.CONNECTING, kind="openvpn", client="customer-a"
        ).to_dict()
        for value in ("2", "many", True, 1.5, -1):
            with self.subTest(value=value):
                with self.assertRaises(ContractError):
                    Observation.from_dict({**payload, "restart_count": value})


class ChallengeTest(unittest.TestCase):
    def test_identifier_must_be_unpredictable_sized(self):
        with self.assertRaises(ContractError):
            Challenge("short", AuthMethod.OTP)

    def test_expiry_is_bounded(self):
        with self.assertRaises(ContractError):
            Challenge("a" * 22, AuthMethod.SAML, expires_in=86400)

    def test_a_non_integer_expiry_is_a_contract_error(self):
        payload = Challenge("a" * 22, AuthMethod.OTP).to_dict()
        for value in ("300", "soon", True, 1.5, None):
            with self.subTest(value=value):
                with self.assertRaises(ContractError):
                    Challenge.from_dict({**payload, "expires_in": value})

    def test_gateway_certificate_confirmation_round_trips_as_typed_metadata(self):
        challenge = Challenge(
            "a" * 22,
            AuthMethod.CERTIFICATE,
            gateway_certificate_sha256="b" * 64,
        )
        self.assertEqual(Challenge.from_dict(challenge.to_dict()), challenge)

    def test_gateway_certificate_confirmation_rejects_an_invalid_digest(self):
        with self.assertRaises(ContractError):
            Challenge(
                "a" * 22,
                AuthMethod.CERTIFICATE,
                gateway_certificate_sha256="not-a-digest",
            )

    def test_response_repr_does_not_leak_the_answer(self):
        response = ChallengeResponse("a" * 22, {"password": "s3cret"})
        self.assertNotIn("s3cret", repr(response))

    def test_response_requires_a_matching_identifier_shape(self):
        with self.assertRaises(ContractError):
            ChallengeResponse("../etc", {"password": "x"})

    def test_response_rejects_an_empty_answer(self):
        with self.assertRaises(ContractError):
            ChallengeResponse("a" * 22, {})


def _networks(*values: str):
    return tuple(ipaddress.ip_network(value) for value in values)


class OfferedRoutesDocumentTest(unittest.TestCase):
    def ready(self, **overrides) -> dict:
        networks = _networks("10.20.0.0/16", "192.0.2.0/24")
        covered = _networks("10.20.5.0/24")
        pool = _networks("10.8.0.0/24")
        document = {
            "contract_version": CONTRACT_VERSION,
            "state": "ready",
            "sha256": offered_routes_fingerprint((*networks, *covered), pool, False),
            "full_tunnel": False,
            "truncated": False,
            "count": 2,
            "networks": ["10.20.0.0/16", "192.0.2.0/24"],
            "covered": ["10.20.5.0/24"],
            "pool": ["10.8.0.0/24"],
            "infrastructure": [],
        }
        document.update(overrides)
        return document

    def test_round_trip(self):
        document = self.ready()
        parsed = OfferedRoutesDocument.from_dict(document)
        self.assertEqual(parsed.to_dict(), document)
        self.assertEqual(parsed.summary().count, 2)
        self.assertEqual(parsed.summary().sha256, document["sha256"])

    def test_the_fingerprint_is_canonical_and_order_independent(self):
        first = offered_routes_fingerprint(
            _networks("192.0.2.0/24", "10.0.0.0/8", "2001:db8::/32"), (), False
        )
        second = offered_routes_fingerprint(
            _networks("2001:db8::/32", "10.0.0.0/8", "192.0.2.0/24"), (), False
        )
        self.assertEqual(first, second)
        canonical = json.dumps(
            {
                "full_tunnel": False,
                "offered": ["10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"],
                "pool": [],
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        self.assertEqual(first, hashlib.sha256(canonical.encode()).hexdigest())
        self.assertNotEqual(
            first,
            offered_routes_fingerprint(
                _networks("192.0.2.0/24", "10.0.0.0/8", "2001:db8::/32"), (), True
            ),
        )

    def test_a_settling_or_unavailable_document_carries_no_values(self):
        for state in ("settling", "unavailable"):
            empty = {
                **self.ready(),
                "state": state,
                "sha256": None,
                "count": 0,
                "networks": [],
                "covered": [],
                "pool": [],
            }
            with self.subTest(state=state):
                self.assertEqual(
                    OfferedRoutesDocument.from_dict(empty).to_dict(), empty
                )
                with self.assertRaises(ContractError):
                    OfferedRoutesDocument.from_dict({**self.ready(), "state": state})

    def test_malformed_documents_are_rejected(self):
        for name, bad in {
            "extra field": {**self.ready(), "interface": "tun0"},
            "missing field": {
                key: value for key, value in self.ready().items() if key != "covered"
            },
            "foreign version": self.ready(contract_version="2"),
            "unknown state": self.ready(state="stable"),
            "host bits": self.ready(networks=["10.20.0.1/16", "192.0.2.0/24"]),
            "bare address": self.ready(networks=["10.20.0.0", "192.0.2.0/24"]),
            "loose spelling": self.ready(
                networks=["10.20.0.0/16", "192.0.2.0/24"],
                covered=["2001:0db8::/32"],
            ),
            "unsorted": self.ready(networks=["192.0.2.0/24", "10.20.0.0/16"]),
            "duplicate": self.ready(networks=["10.20.0.0/16", "10.20.0.0/16"]),
            "default route": self.ready(networks=["0.0.0.0/0"]),
            "loopback": self.ready(networks=["127.0.0.0/8"]),
            "link local": self.ready(networks=["169.254.0.0/16"]),
            "multicast": self.ready(networks=["224.0.0.0/4"]),
            "nested networks": self.ready(
                networks=["10.0.0.0/8", "10.20.0.0/16"], covered=[]
            ),
            "orphan covered": self.ready(covered=["198.51.100.0/24"]),
            "wrong count": self.ready(count=3),
            "boolean count": self.ready(count=True),
            "wrong digest": self.ready(sha256="d" * 64),
            "uppercase digest": self.ready(sha256="D" * 64),
            "no digest": self.ready(sha256=None),
            "string flag": self.ready(full_tunnel="false"),
            "too long": self.ready(networks=["x" * 44]),
            "not a list": self.ready(networks="10.20.0.0/16"),
            "too many pool": self.ready(
                pool=["10.8.0.0/24", "10.9.0.0/24", "2001:db8:8::/64"]
            ),
        }.items():
            with self.subTest(name), self.assertRaises(ContractError):
                OfferedRoutesDocument.from_dict(bad)

    def test_lists_are_bounded_and_truncation_is_explicit(self):
        many = [str(ipaddress.ip_network(f"10.{n // 256}.{n % 256}.0/24"))
                for n in range(MAX_OFFERED_NETWORKS + 1)]
        with self.assertRaises(ContractError):
            OfferedRoutesDocument.from_dict(
                self.ready(networks=many, covered=[], count=len(many))
            )
        truncated = OfferedRoutesDocument.from_dict(
            self.ready(
                networks=many[:MAX_OFFERED_NETWORKS],
                covered=[],
                count=len(many),
                truncated=True,
                sha256="e" * 64,
            )
        )
        self.assertTrue(truncated.summary().truncated)
        self.assertEqual(truncated.summary().count, MAX_OFFERED_NETWORKS + 1)
        with self.assertRaises(ContractError):
            OfferedRoutesDocument.from_dict(
                self.ready(
                    networks=many[:MAX_OFFERED_NETWORKS],
                    covered=[],
                    count=len(many),
                    truncated=False,
                )
            )


    def _many(self, total: int) -> list[str]:
        return [str(ipaddress.ip_network(f"10.{n // 256}.{n % 256}.0/24"))
                for n in range(total)]

    def test_exactly_the_limit_is_not_truncated_and_one_more_is(self):
        exact = self._many(MAX_OFFERED_NETWORKS)
        networks = _networks(*exact)
        document = OfferedRoutesDocument.from_dict(
            self.ready(
                networks=exact,
                covered=[],
                pool=[],
                count=MAX_OFFERED_NETWORKS,
                sha256=offered_routes_fingerprint(networks, (), False),
            )
        )
        self.assertFalse(document.truncated)
        # A truncation flag on a list that never reached the limit is a lie.
        with self.assertRaises(ContractError):
            OfferedRoutesDocument.from_dict(
                self.ready(truncated=True)
            )
        with self.assertRaises(ContractError):
            OfferedRoutesDocument.from_dict(
                self.ready(networks=exact[:-1], covered=[], count=MAX_OFFERED_NETWORKS + 1,
                           truncated=True, sha256="e" * 64)
            )

    def test_a_truncated_document_is_still_checked_for_order_and_containment(self):
        many = self._many(MAX_OFFERED_NETWORKS + 1)
        base = dict(
            networks=many[:MAX_OFFERED_NETWORKS],
            covered=[],
            count=len(many),
            truncated=True,
            sha256="e" * 64,
        )
        OfferedRoutesDocument.from_dict(self.ready(**base))
        nested = ["10.0.0.0/8", *many[1:MAX_OFFERED_NETWORKS]]
        orphan = {**base, "covered": ["198.51.100.0/24"]}
        for name, bad in {
            "nested networks": {**base, "networks": nested},
            "orphan covered": orphan,
            "count below the list": {**base, "count": MAX_OFFERED_NETWORKS - 1},
        }.items():
            with self.subTest(name), self.assertRaises(ContractError):
                OfferedRoutesDocument.from_dict(self.ready(**bad))


class SchemaTest(unittest.TestCase):
    """The published schemas and the dataclasses must not drift apart."""

    def schema(self, name: str) -> dict:
        path = (
            CONTRACT_ROOT
            / "src/tunnelboard_tunnel_contract/schema"
            / f"{name}-{CONTRACT_VERSION}.json"
        )
        return json.loads(path.read_text(encoding="utf-8"))

    def test_capabilities_schema_matches_the_emitted_document(self):
        schema = self.schema("capabilities")
        emitted = Capabilities("openvpn", (AuthMethod.PASSWORD,)).to_dict()
        self.assertEqual(sorted(schema["properties"]), sorted(emitted))
        self.assertEqual(schema["properties"]["contract_version"]["const"], CONTRACT_VERSION)
        self.assertEqual(
            sorted(schema["properties"]["auth_methods"]["items"]["enum"]),
            sorted(method.value for method in AuthMethod),
        )

    def test_observation_schema_covers_every_state_and_error_code(self):
        schema = self.schema("observation")
        # `offered_routes` is optional and omitted when absent; it has its own test.
        self.assertEqual(
            sorted(set(schema["properties"]) - {"offered_routes"}),
            sorted(Observation(TunnelState.STARTING, "openvpn", "customer-a").to_dict()),
        )
        self.assertEqual(
            sorted(schema["properties"]["state"]["enum"]),
            sorted(state.value for state in TunnelState),
        )
        self.assertEqual(
            sorted(schema["properties"]["error_code"]["enum"]),
            sorted(code.value for code in ErrorCode),
        )
        challenge = Challenge("a" * 22, AuthMethod.SAML).to_dict()
        self.assertEqual(
            sorted(schema["properties"]["challenge"]["properties"]),
            sorted(challenge),
        )

    def test_observation_schema_describes_the_offered_routes_summary(self):
        schema = self.schema("observation")
        emitted = Observation(
            TunnelState.CONNECTED,
            "openvpn",
            "customer-a",
            offered_routes=OfferedRoutesSummary(OfferedRoutesState.SETTLING),
        ).to_dict()
        self.assertEqual(sorted(schema["properties"]), sorted(emitted))
        offered = schema["properties"]["offered_routes"]
        self.assertFalse(offered["additionalProperties"])
        self.assertEqual(sorted(offered["properties"]), sorted(emitted["offered_routes"]))
        self.assertEqual(sorted(offered["required"]), sorted(emitted["offered_routes"]))
        self.assertNotIn("offered_routes", schema["required"])
        self.assertEqual(
            sorted(offered["properties"]["state"]["enum"]),
            sorted(state.value for state in OfferedRoutesState),
        )

    def test_routes_schema_matches_the_emitted_document(self):
        schema = self.schema("routes")
        emitted = OfferedRoutesDocument(OfferedRoutesState.UNAVAILABLE).to_dict()
        # `domains` is optional and omitted when the gateway announced none.
        self.assertEqual(sorted(set(schema["properties"]) - {"domains"}), sorted(emitted))
        self.assertEqual(schema["properties"]["domains"]["maxItems"], MAX_OFFERED_DOMAINS)
        self.assertEqual(sorted(schema["required"]), sorted(emitted))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["contract_version"]["const"], CONTRACT_VERSION)
        self.assertEqual(
            sorted(schema["properties"]["state"]["enum"]),
            sorted(state.value for state in OfferedRoutesState),
        )
        self.assertEqual(schema["properties"]["networks"]["maxItems"], MAX_OFFERED_NETWORKS)
        self.assertEqual(schema["properties"]["covered"]["maxItems"], MAX_OFFERED_NETWORKS)
        self.assertEqual(schema["properties"]["pool"]["maxItems"], 2)
        self.assertEqual(schema["properties"]["infrastructure"]["maxItems"], 64)
        self.assertEqual(schema["$defs"]["cidr"]["maxLength"], 43)
        longest = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
        self.assertEqual(len(longest), 43)
        self.assertEqual(COMMAND_ROUTES, "routes")

    def test_driver_config_schema_matches_the_emitted_document(self):
        schema = self.schema("driver-config")
        emitted = DriverConfig(
            "openvpn", "customer-a", AuthMethod.PASSWORD
        ).to_dict()
        self.assertEqual(sorted(schema["properties"]), sorted(emitted))
        endpoint = schema["properties"]["endpoints"]["items"]
        self.assertEqual(
            sorted(endpoint["properties"]),
            sorted(Endpoint("192.0.2.10", 443).to_dict()),
        )
        self.assertEqual(sorted(endpoint["properties"]["role"]["enum"]), sorted(ENDPOINT_ROLES))
        # Optional, so a document from a host older than the field still validates.
        self.assertNotIn("role", endpoint["required"])

    def test_fully_populated_documents_validate_against_their_schemas(self):
        # Owner decision D11: the published schemas stay the contract's
        # reference, so every field each model emits must satisfy them.
        challenge = Challenge(
            "a" * 22,
            AuthMethod.SAML,
            prompt_code="driver.auth.waiting",
            prompt_arguments={"port": 8020, "driver": "fortinet"},
            expires_in=120,
            callback_port=8020,
            sign_in_url="https://vpn.example.com/remote/saml/start",
            gateway_certificate_sha256="b" * 64,
        )
        networks = (
            ipaddress.ip_network("10.20.0.0/16"),
            ipaddress.ip_network("2001:db8:20::/48"),
        )
        covered = (ipaddress.ip_network("10.20.30.0/24"),)
        pool = (ipaddress.ip_network("100.96.0.0/24"),)
        routes = OfferedRoutesDocument(
            OfferedRoutesState.READY,
            sha256=offered_routes_fingerprint((*networks, *covered), pool, False),
            count=len(networks),
            networks=networks,
            covered=covered,
            pool=pool,
            infrastructure=(ipaddress.ip_network("100.96.0.1/32"),),
        )
        documents = {
            "capabilities": Capabilities(
                "openvpn", tuple(AuthMethod)
            ).to_dict(),
            "driver-config": DriverConfig(
                "fortinet",
                "customer-a",
                AuthMethod.SAML,
                endpoints=(
                    Endpoint("192.0.2.10", 443),
                    Endpoint("2001:db8::10", 1194, "udp"),
                    Endpoint("192.0.2.20", 443, "tcp", ENDPOINT_ROLE_IDENTITY),
                ),
                options={"gateway": "vpn.example.com"},
                internal_probe=("intranet.example.com", 443),
            ).to_dict(),
            "observation": Observation(
                TunnelState.AUTH_REQUIRED,
                "fortinet",
                "customer-a",
                killswitch_active=True,
                proxy_listening=True,
                tunnel_interface="ppp0",
                connected_since="2026-12-20T10:00:00+00:00",
                restart_count=2,
                last_health_at="2026-12-20T10:01:00+00:00",
                error_code=ErrorCode.AUTH_TIMEOUT,
                message_code="driver.auth.waiting",
                message_arguments={"duration": 30},
                challenge=challenge,
                gateway_certificate_sha256="c" * 64,
                offered_routes=routes.summary(),
            ).to_dict(),
            "routes": routes.to_dict(),
        }
        for name, document in documents.items():
            with self.subTest(schema=name):
                self.assertEqual(_schema_errors(self.schema(name), document, name), [])

        # The validator itself rejects a drifted document.
        drifted = dict(documents["observation"], unexpected=True, state="sleeping")
        self.assertEqual(
            len(_schema_errors(self.schema("observation"), drifted, "observation")), 2
        )
        drifted_routes = dict(
            documents["routes"], networks=["10.20.0.0/16", "10.20.0.0/16", "not a cidr"]
        )
        self.assertEqual(
            len(_schema_errors(self.schema("routes"), drifted_routes, "routes")), 2
        )


_JSON_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


def _schema_type_matches(name: str, value: object) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, _JSON_TYPES[name])


def _schema_errors(
    schema: dict, value: object, path: str, root: dict | None = None
) -> list[str]:
    """Check the JSON Schema subset the contract schemas use, without a dependency."""
    root = schema if root is None else root
    reference = schema.get("$ref")
    if reference is not None:
        # Only local definitions are used: `#/$defs/<name>`.
        prefix = "#/$defs/"
        if not reference.startswith(prefix):
            return [f"{path}: unsupported reference {reference}"]
        schema = {
            **root["$defs"][reference[len(prefix):]],
            **{key: item for key, item in schema.items() if key != "$ref"},
        }
    errors: list[str] = []
    expected = schema.get("type")
    if expected is not None:
        names = expected if isinstance(expected, list) else [expected]
        if not any(_schema_type_matches(name, value) for name in names):
            return [f"{path}: {value!r} is not {expected}"]
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: {value!r} is not {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum']}")
    if isinstance(value, str):
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: {value!r} does not match {schema['pattern']}")
        if len(value) > schema.get("maxLength", len(value)):
            errors.append(f"{path}: too long")
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: too short")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            errors.append(f"{path}: {value} is out of range")
    if isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)):
            errors.append(f"{path}: too many items")
        if schema.get("uniqueItems") and len(
            {json.dumps(item, sort_keys=True) for item in value}
        ) != len(value):
            errors.append(f"{path}: items are not unique")
        for index, item in enumerate(value):
            errors.extend(
                _schema_errors(schema.get("items", {}), item, f"{path}[{index}]", root)
            )
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for key in schema.get("required", ()):
            if key not in value:
                errors.append(f"{path}: {key} is required")
        if len(value) > schema.get("maxProperties", len(value)):
            errors.append(f"{path}: too many properties")
        names = schema.get("propertyNames", {}).get("enum")
        for key, item in value.items():
            if names is not None and key not in names:
                errors.append(f"{path}: property {key} is not allowed")
            if key in properties:
                errors.extend(_schema_errors(properties[key], item, f"{path}.{key}", root))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected property {key}")
            elif isinstance(schema.get("additionalProperties"), dict):
                errors.extend(
                    _schema_errors(
                        schema["additionalProperties"], item, f"{path}.{key}", root
                    )
                )
    return errors


class DependencyDirectionTest(unittest.TestCase):
    """The host application must never end up inside a privileged container."""

    def test_contract_declares_no_dependency(self):
        manifest = tomllib.loads(
            (CONTRACT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["project"]["dependencies"], [])

    def test_host_wheel_packages_the_contract_and_not_the_agent(self):
        manifest = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        packages = manifest["tool"]["setuptools"]["packages"]
        self.assertIn("tunnelboard_tunnel_contract", packages)
        self.assertNotIn("tunnelboard_tunnel_agent", packages)
        self.assertFalse([name for name in packages if name.startswith("tunnelboard_tunnel_")
                          and name != "tunnelboard_tunnel_contract"])

    def test_host_application_does_not_import_the_agent_or_a_plugin(self):
        forbidden = ("tunnelboard_tunnel_agent", "tunnelboard_tunnel_openvpn",
                     "tunnelboard_tunnel_fortinet")
        for module in sorted((ROOT / "tunnelboard").glob("*.py")):
            source = module.read_text(encoding="utf-8")
            for name in forbidden:
                with self.subTest(module=module.name, forbidden=name):
                    self.assertNotIn(name, source)

    def test_driver_images_do_not_carry_the_web_application(self):
        for dockerfile in sorted((ROOT / "drivers/images").glob("*/Dockerfile")):
            source = dockerfile.read_text(encoding="utf-8").lower()
            for name in ("fastapi", "uvicorn", "sqlite3", "web/build"):
                with self.subTest(image=dockerfile.parent.name, forbidden=name):
                    self.assertNotIn(name, source)

    def test_driver_images_carry_no_troubleshooting_tools(self):
        # The tools live in the diagnostics image, which runs beside the driver.
        for kind in ("openvpn", "fortinet", "pangolin", "azure"):
            dockerfile = ROOT / "drivers/images" / kind / "Dockerfile"
            runtime = dockerfile.read_text(encoding="utf-8").split(
                " AS runtime", 1
            )[1]
            installs = " ".join(
                re.findall(r"apt-get install[^&;]*?(?:;|&&|$)", runtime, re.S)
            )
            for package in (
                "bash",
                "curl",
                "dnsutils",
                "iputils-ping",
                "netcat-openbsd",
                "traceroute",
                "wget",
            ):
                with self.subTest(image=dockerfile.parent.name, package=package):
                    self.assertNotRegex(installs, rf"(?<![\w.-]){re.escape(package)}(?![\w.-])")

    def test_fortinet_wheel_installs_the_private_pinentry_helper(self):
        manifest = tomllib.loads(
            (ROOT / "drivers/plugins/fortinet/pyproject.toml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            manifest["project"]["scripts"]["tunnelboard-fortinet-pinentry"],
            "tunnelboard_tunnel_fortinet.pinentry:main",
        )

    def test_the_shared_base_carries_the_common_runtime_envelope(self):
        source = (ROOT / "drivers/images/base/Dockerfile").read_text(encoding="utf-8")
        runtime = source.split(" AS runtime", 1)[1]
        for requirement in (
            "ARG BASE_REF=ubuntu:26.04",
            "PIP_NO_INDEX=1",
            "PYTHONDONTWRITEBYTECODE=1",
            "ca-certificates",
            "iproute2",
            "nftables",
            "python3",
            "tini",
            "tzdata",
            "COPY --from=builder /pyroot /",
            "mkdir -p /tunnelboard/config /run/tunnelboard",
            "chmod 700 /run/tunnelboard",
            'app.tunnelboard.driver.contract="1"',
            'app.tunnelboard.driver.publishable="false"',
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, source if requirement.startswith("ARG") else runtime)
        # The base installs the contract and the agent, and nothing vendor-specific.
        self.assertIn("COPY contract /src/contract", source)
        self.assertIn("COPY agent /src/agent", source)
        for forbidden in ("plugins/", "openvpn", "openfortivpn", "ppp", "pangolin"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, runtime.lower())
        self.assertNotIn("ENTRYPOINT", source)

    def test_every_driver_stage_builds_from_the_verified_local_base(self):
        lock = json.loads(
            (ROOT / "drivers/images/base/digests.lock").read_text(encoding="utf-8")
        )
        self.assertEqual(lock["kind"], "base")
        self.assertIn("BASE_REF", lock["build_args"])
        for kind in ("openvpn", "fortinet", "pangolin", "azure"):
            image = ROOT / "drivers/images" / kind
            source = (image / "Dockerfile").read_text(encoding="utf-8")
            with self.subTest(image=kind):
                self.assertIn("ARG TUNNELBOARD_BASE=tunnelboard/base:1", source)
                stages = re.findall(r"^FROM\s+(\S+)", source, re.M)
                self.assertEqual(stages, ["${TUNNELBOARD_BASE}", "${TUNNELBOARD_BASE}"])
                self.assertNotIn("BASE_REF", source)
                self.assertNotIn(
                    "BASE_REF",
                    json.loads((image / "digests.lock").read_text(encoding="utf-8"))[
                        "build_args"
                    ],
                )
                # The contract and the agent come from the base, never again.
                self.assertNotIn("COPY contract", source)
                self.assertNotIn("COPY agent", source)
                runtime = source.split(" AS runtime", 1)[1]
                for requirement in (
                    'app.tunnelboard.image.role="driver"',
                    f'app.tunnelboard.driver.kind="{kind}"',
                    'ENTRYPOINT ["/usr/bin/tini", "--", "tunnelboard-driver"]',
                    'CMD ["serve", "--config", "/tunnelboard/config/driver.json"]',
                    "HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3",
                    'CMD ["tunnelboard-driver", "health"]',
                ):
                    self.assertIn(requirement, runtime)

    def test_the_diagnostics_image_holds_tools_and_no_tunnel(self):
        image = ROOT / "drivers/images/diagnostics"
        source = (image / "Dockerfile").read_text(encoding="utf-8")
        lock = json.loads((image / "digests.lock").read_text(encoding="utf-8"))
        self.assertEqual(lock["kind"], "diagnostics")
        self.assertEqual(lock["build_args"], {})
        self.assertIn("ARG TUNNELBOARD_BASE=tunnelboard/base:1", source)
        self.assertEqual(re.findall(r"^FROM\s+(\S+)", source, re.M), ["${TUNNELBOARD_BASE}"])
        for package in (
            "bash",
            "curl",
            "dnsutils",
            "iputils-ping",
            "netcat-openbsd",
            "traceroute",
            "wget",
        ):
            with self.subTest(package=package):
                self.assertIn(package, source)
        self.assertIn('app.tunnelboard.image.role="diagnostics"', source)
        # No VPN client, no plugin, nothing that starts the agent or reaches its
        # configuration: the host always names the tool it runs.
        lowered = source.lower()
        for forbidden in (
            "openvpn",
            "openfortivpn",
            " ppp",
            "pangolin",
            "plugins/",
            "copy ",
            "entrypoint",
            "healthcheck",
            "tunnelboard-driver",
            "volume",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, lowered)

    def test_openvpn_image_builds_verified_upstream_source_without_azure_patches(self):
        dockerfile = (ROOT / "drivers/images/openvpn/Dockerfile").read_text(encoding="utf-8")
        builder, runtime = dockerfile.split(" AS runtime", 1)
        self.assertRegex(builder, r"\nARG OPENVPN_VERSION=\d+\.\d+\.\d+\n")
        self.assertRegex(builder, r"\nARG OPENVPN_SHA256=[0-9a-f]{64}\n")
        self.assertIn("COPY images/base/openvpn-source/ /src/openvpn-source/", builder)
        self.assertIn('openvpn-source.sh fetch \\\n      "${OPENVPN_VERSION}" "${OPENVPN_SHA256}"', builder)
        for flag in ("--disable-dco", "--disable-plugins", "--disable-dns-updown-by-default"):
            with self.subTest(flag=flag):
                self.assertIn(flag, builder)
        # Compression stays decodable: the 2.6 package this replaced had both.
        self.assertNotIn("--disable-lz4", builder)
        self.assertNotIn("--disable-lzo", builder)
        self.assertNotIn("images/azure/patches", dockerfile)
        self.assertNotIn("patch -p1", dockerfile)
        self.assertIn("COPY --from=builder /opt/openvpn/sbin/openvpn /usr/sbin/openvpn", runtime)
        self.assertNotIn('"openvpn${', runtime)

    def test_openvpn_source_recipe_requires_checksum_and_release_signature(self):
        recipe_dir = ROOT / "drivers/images/base/openvpn-source"
        recipe = (recipe_dir / "openvpn-source.sh").read_text(encoding="utf-8")
        self.assertIn("sha256sum --check --strict -", recipe)
        self.assertIn("gpgv --status-fd 3", recipe)
        self.assertIn("OPENVPN_SIGNING_KEY=F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7", recipe)
        self.assertIn('VALIDSIG .* ${OPENVPN_SIGNING_KEY}', recipe)
        self.assertIn("--proto '=https'", recipe)
        self.assertNotIn("if [ -n", recipe)
        key = (recipe_dir / "openvpn-security-key.asc").read_text(encoding="utf-8")
        self.assertTrue(key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))

    def test_azure_image_builds_openvpn_with_the_verified_openp2s_patches(self):
        image = ROOT / "drivers/images/azure"
        patches = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted((image / "patches").glob("*.patch"))
        }
        # Byte for byte OpenP2S v0.3.0's patches, as listed in its manifest.
        self.assertEqual(
            patches,
            {
                "0001-long-credentials.patch": "a0a934656b95c9f5d1b6ee0900a1f0e925cadf005d37064f83d639ddeb5279a4",
                "0002-experimental-azure-compat.patch": "8ecbbe3e2e720924b68324cf6ee0e759a19c115c4c67d27ef9d47222d2864c80",
            },
        )
        source = (image / "patches/0001-long-credentials.patch").read_text(encoding="utf-8")
        self.assertIn("+#define TLS_CHANNEL_BUF_SIZE 16384", source)
        self.assertIn("+#define USER_PASS_LEN 8192", source)

        dockerfile = (image / "Dockerfile").read_text(encoding="utf-8")
        # The patched source is the same signed release the generic image verifies.
        builder = dockerfile.split(" AS runtime", 1)[0]
        self.assertIn("\nARG OPENVPN_VERSION=2.7.8\n", builder)
        self.assertIn(
            "\nARG OPENVPN_SHA256=c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36\n",
            builder,
        )
        self.assertIn("COPY images/base/openvpn-source/ /src/openvpn-source/", builder)
        self.assertIn('openvpn-source.sh fetch \\\n      "${OPENVPN_VERSION}" "${OPENVPN_SHA256}"', builder)
        self.assertNotIn("if [ -n", builder)
        for name, digest in patches.items():
            with self.subTest(patch=name):
                self.assertIn(f"{digest} {name}", builder)
        for verification in (
            "sha256sum --check --strict",
            "patch -p1 --forward --fuzz=0",
            'grep -q "#define TLS_CHANNEL_BUF_SIZE 16384"',
            'grep -q "#define USER_PASS_LEN 8192"',
        ):
            with self.subTest(verification=verification):
                self.assertIn(verification, builder)
        # Owner decision D10: configured like the generic OpenVPN image, so the
        # tunnel is a /dev/net/tun device and DNS stays with the image's own hook.
        for flag in ("--disable-dco", "--disable-plugins", "--disable-dns-updown-by-default"):
            with self.subTest(flag=flag):
                self.assertIn(flag, builder)
        for unused in ("libpam0g", "libnl-genl"):
            with self.subTest(unused=unused):
                self.assertNotIn(unused, dockerfile)
        lock = json.loads((image / "digests.lock").read_text(encoding="utf-8"))
        self.assertEqual(lock["build_args"]["OPENVPN_VERSION"], "")
        self.assertEqual(lock["build_args"]["OPENVPN_SHA256"], "")

    def test_fortinet_image_extends_and_verifies_the_saml_callback_window(self):
        image = ROOT / "drivers/images/fortinet"
        patch_source = (
            image / "patches" / "0001-saml-callback-window.patch"
        ).read_text(encoding="utf-8")
        self.assertIn("+\tint max_tries = 18;", patch_source)

        dockerfile = (image / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY images/fortinet/patches/ /tmp/patches/", dockerfile)
        self.assertIn('grep -q "int max_tries = 18;"', dockerfile)

    def test_fortinet_image_preserves_the_first_saml_session_during_tofu(self):
        image = ROOT / "drivers/images/fortinet"
        patch_source = (
            image / "patches" / "0002-preserve-saml-session-on-first-use.patch"
        ).read_text(encoding="utf-8")
        self.assertIn("+\t\tif (add_trusted_cert", patch_source)
        self.assertIn(
            "+\tif (tunnel->config->cert_whitelist == NULL)", patch_source
        )

        dockerfile = (image / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("grep -n 'cert_whitelist == NULL' src/tunnel.c", dockerfile)
        self.assertIn('test "${whitelist_line}" -lt "${first_use_line}"', dockerfile)

    def test_fortinet_image_verifies_its_source_and_applies_patches_exactly(self):
        image = ROOT / "drivers/images/fortinet"
        dockerfile = (image / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(dockerfile, r"\nARG OPENFORTIVPN_SHA256=[0-9a-f]{64}\n")
        self.assertIn("sha256sum --check --strict -", dockerfile)
        self.assertNotIn('if [ -n "${OPENFORTIVPN_SHA256}" ]', dockerfile)
        self.assertIn('patch -p1 --forward --fuzz=0 < "${patch_file}"', dockerfile)
        for patch in sorted((image / "patches").glob("*.patch")):
            with self.subTest(patch=patch.name):
                headers = re.findall(
                    r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@",
                    patch.read_text(encoding="utf-8"),
                    re.MULTILINE,
                )
                self.assertTrue(headers)
                for old_count, new_count in headers:
                    # A hunk with no context applies anywhere without complaint.
                    self.assertNotIn("0", (old_count, new_count))

    def test_fortinet_image_pauses_a_changed_pin_inside_the_saml_process(self):
        image = ROOT / "drivers/images/fortinet"
        patch_source = (
            image / "patches" / "0003-confirm-changed-certificate-in-process.patch"
        ).read_text(encoding="utf-8")
        self.assertIn('+\t\t         "tunnelboard_certificate_%s", digest_str);', patch_source)
        self.assertIn(
            "+\t\tif (strcmp(confirmation, digest_str) == 0) {",
            patch_source,
        )
        self.assertIn(
            "+int replace_trusted_cert(struct vpn_config *cfg, const char *digest)",
            patch_source,
        )
        dockerfile = (image / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("grep -q 'tunnelboard_certificate_%s'", dockerfile)
        self.assertIn("grep -q 'replace_trusted_cert'", dockerfile)


if __name__ == "__main__":
    unittest.main()
