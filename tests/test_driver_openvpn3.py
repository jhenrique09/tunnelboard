"""The OpenVPN 3 Linux plugin, without a D-Bus daemon or a gateway.

What is covered is everything the plugin decides on its own: which profiles it
refuses, how vendor status names become contract states, and how a credential
request becomes a challenge whose answer never lands in a log or an argument list.
"""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path

import vpnhub  # noqa: F401  installs the contract source path in a bare checkout

for _source in ("drivers/agent/src", "drivers/plugins/openvpn3/src"):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vpnhub_tunnel_agent.plugin import PluginContext  # noqa: E402
from vpnhub_tunnel_contract import (  # noqa: E402
    AuthMethod,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
)
from vpnhub_tunnel_openvpn3.driver import Openvpn3Plugin, inspect_profile  # noqa: E402


ROUTED_PROFILE = """
client
dev tun
proto udp
remote 203.0.113.10 1194
<ca>
-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----
</ca>
"""


def config(**overrides) -> DriverConfig:
    values = {
        "kind": "openvpn3-linux",
        "client": "customer-a",
        "authentication": AuthMethod.PASSWORD,
        "options": {"profile": "customer-a.ovpn"},
    }
    values.update(overrides)
    return DriverConfig(**values)


def plugin(**overrides) -> Openvpn3Plugin:
    return Openvpn3Plugin(
        PluginContext(config=config(**overrides), log=lambda _line: None)
    )


class ProfileInspectionTest(unittest.TestCase):
    def test_a_routed_tun_profile_is_accepted(self):
        self.assertEqual(inspect_profile(ROUTED_PROFILE), [])

    def test_a_tap_profile_is_refused_before_a_container_starts(self):
        for line in ("dev tap0", "dev tap", "dev-type tap"):
            with self.subTest(line=line), self.assertRaises(ValueError) as raised:
                inspect_profile(f"{line}\nremote 203.0.113.10 1194\n")
            self.assertIn("TAP", str(raised.exception).upper())

    def test_a_profile_without_a_remote_is_refused(self):
        with self.assertRaises(ValueError):
            inspect_profile("client\ndev tun\n")

    def test_a_hostname_endpoint_is_reported_so_the_host_resolves_it(self):
        findings = inspect_profile("dev tun\nremote vpn.example 1194\n")
        self.assertEqual([finding.code for finding in findings], ["remote_hostname"])

    def test_directives_inside_an_inline_block_are_not_parsed(self):
        # An inline certificate can contain anything; treating its body as
        # directives would reject valid profiles at random.
        self.assertEqual(
            inspect_profile("dev tun\nremote 203.0.113.10 1194\n<ca>\ndev tap\n</ca>\n"),
            [],
        )

    def test_comments_are_ignored(self):
        self.assertEqual(
            inspect_profile("# dev tap\n; dev tap\ndev tun\nremote 203.0.113.10 1194\n"),
            [],
        )


class ValidationTest(unittest.TestCase):
    def test_a_profile_name_may_not_traverse_the_mount(self):
        for name in ("../escape.ovpn", "sub/dir.ovpn", ".hidden"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                Openvpn3Plugin.validate(config(options={"profile": name}))

    def test_a_missing_profile_option_is_refused(self):
        with self.assertRaises(Exception):
            Openvpn3Plugin.validate(config(options={}))

    def test_saml_is_not_claimed_by_this_driver(self):
        self.assertNotIn(AuthMethod.SAML, Openvpn3Plugin.auth_methods)
        with self.assertRaises(ValueError):
            Openvpn3Plugin.validate(config(authentication=AuthMethod.SAML))

    def test_dco_without_a_verified_kernel_module_warns_rather_than_starts_it(self):
        warnings = Openvpn3Plugin.validate(
            config(options={"profile": "customer-a.ovpn", "dco": True})
        )
        self.assertEqual([warning.code for warning in warnings], ["dco_unverified"])


class _Status(dict):
    pass


class FakeSession:
    """Stands in for the D-Bus session object the vendor module returns."""

    def __init__(self, minor: str = "CONN_CONNECTING", *, slots: list | None = None) -> None:
        self.minor = minor
        self.message = ""
        self.device = "tun0"
        self.connected = False
        self.disconnected = False
        self._slots = slots or []

    def Ready(self) -> None:  # noqa: N802 - vendor API spelling
        if self._slots:
            raise RuntimeError("credentials are required")

    def FetchUserInputSlots(self):  # noqa: N802 - vendor API spelling
        return self._slots

    def Connect(self) -> None:  # noqa: N802 - vendor API spelling
        self.connected = True

    def GetStatus(self):  # noqa: N802 - vendor API spelling
        return _Status(major="CONNECTION", minor=self.minor, message=self.message)

    def GetProperty(self, name: str):  # noqa: N802 - vendor API spelling
        if name == "device_name":
            return self.device
        raise KeyError(name)

    def Disconnect(self) -> None:  # noqa: N802 - vendor API spelling
        self.disconnected = True


class FakeSlot:
    def __init__(self, variable: str, label: str = "") -> None:
        self.variable = variable
        self.label = label
        self.provided: str | None = None

    def GetVariableName(self) -> str:  # noqa: N802 - vendor API spelling
        return self.variable

    def GetLabel(self) -> str:  # noqa: N802 - vendor API spelling
        return self.label

    def ProvideInput(self, value: str) -> None:  # noqa: N802 - vendor API spelling
        self.provided = value


class FakeModules:
    openvpn3 = None
    dbus = None

    @staticmethod
    def name_of(value):
        return getattr(value, "name", None) or str(value)


class StateMappingTest(unittest.IsolatedAsyncioTestCase):
    def driver(self, session: FakeSession) -> Openvpn3Plugin:
        driver = plugin()
        driver._session = session
        driver._modules = FakeModules()
        driver._connect_started = True
        return driver

    async def test_a_connected_session_reports_its_interface(self):
        state = await self.driver(FakeSession("CONN_CONNECTED")).observe()
        self.assertIs(state.state, TunnelState.CONNECTED)
        self.assertEqual(state.tunnel_interface, "tun0")

    async def test_an_authentication_failure_is_a_credential_rejection(self):
        state = await self.driver(FakeSession("CONN_AUTH_FAILED")).observe()
        self.assertIs(state.state, TunnelState.FAILED)
        self.assertIs(state.error_code, ErrorCode.CREDENTIALS_REJECTED)

    async def test_a_configuration_error_is_not_reported_as_a_network_failure(self):
        state = await self.driver(FakeSession("CFG_ERROR")).observe()
        self.assertIs(state.error_code, ErrorCode.CONFIG_INVALID)

    async def test_reconnecting_is_degraded_rather_than_failed(self):
        state = await self.driver(FakeSession("CONN_RECONNECTING")).observe()
        self.assertIs(state.state, TunnelState.DEGRADED)

    async def test_an_unrecognised_status_does_not_become_connected(self):
        # A vendor release that adds a status must never be read as success.
        state = await self.driver(FakeSession("SOMETHING_NEW")).observe()
        self.assertIs(state.state, TunnelState.CONNECTING)

    async def test_connect_is_issued_once_the_backend_stops_asking_for_input(self):
        session = FakeSession("CONN_CONNECTING")
        driver = self.driver(session)
        driver._connect_started = False
        await driver.observe()
        self.assertTrue(session.connected)

    async def test_a_backend_that_stops_answering_is_degraded_not_connected(self):
        driver = self.driver(FakeSession("CONN_CONNECTED"))

        def explode():
            raise RuntimeError("dbus connection dropped")

        driver._session.GetStatus = explode
        state = await driver.observe()
        self.assertIs(state.state, TunnelState.DEGRADED)
        self.assertIs(state.error_code, ErrorCode.VENDOR_PROCESS_FAILED)

    async def test_stopping_disconnects_the_session(self):
        session = FakeSession("CONN_CONNECTED")
        driver = self.driver(session)
        await driver.stop()
        self.assertTrue(session.disconnected)


class CredentialRequestTest(unittest.IsolatedAsyncioTestCase):
    def driver(self, *slots: FakeSlot) -> Openvpn3Plugin:
        driver = plugin()
        driver._session = FakeSession(slots=list(slots))
        driver._modules = FakeModules()
        driver._connect_started = True
        return driver

    async def test_a_username_password_request_becomes_a_password_challenge(self):
        driver = self.driver(FakeSlot("username"), FakeSlot("password", "Auth"))
        state = await driver.observe()
        self.assertIs(state.state, TunnelState.AUTH_REQUIRED)
        self.assertIsNotNone(state.challenge)
        self.assertIs(state.challenge.method, AuthMethod.PASSWORD)
        self.assertEqual(state.challenge.prompt, "Auth")

    async def test_a_dynamic_challenge_becomes_an_otp_challenge(self):
        driver = self.driver(FakeSlot("dynamic_challenge", "Enter the code"))
        state = await driver.observe()
        self.assertIs(state.challenge.method, AuthMethod.OTP)

    async def test_the_challenge_identifier_is_stable_while_it_is_pending(self):
        driver = self.driver(FakeSlot("password"))
        first = (await driver.observe()).challenge
        second = (await driver.observe()).challenge
        self.assertEqual(first.id, second.id)

    async def test_an_answer_reaches_every_requested_slot(self):
        username, password = FakeSlot("username"), FakeSlot("password")
        driver = self.driver(username, password)
        challenge = (await driver.observe()).challenge
        await driver.submit_auth(
            ChallengeResponse(challenge.id, {"username": "ana", "password": "s3cret"})
        )
        self.assertEqual(username.provided, "ana")
        self.assertEqual(password.provided, "s3cret")

    async def test_an_incomplete_answer_names_what_is_still_required(self):
        driver = self.driver(FakeSlot("username"), FakeSlot("password"))
        challenge = (await driver.observe()).challenge
        with self.assertRaises(ValueError) as raised:
            await driver.submit_auth(ChallengeResponse(challenge.id, {"username": "ana"}))
        self.assertIn("password", str(raised.exception))

    async def test_an_answer_for_another_challenge_is_refused(self):
        driver = self.driver(FakeSlot("password"))
        await driver.observe()
        with self.assertRaises(ValueError):
            await driver.submit_auth(ChallengeResponse("z" * 22, {"password": "x"}))

    async def test_answering_when_nothing_is_pending_is_refused(self):
        driver = self.driver()
        with self.assertRaises(ValueError):
            await driver.submit_auth(ChallengeResponse("z" * 22, {"password": "x"}))


class ProfileMountTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_missing_profile_is_a_configuration_error(self):
        driver = plugin(options={"profile": "absent.ovpn"})
        with self.assertRaises(ValueError) as raised:
            await driver.prepare()
        self.assertIn("absent.ovpn", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
