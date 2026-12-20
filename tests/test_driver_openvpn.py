# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The OpenVPN 2 plugin, without a gateway or a tunnel device.

What is covered is everything the plugin decides on its own: which profiles it
refuses, what it changes about the one it runs, and how a credential request becomes
a challenge whose answer never lands in a log or an argument list. The credential
path carries the most risk and gets the most attention here — a static challenge and
a gateway-issued one are the two ways a correct password is still not enough.
"""

from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tunnelboard  # noqa: F401  installs the contract source path in a bare checkout
from tunnelboard.clients import ClientFileStore, ClientImport

for _source in ("drivers/agent/src", "drivers/plugins/openvpn/src"):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tunnelboard_tunnel_agent.management import (  # noqa: E402
    ManagementClient,
    parse_dynamic_challenge,
    parse_password_request,
)
from tunnelboard_tunnel_agent.plugin import InvalidResponse, PluginContext  # noqa: E402
from tunnelboard_tunnel_contract import (  # noqa: E402
    AuthMethod,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
)
from tunnelboard_tunnel_openvpn.driver import MANAGEMENT_SOCKET, OpenvpnPlugin  # noqa: E402
from tunnelboard_tunnel_openvpn.profile import (  # noqa: E402
    ProfileError,
    inspect_profile,
    render_runtime_profile,
)


ROUTED_PROFILE = """client
dev tun
proto udp
remote vpn.example.com 1194
auth-user-pass
user nobody
group nogroup
up /etc/openvpn/update-resolv-conf
script-security 2
<ca>
-----BEGIN CERTIFICATE-----
dev tap
-----END CERTIFICATE-----
</ca>
"""


def config(**overrides) -> DriverConfig:
    values = {
        "kind": "openvpn",
        "client": "customer-a",
        "authentication": AuthMethod.PASSWORD,
        "options": {"profile": "customer-a.ovpn"},
    }
    values.update(overrides)
    return DriverConfig(**values)


def plugin(**overrides) -> OpenvpnPlugin:
    return OpenvpnPlugin(
        PluginContext(config=config(**overrides), log=lambda _line: None)
    )


def rendered_profile(text: str = None) -> str:
    return render_runtime_profile(
        text if text is not None else ROUTED_PROFILE,
        management_socket=MANAGEMENT_SOCKET,
        tmp_dir="/run/tunnelboard/tmp",
    )


class ProfileInspectionTest(unittest.TestCase):
    rendered_profile = staticmethod(rendered_profile)
    def test_a_routed_profile_is_accepted_with_notes(self):
        codes = {warning.code for warning in inspect_profile(ROUTED_PROFILE)}
        self.assertIn("remote_hostname", codes)
        self.assertIn("directive_dropped", codes)

    def test_a_bridged_profile_is_refused_before_the_container_starts(self):
        with self.assertRaises(ProfileError) as raised:
            inspect_profile("client\ndev tap\nremote 203.0.113.10 1194\n")
        self.assertIn("routed TUN", str(raised.exception))

    def test_a_profile_without_a_remote_is_refused(self):
        with self.assertRaises(ProfileError):
            inspect_profile("client\ndev tun\n")

    def test_an_inline_block_is_not_read_as_configuration(self):
        # The `dev tap` line inside the certificate block is certificate data, not a
        # directive. A parser that reads it refuses a perfectly good profile, and one
        # that rewrites it corrupts the certificate.
        inspect_profile(ROUTED_PROFILE)
        rendered = self.rendered_profile()
        self.assertIn("\ndev tap\n", rendered)


class RuntimeProfileTest(unittest.TestCase):
    def test_imported_profiles_cannot_load_unreviewed_code_or_configuration(self):
        directives = (
            "config /tunnelboard/config/extra.conf",
            "plugin /tunnelboard/config/SECURITY_TEST_SENTINEL.so",
            "iproute /tunnelboard/config/SECURITY_TEST_SENTINEL",
            "tls-crypt-v2-verify /tunnelboard/config/SECURITY_TEST_SENTINEL",
            "dns-updown /tunnelboard/config/SECURITY_TEST_SENTINEL",
            "client-crresponse /tunnelboard/config/SECURITY_TEST_SENTINEL",
            "pkcs11-providers /tunnelboard/config/SECURITY_TEST_SENTINEL.so",
            "setenv PYTHONPATH /tunnelboard/config",
        )
        profile = "client\ndev tun\nremote 203.0.113.10 1194\n" + "\n".join(directives)
        with tempfile.TemporaryDirectory() as temporary:
            staged = ClientFileStore(Path(temporary)).stage(ClientImport(
                name="customer-a", profile_filename="profile.ovpn",
                profile=profile.encode(),
                support_files=(("extra.conf", b"SECURITY_TEST_SENTINEL\n"),),
            ))
            normalized = (staged / "customer-a.ovpn").read_text()
            rendered = rendered_profile(normalized)
        active = {line.strip() for line in rendered.splitlines() if not line.lstrip().startswith("#")}
        for directive in directives:
            with self.subTest(directive=directive):
                self.assertNotIn(directive, active)
        self.assertIn("remote 203.0.113.10 1194", active)
        self.assertIn("up /usr/local/bin/tunnelboard-dns-hook", active)

    def test_peer_metadata_environment_remains_supported(self):
        for name in ("UV_SECURITY_TEST_SENTINEL", "IV_SECURITY_TEST_SENTINEL"):
            directive = f"setenv {name} value"
            self.assertIn(directive, rendered_profile(ROUTED_PROFILE + directive + "\n").splitlines())

    def test_option_prefix_cannot_bypass_driver_owned_directives(self):
        for directive in ("up", "route-up", "dns-updown", "config", "plugin", "management"):
            for prefix in ("--", "setenv opt ", "--setenv opt "):
                with self.subTest(directive=directive, prefix=prefix):
                    option = f"{prefix}{directive} SECURITY_TEST_SENTINEL"
                    rendered = rendered_profile(ROUTED_PROFILE + option + "\n")
                    self.assertNotIn(option, rendered.splitlines())

    def rendered(self) -> str:
        return render_runtime_profile(
            ROUTED_PROFILE,
            management_socket=MANAGEMENT_SOCKET,
            tmp_dir="/run/tunnelboard/tmp",
        )

    def test_what_the_container_cannot_honour_is_commented_not_obeyed(self):
        rendered = self.rendered()
        for directive in ("user nobody", "group nogroup", "script-security 2"):
            self.assertIn(f"# [tunnelboard] not applied in this container: {directive}", rendered)
        for line in rendered.splitlines():
            self.assertFalse(line.strip().startswith("user "), line)
            self.assertFalse(line.strip().startswith("group "), line)

    def test_only_the_driver_owned_dns_hook_survives(self):
        rendered = self.rendered()
        self.assertNotIn("\nup /etc/openvpn", rendered)
        self.assertIn("script-security 2", rendered)
        self.assertIn("up /usr/local/bin/tunnelboard-dns-hook", rendered)
        self.assertIn("down /usr/local/bin/tunnelboard-dns-hook", rendered)

    def test_the_driver_owns_the_control_channel(self):
        # A socket, not a port: this container publishes a SOCKS5 endpoint that will
        # dial its own loopback if asked, so an unauthenticated management port would
        # be one CONNECT away from anything that reaches the proxy.
        rendered = self.rendered()
        self.assertIn(f"management {MANAGEMENT_SOCKET} unix", rendered)
        self.assertNotIn("management 127.0.0.1", rendered)
        self.assertIn("management-hold", rendered)
        self.assertIn("management-query-passwords", rendered)
        # Without this a gateway challenge ends the session instead of asking again.
        self.assertIn("auth-retry interact", rendered)

    def test_the_client_is_given_a_writable_temporary_directory(self):
        # Without this OpenVPN refuses to start at all: it checks that it has
        # somewhere to write, and the root filesystem is read-only by design.
        self.assertIn("tmp-dir /run/tunnelboard/tmp", self.rendered())

    def test_an_imported_temporary_directory_is_not_used(self):
        rendered = rendered_profile(ROUTED_PROFILE + "tmp-dir /var/tmp\n")
        self.assertIn("not applied in this container: tmp-dir /var/tmp", rendered)
        self.assertEqual(rendered.count("tmp-dir /run/tunnelboard/tmp"), 1)

    def test_the_tunnel_configuration_is_left_alone(self):
        rendered = self.rendered()
        self.assertIn("remote vpn.example.com 1194", rendered)
        self.assertIn("-----BEGIN CERTIFICATE-----", rendered)
        self.assertIn("auth-user-pass", rendered)


class CredentialTest(unittest.IsolatedAsyncioTestCase):
    async def test_prepare_accepts_a_profile_with_removed_imported_hooks(self):
        driver = plugin()
        logged = []
        driver.context.log = logged.append
        with patch.object(driver, "_read_profile", return_value=ROUTED_PROFILE):
            await driver.prepare()
        self.assertEqual(driver._profile, ROUTED_PROFILE)
        self.assertTrue(any("not applied" in line for line in logged))

    def driver(self) -> OpenvpnPlugin:
        self.sent: list[str] = []
        driver = plugin()
        management = ManagementClient(MANAGEMENT_SOCKET, on_password=driver._on_password)

        async def record(command: str) -> None:
            self.sent.append(command)

        management.send = record  # type: ignore[method-assign]
        driver._management = management
        return driver

    async def test_a_prompt_becomes_a_challenge_and_the_answer_is_delivered(self):
        driver = self.driver()
        await driver._on_password("Need 'Auth' username/password")
        challenge = driver._challenge
        self.assertIsNotNone(challenge)
        self.assertIs(challenge.method, AuthMethod.PASSWORD)
        self.assertEqual(self.sent, [])

        await driver.submit_auth(
            ChallengeResponse(challenge.id, {"username": "ana", "password": "s3cret"})
        )
        self.assertEqual(len(self.sent), 2)
        self.assertIn('"ana"', self.sent[0])
        self.assertIn('"s3cret"', self.sent[1])
        self.assertIsNone(driver._challenge)

    async def test_a_renegotiation_is_answered_without_the_operator(self):
        # The whole point of answering over the management interface: an hour in,
        # the gateway asks again and nobody is at the keyboard.
        driver = self.driver()
        await driver._on_password("Need 'Auth' username/password")
        await driver.submit_auth(
            ChallengeResponse(
                driver._challenge.id, {"username": "ana", "password": "s3cret"}
            )
        )
        self.sent.clear()
        await driver._on_password("Need 'Auth' username/password")
        self.assertIsNone(driver._challenge)
        self.assertEqual(len(self.sent), 2)

    async def test_recovery_requests_a_sigusr1_restart_without_dropping_credentials(self):
        driver = self.driver()
        driver._process = type("RunningProcess", (), {"running": True})()
        driver._username = "operator"
        driver._password = "secret"

        driver._management.state = "CONNECTED"
        self.assertTrue(await driver.recover())

        self.assertEqual(self.sent, ["signal SIGUSR1"])
        self.assertEqual(driver._username, "operator")
        self.assertEqual(driver._password, "secret")

    async def test_recovery_does_not_interrupt_a_native_ping_restart(self):
        driver = self.driver()
        driver._process = type("RunningProcess", (), {"running": True})()
        driver._username, driver._password = "operator", "secret"
        await driver._management._handle(
            ">STATE:1789500869,RECONNECTING,ping-restart,,,,,"
        )
        self.assertFalse(await driver.recover())
        self.assertEqual(self.sent, [])
        await driver._on_password("Need 'Auth' username/password")
        self.assertIsNone(driver._challenge)
        self.assertEqual(len(self.sent), 2)

    async def test_a_static_challenge_combines_the_password_and_the_code(self):
        driver = self.driver()
        await driver._on_password("Need 'Auth' username/password SC:1,Enter your token")
        await driver.submit_auth(
            ChallengeResponse(
                driver._challenge.id, {"username": "ana", "password": "s3cret"}
            )
        )
        # Still not enough: the gateway asked for a code as well.
        self.assertIsNotNone(driver._challenge)
        self.assertIs(driver._challenge.method, AuthMethod.OTP)
        self.assertEqual(driver._challenge.prompt_code, "driver.auth.otp_required")
        self.assertEqual(self.sent, [])

        await driver.submit_auth(ChallengeResponse(driver._challenge.id, {"otp": "123456"}))
        combined = base64.b64encode(b"s3cret").decode() + ":" + base64.b64encode(b"123456").decode()
        self.assertIn(f"SCRV1:{combined}", self.sent[-1])
        # A one-time code is spent on use; the next prompt asks for a new one.
        self.assertIsNone(driver._response)

    async def test_a_concatenated_static_challenge_appends_the_code(self):
        for flag in ("2", "3"):
            with self.subTest(flag=flag):
                driver = self.driver()
                driver._username, driver._password = "ana", "s3cret"
                await driver._on_password(
                    f"Need 'Auth' username/password SC:{flag},Enter your token"
                )
                await driver.submit_auth(
                    ChallengeResponse(driver._challenge.id, {"otp": "123456"})
                )
                self.assertIn('"s3cret123456"', self.sent[-1])
                self.assertNotIn("SCRV1", self.sent[-1])

    async def test_a_gateway_challenge_replaces_the_password_entirely(self):
        driver = self.driver()
        driver._username, driver._password = "ana", "s3cret"
        encoded = base64.b64encode(b"ana").decode()
        state = await self.reject(
            driver, f"Verification Failed: 'Auth' ['CRV1:R,E:state-1:{encoded}:Enter code']"
        )
        self.assertIs(state, None)
        self.assertIsNotNone(driver._challenge)
        self.assertIs(driver._challenge.method, AuthMethod.OTP)

        await driver._on_password("Need 'Auth' username/password")
        await driver.submit_auth(ChallengeResponse(driver._challenge.id, {"otp": "999111"}))
        self.assertIn("CRV1::state-1::999111", self.sent[-1])
        self.assertIn('"ana"', self.sent[-2])

    async def test_gateway_username_cannot_inject_management_lines(self):
        driver = self.driver()
        encoded = base64.b64encode(b"operator\nSECURITY_TEST_SENTINEL\n").decode()
        await self.reject(
            driver, f"Verification Failed: 'Auth' ['CRV1:R:state-1:{encoded}:Code']"
        )
        await driver._on_password("Need 'Auth' username/password")
        with self.assertRaises(ValueError):
            await driver.submit_auth(
                ChallengeResponse(driver._challenge.id, {"otp": "123456"})
            )
        self.assertEqual(self.sent, [])

    async def test_a_rejected_password_is_not_resent_by_the_retry_prompt(self):
        # With auth-retry interact OpenVPN reports the rejection and asks again in
        # the next line, before any observation runs. Answering that prompt with
        # the stored password walks an account towards a lockout.
        driver = self.driver()
        driver._username, driver._password = "ana", "s3cret"
        await driver._management._handle(">PASSWORD:Verification Failed: 'Auth'")
        await driver._management._handle(">PASSWORD:Need 'Auth' username/password")
        self.assertEqual(self.sent, [])
        state = await driver._observe()
        self.assertIs(state.state, TunnelState.FAILED)
        self.assertIs(state.error_code, ErrorCode.CREDENTIALS_REJECTED)

    async def test_a_gateway_challenge_is_asked_before_the_retry_prompt_is_answered(self):
        driver = self.driver()
        driver._username, driver._password = "ana", "s3cret"
        encoded = base64.b64encode(b"ana").decode()
        await driver._management._handle(
            f">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:state-1:{encoded}:Enter code']"
        )
        await driver._management._handle(">PASSWORD:Need 'Auth' username/password")
        # The password is not sent again, which would only trigger a new push.
        self.assertEqual(self.sent, [])
        self.assertIs(driver._challenge.method, AuthMethod.OTP)
        await driver.submit_auth(ChallengeResponse(driver._challenge.id, {"otp": "999111"}))
        self.assertIn("CRV1::state-1::999111", self.sent[-1])

    async def test_a_plain_rejection_is_a_failure_rather_than_a_retry_loop(self):
        driver = self.driver()
        state = await self.reject(driver, "Verification Failed: 'Auth'")
        self.assertIsNotNone(state)
        self.assertIs(state.state, TunnelState.FAILED)

    async def test_an_encrypted_private_key_asks_for_its_passphrase(self):
        driver = self.driver()
        await driver._on_password("Need 'Private Key' password")
        self.assertIs(driver._challenge.method, AuthMethod.CERTIFICATE)
        await driver.submit_auth(
            ChallengeResponse(driver._challenge.id, {"passphrase": "opensesame"})
        )
        # One command only: a private key has no user name.
        self.assertEqual(len(self.sent), 1)
        self.assertIn('"opensesame"', self.sent[0])

    async def test_a_missing_field_is_not_a_credential_rejection(self):
        driver = self.driver()
        await driver._on_password("Need 'Auth' username/password")
        with self.assertRaises(InvalidResponse):
            await driver.submit_auth(ChallengeResponse(driver._challenge.id, {"username": "ana"}))
        self.assertEqual(self.sent, [])

    async def test_an_answer_for_another_challenge_is_refused(self):
        driver = self.driver()
        await driver._on_password("Need 'Auth' username/password")
        with self.assertRaises(ValueError):
            await driver.submit_auth(
                ChallengeResponse("z" * 22, {"username": "ana", "password": "x"})
            )

    async def reject(self, driver: OpenvpnPlugin, notice: str):
        await driver._management._handle(f">PASSWORD:{notice}")
        return driver._on_rejection(driver._management.auth_failure or "")


class ProtocolParsingTest(unittest.TestCase):
    def test_a_realm_without_a_challenge_is_read(self):
        request = parse_password_request("Need 'Auth' username/password")
        self.assertEqual(request.realm, "Auth")
        self.assertTrue(request.needs_username)
        self.assertIsNone(request.static_challenge)

    def test_a_challenge_with_no_prompt_still_asks_something(self):
        request = parse_password_request("Need 'Auth' username/password SC:0,")
        self.assertTrue(request.static_challenge)
        self.assertFalse(request.echo)

    def test_the_static_challenge_flag_is_a_bitmask(self):
        expected = {"0": (False, False), "1": (True, False), "2": (False, True), "3": (True, True)}
        for flag, (echo, concat) in expected.items():
            with self.subTest(flag=flag):
                request = parse_password_request(
                    f"Need 'Auth' username/password SC:{flag},Enter your token"
                )
                self.assertEqual(request.static_challenge, "Enter your token")
                self.assertEqual((request.echo, request.concat), (echo, concat))

    def test_an_undocumented_static_challenge_flag_keeps_the_encoded_format(self):
        request = parse_password_request("Need 'Auth' username/password SC:7,Code")
        self.assertEqual((request.echo, request.concat), (False, False))

    def test_a_notice_that_is_not_a_request_is_not_one(self):
        self.assertIsNone(parse_password_request("Verification Failed: 'Auth'"))

    def test_an_unreadable_challenge_is_not_invented(self):
        for notice in (
            "Verification Failed: 'Auth'",
            "Verification Failed: 'Auth' ['CRV1:R,E:state']",
            "Verification Failed: 'Auth' ['CRV1:R,E:state:!!!notbase64!!!:Code']",
        ):
            with self.subTest(notice=notice):
                self.assertIsNone(parse_dynamic_challenge(notice))


class DriverTest(unittest.TestCase):
    def test_the_declared_methods_are_the_ones_it_can_answer(self):
        self.assertEqual(
            OpenvpnPlugin.auth_methods,
            (AuthMethod.PASSWORD, AuthMethod.CERTIFICATE, AuthMethod.OTP),
        )

    def test_a_profile_name_may_not_traverse_the_mount(self):
        for name in ("../escape.ovpn", "sub/dir.ovpn", ".hidden"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                OpenvpnPlugin.validate(config(options={"profile": name}))

    def test_a_method_the_driver_cannot_perform_is_refused(self):
        with self.assertRaises(ValueError):
            OpenvpnPlugin.validate(config(authentication=AuthMethod.SAML))


if __name__ == "__main__":
    unittest.main()
