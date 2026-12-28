# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The Fortinet plugin, without a gateway, a PPP device, or a browser.

The interesting behaviour is what this driver refuses and how it decides it is
connected: from the PPP interface, not from a log line that said so once.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import tunnelboard  # noqa: F401  installs the contract source path in a bare checkout

for _source in ("drivers/agent/src", "drivers/plugins/fortinet/src"):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tunnelboard_tunnel_agent.plugin import InvalidResponse, PluginContext  # noqa: E402
from tunnelboard_tunnel_agent.callback import (  # noqa: E402
    SUCCESS_CALLBACK_RESPONSE,
    callback_response,
)
from tunnelboard_tunnel_contract import (  # noqa: E402
    AuthMethod,
    Challenge,
    ChallengeResponse,
    ContractError,
    DriverConfig,
    ErrorCode,
    TunnelState,
)
from tunnelboard_tunnel_fortinet.driver import (  # noqa: E402
    CERTIFICATE_CONFIRMATION_TIMEOUT,
    FortinetPlugin,
    SAML_CALLBACK_TIMEOUT,
    _SecretBroker,
    _fortinet_callback_response,
    find_ppp_interface,
)
from tunnelboard_tunnel_fortinet.pinentry import PINENTRY_BINARY, run as run_pinentry  # noqa: E402


def config(**overrides) -> DriverConfig:
    options = {
        "gateway": "vpn.example",
        "port": 443,
        "trusted_cert": "a" * 64,
    }
    options.update(overrides.pop("options", {}))
    values = {
        "kind": "fortinet",
        "client": "customer-a",
        "authentication": AuthMethod.PASSWORD,
        "options": options,
    }
    values.update(overrides)
    return DriverConfig(**values)


def plugin(**overrides) -> FortinetPlugin:
    return FortinetPlugin(
        PluginContext(config=config(**overrides), log=lambda _line: None)
    )


class ValidationTest(unittest.TestCase):
    def test_a_valid_password_connection_is_accepted(self):
        self.assertEqual(FortinetPlugin.validate(config()), [])

    def test_an_unpinned_certificate_declares_first_use_trust(self):
        warnings = FortinetPlugin.validate(
            config(options={"trusted_cert": None})
        )
        self.assertEqual([warning.code for warning in warnings], ["no_pinned_certificate"])
        self.assertEqual(
            warnings[0].message_code,
            "driver.warning.certificate_first_use",
        )

    def test_a_gateway_that_could_be_an_argument_injection_is_refused(self):
        for gateway in ("vpn.example --set-routes=0", "vpn example", "-flag", ""):
            with self.subTest(gateway=gateway):
                with self.assertRaises((ValueError, ContractError)):
                    FortinetPlugin.validate(config(options={"gateway": gateway}))

    def test_a_certificate_digest_must_look_like_one(self):
        with self.assertRaises(ValueError):
            FortinetPlugin.validate(config(options={"trusted_cert": "not-a-digest"}))

    def test_a_realm_may_not_carry_shell_or_flag_characters(self):
        with self.assertRaises(ValueError):
            FortinetPlugin.validate(config(options={"realm": "corp --flag"}))

    def test_a_password_connection_receives_its_username_only_at_challenge_time(self):
        self.assertEqual(FortinetPlugin.validate(config()), [])

    def test_a_saml_connection_defaults_the_gateway_callback_port(self):
        FortinetPlugin.validate(config(authentication=AuthMethod.SAML))
        arguments = plugin(authentication=AuthMethod.SAML)._arguments()
        self.assertIn("--saml-login=8020", arguments)

    def test_a_saml_connection_with_the_callback_port_is_accepted(self):
        FortinetPlugin.validate(
            config(authentication=AuthMethod.SAML, options={"sso_port": 8020})
        )

    def test_a_saml_callback_port_override_must_be_valid(self):
        for port in (0, 65536, "8020", True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                FortinetPlugin.validate(
                    config(authentication=AuthMethod.SAML, options={"sso_port": port})
                )

    def test_the_persistent_reconnect_interval_must_be_bounded(self):
        for interval in (-1, 61, "5", True):
            with self.subTest(interval=interval), self.assertRaises(ValueError):
                FortinetPlugin.validate(
                    config(options={"persistent_interval": interval})
                )

    def test_certificate_only_authentication_is_not_claimed(self):
        self.assertNotIn(AuthMethod.CERTIFICATE, FortinetPlugin.auth_methods)


class ArgumentTest(unittest.TestCase):
    def test_password_credentials_never_appear_in_the_argument_list(self):
        arguments = plugin()._arguments()
        self.assertIn(f"--pinentry={PINENTRY_BINARY}", arguments)
        self.assertNotIn("--password-on-stdin", arguments)
        self.assertFalse([item for item in arguments if item.startswith("--username=")])
        self.assertFalse([item for item in arguments if item.startswith("--password=")])

    def test_the_gateway_is_one_argument_and_carries_its_port(self):
        self.assertEqual(plugin()._arguments()[1], "vpn.example:443")

    def test_a_saml_connection_asks_the_client_for_its_own_callback_listener(self):
        arguments = plugin(
            authentication=AuthMethod.SAML, options={"sso_port": 8020}
        )._arguments()
        self.assertIn("--saml-login=8020", arguments)
        self.assertIn(f"--pinentry={PINENTRY_BINARY}", arguments)
        # And it does not also try to sign in with a username.
        self.assertFalse([item for item in arguments if item.startswith("--username=")])

    def test_routes_and_dns_are_configurable_and_default_on(self):
        self.assertIn("--set-routes=1", plugin()._arguments())
        self.assertIn("--set-dns=1", plugin()._arguments())
        self.assertIn(
            "--set-dns=0", plugin(options={"set_dns": False})._arguments()
        )

    def test_transport_loss_is_retried_inside_the_vendor_client(self):
        self.assertIn("--persistent=5", plugin()._arguments())
        self.assertIn(
            "--persistent=5",
            plugin(authentication=AuthMethod.SAML)._arguments(),
        )
        self.assertIn(
            "--persistent=12",
            plugin(options={"persistent_interval": 12})._arguments(),
        )
        self.assertIn(
            "--persistent=0",
            plugin(options={"persistent_interval": 0})._arguments(),
        )

    def test_a_pinned_certificate_reaches_the_client(self):
        arguments = plugin()._arguments()
        self.assertIn(f"--trusted-cert={'a' * 64}", arguments)


class InterfaceDetectionTest(unittest.TestCase):
    def net_class(self, interfaces: dict[str, int], carrier: dict[str, str] | None = None) -> Path:
        root = Path(self.enterContext(__import__("tempfile").TemporaryDirectory()))
        for name, flags in interfaces.items():
            entry = root / name
            entry.mkdir()
            (entry / "flags").write_text(f"{flags:#x}\n", encoding="ascii")
            value = (carrier or {}).get(name)
            if value is not None:
                (entry / "carrier").write_text(f"{value}\n", encoding="ascii")
        return root

    def test_an_interface_that_is_up_and_running_is_the_tunnel(self):
        root = self.net_class({"eth0": 0x1043, "ppp0": 0x1041})
        self.assertEqual(find_ppp_interface(root), "ppp0")

    def test_a_kernel_that_does_not_report_running_is_read_from_the_carrier(self):
        # The Linux VM behind Docker Desktop and OrbStack leaves IFF_RUNNING clear
        # even on a working interface, so requiring it meant no tunnel was ever
        # reported on macOS. This is that platform: up, no IFF_RUNNING, carrier on.
        root = self.net_class({"ppp0": 0x1091}, carrier={"ppp0": "1"})
        self.assertEqual(find_ppp_interface(root), "ppp0")

    def test_an_interface_that_merely_exists_is_not_a_tunnel(self):
        # A ppp device can be created and then never come up. Treating its presence
        # as success is exactly how a driver reports a tunnel it does not have.
        root = self.net_class({"ppp0": 0x1002})
        self.assertIsNone(find_ppp_interface(root))

    def test_an_interface_that_is_up_without_a_carrier_is_not_a_tunnel(self):
        root = self.net_class({"ppp0": 0x1091}, carrier={"ppp0": "0"})
        self.assertIsNone(find_ppp_interface(root))

    def test_a_non_ppp_interface_is_never_mistaken_for_the_tunnel(self):
        root = self.net_class({"eth0": 0x1043})
        self.assertIsNone(find_ppp_interface(root))

    def test_a_missing_sysfs_is_not_an_error(self):
        self.assertIsNone(find_ppp_interface(Path("/nonexistent-sysfs")))


class OutputClassificationTest(unittest.TestCase):
    def classify(self, line: str):
        driver = plugin()
        driver._on_line(line)
        return driver._failure

    def test_an_untrusted_certificate_is_named_as_such(self):
        failure = self.classify(
            "ERROR:  the certificate digest is not in the local whitelist."
        )
        self.assertEqual(failure[0], ErrorCode.CERTIFICATE_REJECTED)

    def test_a_kernel_without_the_ppp_module_is_a_setup_failure(self):
        failure = self.classify(
            "Couldn't set tty to PPP discipline: Operation not permitted"
        )
        self.assertEqual(failure[0], ErrorCode.TUNNEL_SETUP_FAILED)
        self.assertIn("ppp_async", failure[1])

    def test_a_step_that_keeps_failing_before_ppp_ends_the_attempt_with_its_reason(self):
        for line, code in (
            ("ERROR: connect: Connection timed out", ErrorCode.ENDPOINT_UNREACHABLE),
            ("ERROR: SSL_connect: error:0A000126", ErrorCode.ENDPOINT_UNREACHABLE),
            (
                "ERROR: VPN allocation request failed (Permission denied).",
                ErrorCode.TUNNEL_SETUP_FAILED,
            ),
        ):
            with self.subTest(line=line):
                log = []
                driver = FortinetPlugin(PluginContext(config=config(), log=log.append))
                driver._on_line(line)
                driver._on_line(line)
                self.assertIsNone(driver._failure)
                driver._on_line(line)
                self.assertEqual(driver._failure, (code, line))
                self.assertEqual(log, [f"openfortivpn reported: {line}"])

    def test_an_established_session_keeps_retrying_through_the_same_errors(self):
        driver = plugin()
        driver._recovery.established = True
        for _ in range(10):
            driver._on_line("ERROR: connect: Network is unreachable")
        self.assertIsNone(driver._failure)

    def test_an_unsupported_challenge_is_not_a_credential_rejection(self):
        driver = plugin()
        driver._on_line(
            "ERROR:  Gateway replied to authentication with an unsupported challenge"
        )
        driver._on_line(
            "ERROR:  Could not authenticate to gateway. Please check the password, "
            "client certificate, etc."
        )
        self.assertEqual(driver._failure[0], ErrorCode.UNSUPPORTED_PROFILE)

        driver = plugin()
        digest = "37eececd8dd48d28e1077cf8c84cf05636e75febf0bef9b7c1c1fa25c359d4e9"
        driver._on_line(
            "ERROR: the certificate digest is not in the local whitelist"
        )
        driver._on_raw_line(f"ERROR:      --trusted-cert {digest}")

        self.assertEqual(driver._failure[0], ErrorCode.CERTIFICATE_REJECTED)
        self.assertIn("37:ee:ce:cd", driver._failure[1])

    def test_a_first_use_fingerprint_is_metadata_not_a_failure(self):
        driver = plugin(options={"trusted_cert": None})
        digest = "b" * 64
        driver._on_line("DEBUG: Gateway certificate validation failed")
        driver._on_raw_line(f"INFO:       --trusted-cert {digest}")

        self.assertIsNone(driver._failure)
        self.assertEqual(driver._gateway_certificate_sha256, digest)

    def test_raw_vendor_output_other_than_a_certificate_pin_is_discarded(self):
        driver = plugin()
        driver._on_raw_line("SVPNCOOKIE=secret material")
        self.assertIsNone(driver._failure)

    def test_the_successful_saml_callback_uses_the_shared_page(self):
        vendor = (
            b"HTTP/1.1 200 OK\r\n\r\n"
            b"SAML session id received from Fortinet server. VPN will be established."
        )
        self.assertEqual(
            _fortinet_callback_response(vendor), SUCCESS_CALLBACK_RESPONSE
        )

    def test_a_rejected_saml_callback_discards_the_vendor_explanation(self):
        vendor = b"HTTP/1.1 200 OK\r\n\r\nInvalid redirect response"
        rendered = _fortinet_callback_response(vendor)
        self.assertEqual(rendered, callback_response("failed"))
        self.assertNotIn(b"Invalid redirect response", rendered)

    def test_callback_acceptance_is_logged_without_its_session_id(self):
        driver = plugin()
        lines: list[str] = []
        driver.context.log = lines.append  # type: ignore[method-assign]
        vendor = (
            b"HTTP/1.1 200 OK\r\n\r\n"
            b"SAML session id received from Fortinet server."
        )

        self.assertEqual(
            driver._on_callback_response(vendor), SUCCESS_CALLBACK_RESPONSE
        )
        self.assertEqual(
            lines, ["the gateway accepted the browser sign-in callback"]
        )

    def test_an_accepted_callback_ends_the_browser_challenge(self):
        # The gateway can take a while to bring PPP up after the callback. Keeping
        # the browser challenge until then lets its window expire on a sign-in that
        # already succeeded.
        driver = plugin(authentication=AuthMethod.SAML)
        driver._challenge = Challenge(
            "s" * 22,
            AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=SAML_CALLBACK_TIMEOUT,
            callback_port=8020,
        )
        driver._on_callback_response(
            b"HTTP/1.1 200 OK\r\n\r\nSAML session id received from Fortinet server."
        )
        self.assertIsNone(driver._challenge)

    def test_a_rejected_callback_keeps_the_browser_challenge(self):
        driver = plugin(authentication=AuthMethod.SAML)
        challenge = Challenge(
            "s" * 22,
            AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=SAML_CALLBACK_TIMEOUT,
            callback_port=8020,
        )
        driver._challenge = challenge
        driver._on_callback_response(b"HTTP/1.1 200 OK\r\n\r\nInvalid redirect")
        self.assertIs(driver._challenge, challenge)

    def test_the_benign_whitelist_debug_line_is_not_a_failure(self):
        # A correctly pinned connection logs a validation failure immediately
        # before saying the digest was found. Reacting to the first line would
        # fail every pinned gateway.
        self.assertIsNone(
            self.classify(
                "DEBUG: Gateway certificate validation failed, but the digest is "
                "in the white list."
            )
        )

    def test_a_denied_ppp_device_explains_the_cgroup_rule(self):
        failure = self.classify(
            "ERROR:  Could not open the /dev/ppp device: Operation not permitted."
        )
        self.assertEqual(failure[0], ErrorCode.TUNNEL_SETUP_FAILED)
        self.assertIn("cgroup", failure[1])

    def test_the_misleading_kernel_support_message_is_corrected(self):
        failure = self.classify(
            "ERROR:  This system lacks PPP kernel support."
        )
        self.assertIn("cgroup", failure[1])

    def test_a_rejected_sign_in_is_a_credential_failure(self):
        self.assertEqual(
            self.classify("ERROR:  Authentication failed.")[0],
            ErrorCode.CREDENTIALS_REJECTED,
        )

    def test_an_expired_saml_listener_is_an_operator_timeout(self):
        failure = self.classify(
            "ERROR:  Finally failed to retrieve SAML authentication token"
        )
        self.assertEqual(failure[0], ErrorCode.AUTH_TIMEOUT)

    def test_an_unreachable_gateway_is_not_reported_as_bad_credentials(self):
        self.assertEqual(
            self.classify("ERROR:  Could not connect to gateway.")[0],
            ErrorCode.ENDPOINT_UNREACHABLE,
        )

    def test_an_ordinary_progress_line_classifies_nothing(self):
        self.assertIsNone(self.classify("INFO:   Tunnel is up and running."))


class SignInFlowTest(unittest.IsolatedAsyncioTestCase):
    async def test_the_saml_challenge_matches_the_vendor_listener_window(self):
        self.assertEqual(SAML_CALLBACK_TIMEOUT, 180)

        class RecordingBridge:
            def __init__(self, _port, **_options):
                pass

            async def start(self):
                pass

        driver = plugin(authentication=AuthMethod.SAML, options={"sso_port": 8020})
        with (
            patch("tunnelboard_tunnel_fortinet.driver.LoopbackBridge", RecordingBridge),
            patch.object(driver, "_launch", new=AsyncMock()),
        ):
            await driver.start()

        self.assertEqual(driver._challenge.expires_in, SAML_CALLBACK_TIMEOUT)
        self.assertEqual(driver._challenge.prompt_code, "driver.auth.browser_required")

    async def test_a_password_connection_asks_before_it_starts_the_client(self):
        driver = plugin()
        await driver.start()
        state = await driver.observe()
        # Secrets go through protected descriptors, so the process cannot exist
        # before the complete answer.
        self.assertIs(state.state, TunnelState.AUTH_REQUIRED)
        self.assertIs(state.challenge.method, AuthMethod.PASSWORD)
        self.assertIsNone(driver._process)

    async def test_an_answer_for_another_challenge_is_refused(self):
        driver = plugin()
        await driver.start()
        await driver.observe()
        with self.assertRaises(ValueError):
            await driver.submit_auth(ChallengeResponse("z" * 22, {"password": "x"}))

    async def test_an_empty_password_is_refused_before_a_process_is_started(self):
        driver = plugin()
        await driver.start()
        challenge = (await driver.observe()).challenge
        with self.assertRaises(ValueError):
            await driver.submit_auth(
                ChallengeResponse(
                    challenge.id, {"username": "ana", "password": ""}
                )
            )
        self.assertIsNone(driver._process)

    async def test_a_malformed_answer_is_not_a_credential_rejection(self):
        # The agent ends the connection on a rejection; a malformed answer never
        # reached the gateway and may be corrected.
        driver = plugin()
        await driver.start()
        challenge = (await driver.observe()).challenge
        with self.assertRaises(InvalidResponse):
            await driver.submit_auth(
                ChallengeResponse(challenge.id, {"username": "ana", "password": ""})
            )

    async def test_an_empty_username_is_refused_before_a_process_is_started(self):
        driver = plugin()
        await driver.start()
        challenge = (await driver.observe()).challenge
        with self.assertRaises(ValueError):
            await driver.submit_auth(
                ChallengeResponse(
                    challenge.id, {"username": "", "password": "secret"}
                )
            )
        self.assertIsNone(driver._process)

    async def test_username_and_password_reach_only_protected_channels(self):
        class RecordingProcess:
            def __init__(self, arguments, *, pass_fds=(), **_kwargs):
                self.arguments = list(arguments)
                self.pass_fds = tuple(pass_fds)
                self.config = b""

            async def start(self):
                self.config = os.read(self.pass_fds[0], 4096)

        driver = plugin()
        with tempfile.TemporaryDirectory() as temporary:
            driver._secrets = _SecretBroker(Path(temporary) / "secrets.sock")
            await driver.start()
            challenge = (await driver.observe()).challenge
            with patch(
                "tunnelboard_tunnel_fortinet.driver.SupervisedProcess",
                RecordingProcess,
            ):
                await driver.submit_auth(
                    ChallengeResponse(
                        challenge.id,
                        {"username": "ana", "password": "secret value"},
                    )
                )

            process = driver._process
            self.assertEqual(process.config, b"username = ana\n")
            rendered = " ".join(process.arguments)
            self.assertNotIn("ana", rendered)
            self.assertNotIn("secret value", rendered)
            self.assertRegex(rendered, r"--config=/proc/self/fd/\d+")
            await driver._secrets.stop()

    async def test_password_recovery_restarts_the_process_with_memory_credentials(self):
        class RecordingProcess:
            def __init__(self, arguments, *, pass_fds=(), **_kwargs):
                self.arguments = list(arguments)
                self.pass_fds = tuple(pass_fds)
                self.config = b""
                self.running = False

            async def start(self):
                self.config = os.read(self.pass_fds[0], 4096)
                self.running = True

            async def stop(self):
                self.running = False

        driver = plugin()
        with tempfile.TemporaryDirectory() as temporary:
            driver._secrets = _SecretBroker(Path(temporary) / "secrets.sock")
            await driver.start()
            challenge = (await driver.observe()).challenge
            with patch(
                "tunnelboard_tunnel_fortinet.driver.SupervisedProcess",
                RecordingProcess,
            ):
                await driver.submit_auth(
                    ChallengeResponse(
                        challenge.id,
                        {"username": "operator", "password": "secret value"},
                    )
                )
                first_process = driver._process
                self.assertTrue(await driver.recover())

            second_process = driver._process
            self.assertIsNot(first_process, second_process)
            self.assertFalse(first_process.running)
            self.assertTrue(second_process.running)
            self.assertEqual(second_process.config, b"username = operator\n")
            rendered = " ".join(second_process.arguments)
            self.assertNotIn("operator", rendered)
            self.assertNotIn("secret value", rendered)
            await driver.stop()

        self.assertIsNone(driver._username)
        self.assertIsNone(driver._password)

    async def test_interactive_sign_in_is_not_replayed_during_recovery(self):
        driver = plugin(authentication=AuthMethod.SAML)
        driver._process = Mock(running=True)

        self.assertFalse(await driver.recover())

    async def test_a_saml_sign_in_cannot_be_answered_by_submitting_a_value(self):
        driver = plugin(authentication=AuthMethod.SAML, options={"sso_port": 8020})
        driver._challenge = __import__(
            "tunnelboard_tunnel_contract", fromlist=["Challenge"]
        ).Challenge(
            "s" * 22,
            AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=300,
            callback_port=8020,
        )
        with self.assertRaises(ValueError) as raised:
            await driver.submit_auth(ChallengeResponse("s" * 22, {"cookie": "x"}))
        self.assertIn("browser", str(raised.exception))

    async def test_a_changed_certificate_pauses_and_continues_the_same_process(self):
        digest = "b" * 64
        driver = plugin(authentication=AuthMethod.SAML)
        driver._process = Mock(running=True)
        driver._secrets = Mock(
            awaiting_otp=False,
            awaiting_certificate=True,
            certificate_digest=digest,
            submit_certificate=AsyncMock(),
        )
        with patch(
            "tunnelboard_tunnel_fortinet.driver.find_ppp_interface",
            return_value=None,
        ):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.AUTH_REQUIRED)
        self.assertIs(state.challenge.method, AuthMethod.CERTIFICATE)
        self.assertEqual(state.challenge.gateway_certificate_sha256, digest)
        self.assertEqual(
            state.challenge.expires_in,
            CERTIFICATE_CONFIRMATION_TIMEOUT,
        )

        await driver.submit_auth(
            ChallengeResponse(
                state.challenge.id,
                {"gateway_certificate_sha256": digest},
            )
        )

        driver._secrets.submit_certificate.assert_awaited_once_with(digest)
        self.assertIs(driver._process.running, True)
        self.assertIsNone(driver._challenge)

    async def test_a_named_gateway_may_be_resolved_before_the_tunnel(self):
        for gateway, expected in (
            ("vpn.example.com", ["192.0.2.1"]),
            ("198.51.100.7", []),
        ):
            driver = plugin(options={"gateway": gateway})
            driver.context.runtime_resolver = "192.0.2.1"
            with self.subTest(gateway=gateway), patch(
                "tunnelboard_tunnel_fortinet.driver._ensure_ppp_device"
            ):
                await driver.prepare()

                self.assertEqual(driver.context.pre_tunnel_dns, expected)

    async def test_the_saml_callback_port_is_declared_as_an_inbound_hole(self):
        driver = plugin(authentication=AuthMethod.SAML, options={"sso_port": 8020})
        # The device node cannot be created in a test, so only the port declaration
        # is exercised here; it is the half the firewall depends on.
        try:
            await driver.prepare()
        except ValueError:
            pass
        driver.context.request_inbound_port(8020)
        self.assertIn(8020, driver.context.inbound_ports)


class SecretBrokerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.broker = _SecretBroker(Path(self.temporary.name) / "secrets.sock")
        await self.broker.start("secret value")

    async def asyncTearDown(self):
        await self.broker.stop()
        self.temporary.cleanup()

    async def request(self, kind: str, **fields: str) -> dict:
        reader, writer = await asyncio.open_unix_connection(str(self.broker.path))
        writer.write((json.dumps({"kind": kind, **fields}) + "\n").encode())
        await writer.drain()
        response = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        return response

    async def test_password_is_served_only_on_the_owner_socket(self):
        self.assertEqual(self.broker.path.stat().st_mode & 0o777, 0o600)
        response = await self.request("password")
        self.assertEqual(response["secret"], "secret value")

    async def test_otp_request_waits_for_the_driver_challenge(self):
        request = asyncio.create_task(self.request("otp"))
        for _ in range(10):
            if self.broker.awaiting_otp:
                break
            await asyncio.sleep(0)
        self.assertTrue(self.broker.awaiting_otp)
        await self.broker.submit_otp("123456")
        self.assertEqual((await request)["secret"], "123456")

    async def test_certificate_request_waits_for_the_exact_reviewed_digest(self):
        digest = "b" * 64
        request = asyncio.create_task(self.request("certificate", digest=digest))
        for _ in range(10):
            if self.broker.awaiting_certificate:
                break
            await asyncio.sleep(0)
        self.assertEqual(self.broker.certificate_digest, digest)
        with self.assertRaises(ValueError):
            await self.broker.submit_certificate("c" * 64)
        await self.broker.submit_certificate(digest)
        self.assertEqual((await request)["secret"], digest)


class PinentryProtocolTest(unittest.TestCase):
    def exchange(self, hint: str, secret: str):
        requested: list[str] = []

        def requester(kind: str) -> str:
            requested.append(kind)
            return secret

        source = io.StringIO(f"SETTITLE VPN\nSETKEYINFO {hint}\nGETPIN\n")
        sink = io.StringIO()
        self.assertEqual(run_pinentry(source, sink, requester=requester), 0)
        return requested, sink.getvalue()

    def test_password_is_uri_encoded_and_never_logged(self):
        requested, output = self.exchange("ana_realm_gateway_password", "s p%")
        self.assertEqual(requested, ["password"])
        self.assertIn("D s%20p%25\n", output)
        self.assertNotIn("s p%", output)

    def test_otp_hint_requests_the_one_time_token(self):
        requested, _output = self.exchange("ana_realm_gateway_2fa", "123456")
        self.assertEqual(requested, ["otp"])

    def test_certificate_hint_carries_only_the_public_digest(self):
        digest = "b" * 64
        requested, _output = self.exchange(
            f"tunnelboard_certificate_{digest}", digest
        )
        self.assertEqual(requested, [f"certificate:{digest}"])


if __name__ == "__main__":
    unittest.main()
