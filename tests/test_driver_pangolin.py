# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The Pangolin plugin, without a server, browser, or WireGuard interface."""

from __future__ import annotations

import asyncio
import ipaddress
import struct
import sys
import tempfile
import unittest
import ssl
import urllib.error
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import tunnelboard  # noqa: F401  installs the contract source path in a bare checkout

for _source in ("drivers/agent/src", "drivers/plugins/pangolin/src"):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tunnelboard_tunnel_agent.offered_routes import (  # noqa: E402
    InterfaceAddresses,
    classify_routes,
    read_interface_routes,
)
from tunnelboard_tunnel_agent.plugin import PluginContext, VendorState  # noqa: E402
from tunnelboard_tunnel_contract import (  # noqa: E402
    AuthMethod,
    DriverConfig,
    Endpoint,
    ErrorCode,
    TunnelState,
)
from tunnelboard_tunnel_pangolin.driver import (  # noqa: E402
    LOGIN_TIMEOUT,
    MAX_MALFORMED_STATUS_READS,
    PEER_RESOLVE_TTL,
    PangolinPlugin,
    CertificateRejected,
    ServerUnavailable,
    SessionRejected,
    _active_account_matches_endpoint,
    _cli_environment,
    _exit_node_host,
    _load_active_account,
    _resolve_udp_endpoint,
)


def config(**overrides) -> DriverConfig:
    values = {
        "kind": "pangolin",
        "client": "customer-a",
        "authentication": AuthMethod.DEVICE,
        "endpoints": (Endpoint("203.0.113.10", 443),),
        "options": {"endpoint": "https://pangolin.example"},
    }
    values.update(overrides)
    return DriverConfig(**values)


def plugin(**overrides) -> PangolinPlugin:
    return PangolinPlugin(
        PluginContext(config=config(**overrides), log=lambda _line: None)
    )


class ValidationTest(unittest.TestCase):
    def test_an_https_origin_is_accepted(self):
        self.assertEqual(PangolinPlugin.validate(config()), ())

    def test_credentials_paths_and_non_https_endpoints_are_refused(self):
        for endpoint in (
            "http://pangolin.example",
            "https://user:secret@pangolin.example",
            "https://pangolin.example/auth/login/device",
            "https://pangolin.example?code=public",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                PangolinPlugin.validate(config(options={"endpoint": endpoint}))

    def test_only_device_authorization_is_declared(self):
        self.assertEqual(PangolinPlugin.auth_methods, (AuthMethod.DEVICE,))
        with self.assertRaises(ValueError):
            PangolinPlugin.validate(config(authentication=AuthMethod.PASSWORD))


class LoginTest(unittest.TestCase):
    def test_the_public_user_code_becomes_a_three_minute_browser_challenge(self):
        driver = plugin()
        driver._on_raw_line("First copy your one-time code: ABCD-EFGH")

        challenge = driver._challenge
        self.assertIsNotNone(challenge)
        self.assertIs(challenge.method, AuthMethod.DEVICE)
        self.assertEqual(challenge.prompt_code, "driver.auth.device_required")
        self.assertEqual(challenge.expires_in, LOGIN_TIMEOUT)
        self.assertEqual(
            challenge.sign_in_url,
            "https://pangolin.example/auth/login/device?code=ABCD-EFGH",
        )

    def test_the_tunnel_is_always_attached_and_never_receives_a_secret_argument(self):
        source = Path(
            "drivers/plugins/pangolin/src/tunnelboard_tunnel_pangolin/driver.py"
        ).read_text(encoding="utf-8")
        self.assertIn('"--attach"', source)
        self.assertNotIn('"--secret"', source)
        self.assertNotIn('"--id"', source)

    def test_the_agent_owns_dns_without_widening_the_read_only_root(self):
        source = Path(
            "drivers/plugins/pangolin/src/tunnelboard_tunnel_pangolin/driver.py"
        ).read_text(encoding="utf-8")
        self.assertIn('"--override-dns=false"', source)
        self.assertIn('f"--netstack-dns={self.context.runtime_resolver}"', source)

    def test_the_cli_receives_only_a_reviewed_environment(self):
        stray = {
            "PATH": "/usr/sbin:/usr/bin",
            "TZ": "UTC",
            "HTTP_ADDR": "0.0.0.0:9452",
            "INTERFACE": "eth0",
            "DISABLE_HOLEPUNCH": "true",
            "SKIP_TLS_VERIFY": "true",
            "SUDO_USER": "placeholder",
            "PANGOLIN_CLIENT_SECRET": "secret-placeholder",
            "PANGOLIN_CLI_UP_OVERRIDE_DNS": "true",
        }
        with patch.dict("os.environ", stray, clear=True):
            environment = _cli_environment()

        self.assertEqual(
            environment,
            {
                "PATH": "/usr/sbin:/usr/bin",
                "TZ": "UTC",
                "HOME": "/tunnelboard/state",
                "NO_COLOR": "1",
                "PANGOLIN_CLI_DISABLE_UPDATE_CHECK": "true",
                "PANGOLIN_CLI_DISABLE_COMPANION_MODE": "true",
            },
        )

    def test_the_tunnel_keeps_the_cli_holepunch_default_enabled(self):
        source = Path(
            "drivers/plugins/pangolin/src/tunnelboard_tunnel_pangolin/driver.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn('"--holepunch=false"', source)

    def test_only_plain_exit_node_hosts_are_accepted(self):
        self.assertEqual(_exit_node_host("relay.example"), "relay.example")
        self.assertEqual(_exit_node_host("[2001:db8::20]"), "2001:db8::20")
        for value in (
            "https://relay.example",
            "user@relay.example",
            "relay.example/path",
            "relay.example?token=public",
        ):
            with self.subTest(value=value):
                self.assertIsNone(_exit_node_host(value))


class BootstrapTest(unittest.IsolatedAsyncioTestCase):
    async def test_prepare_requests_only_the_runtime_resolver(self):
        for resolver in ("127.0.0.11", "192.0.2.1"):
            driver = plugin()
            driver.context.runtime_resolver = resolver
            with self.subTest(resolver=resolver), tempfile.TemporaryDirectory() as directory, patch(
                "tunnelboard_tunnel_pangolin.driver.HOME", Path(directory) / "pangolin-home"
            ):
                await driver.prepare()

                self.assertEqual(driver.context.pre_tunnel_dns, [resolver])

    async def test_viper_lowercase_account_keys_are_normalized(self):
        with tempfile.TemporaryDirectory() as directory:
            account_store = Path(directory) / "accounts.json"
            account_store.write_text(
                """{
                    "activeuserid": "user-placeholder",
                    "accounts": {
                        "user-placeholder": {
                            "host": "https://pangolin.example/",
                            "sessiontoken": "session-placeholder",
                            "orgid": "organization-placeholder",
                            "olmcredentials": {
                                "id": "device-placeholder",
                                "secret": "secret-placeholder"
                            }
                        }
                    }
                }""",
                encoding="utf-8",
            )
            with patch(
                "tunnelboard_tunnel_pangolin.driver.ACCOUNTS_PATH", account_store
            ):
                account = _load_active_account()

        self.assertEqual(account["sessionToken"], "session-placeholder")
        self.assertEqual(account["host"], "https://pangolin.example/")
        self.assertEqual(account["orgId"], "organization-placeholder")
        self.assertEqual(account["olmCredentials"]["id"], "device-placeholder")
        self.assertEqual(
            account["olmCredentials"]["secret"], "secret-placeholder"
        )

    async def test_only_an_account_for_the_configured_origin_is_reused(self):
        account = {
            "host": "https://pangolin.example/",
            "sessionToken": "session-placeholder",
            "orgId": "organization-placeholder",
            "olmCredentials": {
                "id": "device-placeholder",
                "secret": "secret-placeholder",
            },
        }
        with patch(
            "tunnelboard_tunnel_pangolin.driver._load_active_account",
            return_value=account,
        ):
            self.assertTrue(_active_account_matches_endpoint(config()))
            self.assertFalse(
                _active_account_matches_endpoint(
                    config(options={"endpoint": "https://other.example"})
                )
            )

    async def test_a_stored_account_approves_bootstrap_before_starting_olm(self):
        driver = plugin()
        endpoints = (Endpoint("198.51.100.20", 21820, "udp"),)
        driver._bootstrap_endpoints = AsyncMock(return_value=endpoints)
        driver._start_tunnel = AsyncMock()

        with patch(
            "tunnelboard_tunnel_pangolin.driver._active_account_matches_endpoint",
            return_value=True,
        ):
            await driver.start()

        first = await driver.observe()
        self.assertIs(first.state, TunnelState.CONNECTING)
        self.assertEqual(first.transport_endpoints, endpoints)
        driver._start_tunnel.assert_not_awaited()

        await driver.observe()
        driver._start_tunnel.assert_awaited_once_with()

    async def test_an_unusable_stored_account_falls_back_to_device_login(self):
        driver = plugin()
        driver._bootstrap_endpoints = AsyncMock(
            side_effect=SessionRejected("cached session rejected")
        )
        process = Mock()
        process.start = AsyncMock()

        with (
            patch(
                "tunnelboard_tunnel_pangolin.driver._active_account_matches_endpoint",
                return_value=True,
            ),
            patch(
                "tunnelboard_tunnel_pangolin.driver.SupervisedProcess",
                return_value=process,
            ) as supervised,
        ):
            await driver.start()

        supervised.assert_called_once()
        self.assertEqual(supervised.call_args.args[0][:2], ["pangolin", "login"])
        environment = supervised.call_args.kwargs["env"]
        self.assertEqual(environment["BROWSER"], "/bin/true")
        self.assertEqual(environment["PANGOLIN_CLI_DISABLE_COMPANION_MODE"], "true")
        process.start.assert_awaited_once_with()
        process.close_stdin.assert_called_once_with()

    async def test_authenticated_exit_nodes_are_resolved_before_olm_starts(self):
        driver = plugin()
        driver._login = unittest.mock.Mock(running=False, returncode=0)
        driver._protect_session_files = unittest.mock.Mock()
        endpoints = (Endpoint("198.51.100.20", 21820, "udp"),)
        driver._bootstrap_endpoints = AsyncMock(return_value=endpoints)
        driver._start_tunnel = AsyncMock()

        first = await driver.observe()

        self.assertIs(first.state, TunnelState.CONNECTING)
        self.assertEqual(first.transport_endpoints, endpoints)
        driver._start_tunnel.assert_not_awaited()

        await driver.observe()

        driver._start_tunnel.assert_awaited_once_with()

    async def test_the_token_response_selects_only_bounded_udp_exit_nodes(self):
        driver = plugin()
        account = {
            "sessionToken": "session-placeholder",
            "orgId": "organization-placeholder",
            "olmCredentials": {
                "id": "device-placeholder",
                "secret": "secret-placeholder",
            },
        }
        payload = {
            "success": True,
            "data": {
                "exitNodes": [
                    {"endpoint": "relay.example", "relayPort": 21820},
                    {"endpoint": "https://ignored.example", "relayPort": 21820},
                    {"endpoint": "wrong-port.example", "relayPort": True},
                ]
            },
        }
        resolved = (Endpoint("198.51.100.20", 21820, "udp"),)
        with (
            patch(
                "tunnelboard_tunnel_pangolin.driver._load_active_account",
                return_value=account,
            ),
            patch(
                "tunnelboard_tunnel_pangolin.driver._request_exit_nodes",
                return_value=payload,
            ),
            patch(
                "tunnelboard_tunnel_pangolin.driver._resolve_udp_endpoint",
                new=AsyncMock(return_value=resolved),
            ) as resolver,
        ):
            endpoints = await driver._bootstrap_endpoints()

        self.assertEqual(endpoints, resolved)
        resolver.assert_awaited_once_with("relay.example:21820")

    async def test_olm_never_starts_without_an_approved_bootstrap_endpoint(self):
        driver = plugin()
        account = {
            "sessionToken": "session-placeholder",
            "orgId": "organization-placeholder",
            "olmCredentials": {
                "id": "device-placeholder",
                "secret": "secret-placeholder",
            },
        }
        with (
            patch(
                "tunnelboard_tunnel_pangolin.driver._load_active_account",
                return_value=account,
            ),
            patch(
                "tunnelboard_tunnel_pangolin.driver._request_exit_nodes",
                return_value={"success": True, "data": {"exitNodes": []}},
            ),
        ):
            with self.assertRaisesRegex(ValueError, "no usable bootstrap endpoints"):
                await driver._bootstrap_endpoints()


class StatusSocketTest(unittest.IsolatedAsyncioTestCase):
    """Olm's status socket, served by a real Unix socket with scripted replies."""

    async def asyncSetUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.socket_path = self.directory / "olm.sock"
        self.enterContext(
            patch("tunnelboard_tunnel_pangolin.driver.SOCKET_PATH", self.socket_path)
        )
        self.requests: list[bytes] = []
        self.replies: list[list[bytes]] = []
        self.server = await asyncio.start_unix_server(
            self._serve, str(self.socket_path)
        )

    async def asyncTearDown(self) -> None:
        self.server.close()
        await self.server.wait_closed()

    async def _serve(self, reader, writer) -> None:
        self.requests.append(await reader.readuntil(b"\r\n\r\n"))
        for part in self.replies.pop(0):
            writer.write(part)
            await writer.drain()
            await asyncio.sleep(0.01)
        writer.close()

    async def test_a_reply_split_across_reads_is_read_to_the_end(self):
        self.replies.append([
            b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n",
            b'{"connected": true,',
            b' "registered": true}',
        ])
        status = await plugin()._read_status()
        self.assertEqual(status, {"connected": True, "registered": True})
        # HTTP/1.0 asks the server for a plain body that ends at close.
        self.assertTrue(self.requests[0].startswith(b"GET /status HTTP/1.0\r\n"))

    async def test_a_chunked_reply_is_decoded(self):
        body = b'{"connected": true, "registered": false}'
        self.replies.append([
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"%x\r\n%s\r\n" % (10, body[:10]),
            b"%x\r\n%s\r\n0\r\n\r\n" % (len(body) - 10, body[10:]),
        ])
        status = await plugin()._read_status()
        self.assertEqual(status, {"connected": True, "registered": False})

    async def test_a_few_malformed_replies_are_tolerated_before_failing(self):
        driver = plugin()
        for _ in range(MAX_MALFORMED_STATUS_READS - 1):
            self.replies.append([b"HTTP/1.0 200 OK\r\n\r\n{not json"])
            self.assertIsNone(await driver._read_status())
        # A good reply resets the count.
        self.replies.append([b"HTTP/1.0 200 OK\r\n\r\n{}"])
        self.assertEqual(await driver._read_status(), {})
        for _ in range(MAX_MALFORMED_STATUS_READS - 1):
            self.replies.append([b"HTTP/1.0 500 Internal Server Error\r\n\r\n"])
            self.assertIsNone(await driver._read_status())
        self.replies.append([b"garbage"])
        with self.assertRaises(ValueError):
            await driver._read_status()


class RecoveryTest(unittest.IsolatedAsyncioTestCase):
    async def test_server_outage_keeps_the_saved_session_and_retries_with_capped_backoff(self):
        driver = plugin()
        endpoints = (Endpoint("198.51.100.20", 21820, "udp"),)
        driver._bootstrap_endpoints = AsyncMock(side_effect=ServerUnavailable())
        driver._stop_processes = AsyncMock()
        driver._start_tunnel = AsyncMock()
        clock = Mock(monotonic=Mock(return_value=100.0))
        with (
            patch("tunnelboard_tunnel_pangolin.driver.time", clock),
            patch("tunnelboard_tunnel_pangolin.driver._active_account_matches_endpoint", return_value=True),
            patch("tunnelboard_tunnel_pangolin.driver.SupervisedProcess") as process,
        ):
            await driver.start()
            self.assertEqual(driver._retry_at, 105.0)
            state = await driver.observe()
            # Before a first connection the agent's startup bound still applies:
            # the plugin keeps retrying but does not ask for the deadline to wait.
            self.assertFalse(state.retrying)
            self.assertIsNone(state.challenge)
            driver._bootstrap_endpoints.assert_awaited_once()

            for delay in (10, 20, 40, 60, 60, 60):
                clock.monotonic.return_value = driver._retry_at
                state = await driver.observe()
                self.assertIs(state.state, TunnelState.CONNECTING)
                self.assertFalse(state.retrying)
                self.assertEqual(driver._retry_at, clock.monotonic.return_value + delay)

            driver._bootstrap_endpoints.side_effect = None
            driver._bootstrap_endpoints.return_value = endpoints
            clock.monotonic.return_value = driver._retry_at
            state = await driver.observe()
            self.assertEqual(state.transport_endpoints, endpoints)
            driver._start_tunnel.assert_not_awaited()
            await driver.observe()
            driver._start_tunnel.assert_awaited_once()
            process.assert_not_called()

    async def test_a_lost_tunnel_is_recreated_with_the_saved_session(self):
        driver = plugin()
        driver._session_available = True
        driver._established = True
        tunnel = Mock(running=False, returncode=1, stop=AsyncMock())
        driver._tunnel = tunnel
        driver._bootstrap_endpoints = AsyncMock(return_value=(Endpoint("198.51.100.20", 21820, "udp"),))
        state = await driver.observe()
        self.assertTrue(state.retrying)
        tunnel.stop.assert_not_awaited()
        driver._retry_at = 0
        with tempfile.TemporaryDirectory() as directory, patch(
            "tunnelboard_tunnel_pangolin.driver.SOCKET_PATH", Path(directory) / "olm.sock"
        ):
            state = await driver.observe()
        tunnel.stop.assert_awaited_once()
        driver._bootstrap_endpoints.assert_awaited_once()
        self.assertEqual(state.message_code, "driver.pangolin.bootstrap_approving")

    async def test_a_retry_resets_the_resolver_before_bootstrap(self):
        # A killed Olm never restored the resolver that pointed at its own proxy.
        order: list[str] = []
        driver = plugin()
        driver.context.reset_resolver = lambda: order.append("reset")
        driver._session_available = True
        driver._retry_at = 0

        async def stop_processes():
            order.append("stop")

        async def bootstrap():
            order.append("bootstrap")
            return (Endpoint("198.51.100.20", 21820, "udp"),)

        driver._stop_processes = stop_processes
        driver._bootstrap_endpoints = bootstrap
        await driver.observe()
        self.assertEqual(order, ["stop", "reset", "bootstrap"])

    async def test_a_live_but_disconnected_client_gets_a_recovery_attempt(self):
        driver = plugin()
        driver._session_available = True
        driver._established = True
        driver._tunnel = Mock(running=True)
        driver._read_status = AsyncMock(return_value=None)
        with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=100))):
            self.assertTrue((await driver.observe()).retrying)
            self.assertIsNone(driver._retry_at)
        with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=116))):
            self.assertTrue((await driver.observe()).retrying)
            self.assertEqual(driver._retry_at, 121)

    async def test_a_tunnel_that_recovers_on_its_own_cancels_the_pending_retry(self):
        driver = plugin()
        driver._session_available = True
        driver._established = True
        tunnel = Mock(running=True, stop=AsyncMock())
        driver._tunnel = tunnel
        driver._observe = AsyncMock(return_value=VendorState(TunnelState.CONNECTING))
        with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=100))):
            await driver.observe()
        with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=116))):
            await driver.observe()
        self.assertIsNotNone(driver._retry_at)

        driver._observe.return_value = VendorState(TunnelState.CONNECTED, "pangolin")
        driver._stop_processes = AsyncMock()
        with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=200))):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.CONNECTED)
        self.assertIsNone(driver._retry_at)
        driver._stop_processes.assert_not_awaited()

    async def test_a_first_connection_that_never_comes_up_is_not_an_endless_retry(self):
        driver = plugin()
        driver._session_available = True
        driver._tunnel = Mock(running=True)
        driver._read_status = AsyncMock(return_value=None)
        driver._stop_processes = AsyncMock()
        driver._bootstrap_endpoints = AsyncMock(side_effect=ServerUnavailable())
        for moment in (100, 116, 200, 400):
            with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=moment))):
                self.assertFalse((await driver.observe()).retrying)

    async def test_a_non_json_bootstrap_reply_is_a_temporary_outage(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

            def read(self, _limit):
                return b"<html>maintenance</html>"

        account = {"host": "https://pangolin.example", "sessionToken": "t", "orgId": "o",
                   "olmCredentials": {"id": "i", "secret": "s"}}
        opener = Mock(open=Mock(return_value=Response()))
        with (
            patch("tunnelboard_tunnel_pangolin.driver._load_active_account", return_value=account),
            patch("tunnelboard_tunnel_pangolin.driver.urllib.request.build_opener", return_value=opener),
        ):
            with self.assertRaises(ServerUnavailable):
                await plugin()._bootstrap_endpoints()

    async def test_rejected_or_invalid_recovery_stops_without_opening_a_login(self):
        for failure, code in (
            (SessionRejected(), ErrorCode.CREDENTIALS_REJECTED),
            (CertificateRejected(), ErrorCode.CERTIFICATE_REJECTED),
            (ValueError(), ErrorCode.CONFIG_INVALID),
        ):
            with self.subTest(code=code):
                driver = plugin()
                driver._session_available = True
                driver._retry_at = 0
                driver._stop_processes = AsyncMock()
                driver._bootstrap_endpoints = AsyncMock(side_effect=failure)
                with patch("tunnelboard_tunnel_pangolin.driver.SupervisedProcess") as process:
                    state = await driver.observe()
                self.assertIs(state.state, TunnelState.FAILED)
                self.assertIs(state.error_code, code)
                self.assertFalse(state.retrying)
                self.assertIsNone(driver._retry_at)
                process.assert_not_called()

    async def test_stop_cancels_a_scheduled_reconnection(self):
        driver = plugin()
        driver._session_available = True
        driver._schedule_retry()
        driver._stop_processes = AsyncMock()
        driver._bootstrap_endpoints = AsyncMock()
        await driver.stop()
        self.assertIs((await driver.observe()).state, TunnelState.STOPPED)
        self.assertIsNone(driver._retry_at)
        driver._bootstrap_endpoints.assert_not_awaited()

    async def test_stop_during_bootstrap_does_not_restart_the_tunnel(self):
        driver = plugin()
        driver._session_available = True
        driver._retry_at = 0
        driver._stop_processes = AsyncMock()
        driver._start_tunnel = AsyncMock()

        async def bootstrap():
            await driver.stop()
            return (Endpoint("198.51.100.20", 21820, "udp"),)

        driver._bootstrap_endpoints = bootstrap
        self.assertIs((await driver.observe()).state, TunnelState.STOPPED)
        self.assertFalse(driver._bootstrap_ready)
        driver._start_tunnel.assert_not_awaited()

    async def test_server_outage_after_device_login_preserves_the_new_session(self):
        driver = plugin()
        driver._login = Mock(running=False, returncode=0)
        driver._protect_session_files = Mock()
        driver._bootstrap_endpoints = AsyncMock(side_effect=ServerUnavailable())
        state = await driver.observe()
        self.assertFalse(state.retrying)
        self.assertIs(state.state, TunnelState.CONNECTING)
        self.assertTrue(driver._session_available)
        self.assertIsNone(state.challenge)
        self.assertIsNotNone(driver._retry_at)

    async def test_bootstrap_distinguishes_unavailability_from_rejection(self):
        for failure, expected in (
            (OSError("connection refused"), ServerUnavailable),
            (TimeoutError(), ServerUnavailable),
            (urllib.error.HTTPError("https://example.com", 503, "unavailable", {}, None), ServerUnavailable),
            (urllib.error.HTTPError("https://example.com", 429, "busy", {}, None), ServerUnavailable),
            (urllib.error.HTTPError("https://example.com", 401, "rejected", {}, None), SessionRejected),
            (urllib.error.HTTPError("https://example.com", 403, "rejected", {}, None), SessionRejected),
            (urllib.error.URLError(ssl.SSLCertVerificationError()), CertificateRejected),
            (ValueError("invalid response"), ValueError),
        ):
            with self.subTest(failure=type(failure), expected=expected), patch(
                "tunnelboard_tunnel_pangolin.driver._load_active_account", return_value={}
            ), patch(
                "tunnelboard_tunnel_pangolin.driver._request_exit_nodes", side_effect=failure
            ):
                with self.assertRaises(expected):
                    await plugin()._bootstrap_endpoints()

    async def test_registration_denial_is_not_retried_with_a_saved_session(self):
        for code in ("INVALID_USER_SESSION", "CLIENT_BLOCKED", "ORG_ACCESS_POLICY_DENIED", "TERMINATED_REKEYED"):
            with self.subTest(code=code):
                driver = plugin()
                driver._session_available = True
                driver._tunnel = Mock(running=True)
                driver._read_status = AsyncMock(return_value={"error": {"code": code, "message": "denied"}})
                state = await driver.observe()
                self.assertIs(state.state, TunnelState.FAILED)
                self.assertFalse(state.retrying)
                self.assertIsNone(driver._retry_at)

    async def _start_with_a_saved_session(self, driver):
        """Reuse a saved session until Olm runs, as an explicit start does."""
        driver._bootstrap_endpoints = AsyncMock(
            return_value=(Endpoint("198.51.100.20", 21820, "udp"),)
        )
        with patch(
            "tunnelboard_tunnel_pangolin.driver._active_account_matches_endpoint",
            return_value=True,
        ):
            await driver.start()
        await driver.observe()
        tunnel = Mock(running=True, stop=AsyncMock())

        async def start_tunnel():
            driver._tunnel = tunnel

        driver._start_tunnel = start_tunnel
        return tunnel

    async def test_a_session_refused_at_registration_opens_one_new_sign_in(self):
        for code in ("ORG_ACCESS_POLICY_SESSION_EXPIRED", "INVALID_USER_SESSION", "USER_ID_MISMATCH"):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory, patch(
                "tunnelboard_tunnel_pangolin.driver.SOCKET_PATH", Path(directory) / "olm.sock"
            ), patch("tunnelboard_tunnel_pangolin.driver.SupervisedProcess") as supervised:
                login = Mock(running=True, start=AsyncMock(), stop=AsyncMock())
                supervised.return_value = login
                driver = plugin()
                tunnel = await self._start_with_a_saved_session(driver)
                driver._read_status = AsyncMock(
                    return_value={"error": {"code": code, "message": "denied"}}
                )
                state = await driver.observe()

                self.assertIs(state.state, TunnelState.CONNECTING)
                self.assertEqual(state.message_code, "driver.auth.device_requesting")
                self.assertEqual(state.transport_endpoints, ())
                tunnel.stop.assert_awaited_once_with()
                supervised.assert_called_once()
                self.assertEqual(supervised.call_args.args[0][:2], ["pangolin", "login"])

                driver._on_raw_line("First copy your one-time code: ABCD-EFGH")
                state = await driver.observe()
                self.assertIs(state.state, TunnelState.AUTH_REQUIRED)
                self.assertIsNotNone(state.challenge)

                # The new session is refused as well: end the attempt, never loop.
                login.running, login.returncode = False, 0
                driver._protect_session_files = Mock()
                await driver.observe()
                state = await driver.observe()
                self.assertIs(state.state, TunnelState.FAILED)
                self.assertIs(state.error_code, ErrorCode.CREDENTIALS_REJECTED)
                supervised.assert_called_once()

    async def test_a_slow_new_sign_in_is_not_interrupted_by_a_retry(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "tunnelboard_tunnel_pangolin.driver.SOCKET_PATH", Path(directory) / "olm.sock"
        ), patch("tunnelboard_tunnel_pangolin.driver.SupervisedProcess") as supervised:
            login = Mock(running=True, start=AsyncMock(), stop=AsyncMock())
            supervised.return_value = login
            driver = plugin()
            await self._start_with_a_saved_session(driver)
            driver._read_status = AsyncMock(return_value={
                "error": {"code": "ORG_ACCESS_POLICY_SESSION_EXPIRED", "message": "denied"}
            })
            # Even when the refusal arrives while a retry is already scheduled.
            await driver._start_tunnel()
            driver._bootstrap_ready = False
            driver._schedule_retry()
            for moment in (100, 200, 400):
                with patch("tunnelboard_tunnel_pangolin.driver.time", Mock(monotonic=Mock(return_value=moment))):
                    state = await driver.observe()
                self.assertIs(state.state, TunnelState.CONNECTING)
                self.assertIsNone(driver._retry_at)
            login.stop.assert_not_awaited()
            supervised.assert_called_once()

    async def test_a_policy_a_sign_in_cannot_satisfy_still_fails(self):
        for code in ("ORG_ACCESS_POLICY_DENIED", "ORG_ACCESS_POLICY_PASSWORD_EXPIRED",
                     "ORG_ACCESS_POLICY_2FA_REQUIRED", "CLIENT_BLOCKED"):
            with self.subTest(code=code), patch(
                "tunnelboard_tunnel_pangolin.driver.SupervisedProcess"
            ) as supervised:
                driver = plugin()
                await self._start_with_a_saved_session(driver)
                driver._read_status = AsyncMock(
                    return_value={"error": {"code": code, "message": "denied"}}
                )
                state = await driver.observe()
                self.assertIs(state.state, TunnelState.FAILED)
                supervised.assert_not_called()

    async def test_a_session_that_expires_after_connecting_waits_for_an_explicit_start(self):
        with patch("tunnelboard_tunnel_pangolin.driver.SupervisedProcess") as supervised:
            driver = plugin()
            await self._start_with_a_saved_session(driver)
            driver._observe = AsyncMock(
                return_value=VendorState(TunnelState.CONNECTED, "pangolin")
            )
            await driver.observe()
            del driver._observe
            await driver._start_tunnel()
            driver._read_status = AsyncMock(return_value={
                "error": {"code": "ORG_ACCESS_POLICY_SESSION_EXPIRED", "message": "denied"}
            })
            state = await driver.observe()
        self.assertIs(state.state, TunnelState.FAILED)
        self.assertIs(state.error_code, ErrorCode.CREDENTIALS_REJECTED)
        supervised.assert_not_called()

    async def test_a_token_rejection_cancels_a_pending_retry_and_cannot_be_overwritten(self):
        driver = plugin()
        driver._session_available = True
        driver._schedule_retry()
        driver._on_line("ERROR Failed to get token with status code: 403")
        driver._on_line("ERROR failed to get user information")
        state = await driver.observe()
        self.assertIs(state.state, TunnelState.FAILED)
        self.assertIs(state.error_code, ErrorCode.CREDENTIALS_REJECTED)
        self.assertIsNone(driver._retry_at)

    async def test_an_enforced_dns_override_fails_closed_instead_of_retrying(self):
        driver = plugin()
        driver._session_available = True
        driver._schedule_retry()
        driver._on_line(
            "ERROR: 2026/12/20 10:00:00 failed to setup DNS override: backup "
            "resolv.conf: open /etc/resolv.conf.olm.backup: read-only file system"
        )
        state = await driver.observe()
        self.assertIs(state.state, TunnelState.FAILED)
        self.assertIs(state.error_code, ErrorCode.CONFIG_INVALID)
        self.assertFalse(state.retrying)
        self.assertIsNone(driver._retry_at)

    def test_a_failed_live_dns_override_update_keeps_the_tunnel(self):
        driver = plugin()
        driver._on_line(
            "ERROR: 2026/12/20 10:00:00 Failed to apply DNS override update: "
            "failed to setup DNS override: backup resolv.conf: read-only file system"
        )
        self.assertIsNone(driver._failure)


class StatusTest(unittest.IsolatedAsyncioTestCase):
    def test_the_olm_dns_proxy_address_is_strictly_parsed(self):
        driver = plugin()

        driver._on_line("INFO: DNS proxy started on 100.96.0.2:53 (tunnelDNS=false)")
        self.assertEqual(driver._dns_proxy, "100.96.0.2")

        driver._on_line("INFO: DNS proxy started on not-an-address:53")
        self.assertEqual(driver._dns_proxy, "100.96.0.2")

    async def test_literal_peer_endpoints_become_udp_transport_holes(self):
        endpoints = await _resolve_udp_endpoint("198.51.100.20:21820")
        self.assertEqual(endpoints, (Endpoint("198.51.100.20", 21820, "udp"),))

    async def test_a_transient_dns_failure_keeps_the_last_peer_hole(self):
        driver = plugin()
        status = {"peers": {"5": {"endpoint": "relay.example:21820"}}}
        resolved = (Endpoint("198.51.100.20", 21820, "udp"),)
        clock = Mock(monotonic=Mock(return_value=100.0))
        with patch(
            "tunnelboard_tunnel_pangolin.driver._resolve_udp_endpoint",
            new=AsyncMock(side_effect=(resolved, ())),
        ), patch("tunnelboard_tunnel_pangolin.driver.time", clock):
            first = await driver._peer_endpoints(status)
            clock.monotonic.return_value += PEER_RESOLVE_TTL
            second = await driver._peer_endpoints(status)
        self.assertEqual(first, resolved)
        self.assertEqual(second, resolved)

    async def test_peer_names_are_resolved_once_per_ttl_not_every_cycle(self):
        driver = plugin()
        status = {"peers": {
            "5": {"endpoint": "relay-a.example:21820"},
            "6": {"endpoint": "relay-b.example:21820"},
        }}
        resolve = AsyncMock(return_value=(Endpoint("198.51.100.20", 21820, "udp"),))
        clock = Mock(monotonic=Mock(return_value=100.0))
        with patch("tunnelboard_tunnel_pangolin.driver._resolve_udp_endpoint", new=resolve), \
                patch("tunnelboard_tunnel_pangolin.driver.time", clock):
            for _ in range(5):
                await driver._peer_endpoints(status)
            self.assertEqual(resolve.await_count, 2)
            clock.monotonic.return_value += PEER_RESOLVE_TTL
            await driver._peer_endpoints(status)
            self.assertEqual(resolve.await_count, 4)

    async def test_health_needs_registered_connected_and_a_live_interface(self):
        driver = plugin()
        driver._session_available = True
        driver._retry_delay = 60
        driver._disconnected_at = 1
        driver._dns_proxy = "100.96.0.2"
        driver._bootstrap_transport_endpoints = (
            Endpoint("198.51.100.10", 21820, "udp"),
        )
        driver._transport_endpoints = driver._bootstrap_transport_endpoints
        driver._tunnel = unittest.mock.Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={
                "connected": True,
                "registered": True,
                "peers": {
                    "5": {
                        "endpoint": "198.51.100.20:21820",
                        "connected": True,
                    }
                },
            }
        )

        with (
            patch(
                "tunnelboard_tunnel_pangolin.driver.find_interface",
                return_value="pangolin",
            ),
            patch(
                "tunnelboard_tunnel_pangolin.driver.activate_dns", return_value=True
            ) as dns,
        ):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.CONNECTED)
        self.assertEqual(state.tunnel_interface, "pangolin")
        self.assertEqual(
            state.transport_endpoints,
            (
                Endpoint("198.51.100.10", 21820, "udp"),
                Endpoint("198.51.100.20", 21820, "udp"),
            ),
        )
        dns.assert_called_once_with(("100.96.0.2",))
        self.assertTrue(driver._dns_configured)
        self.assertEqual(driver._retry_delay, 5)
        self.assertIsNone(driver._disconnected_at)

    async def test_disconnected_peers_do_not_report_a_healthy_tunnel(self):
        driver = plugin()
        driver._dns_proxy = "100.96.0.2"
        driver._tunnel = Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={
                "connected": True,
                "registered": True,
                "peers": {
                    "5": {
                        "endpoint": "198.51.100.20:21820",
                        "connected": False,
                    }
                },
            }
        )

        with (
            patch(
                "tunnelboard_tunnel_pangolin.driver.find_interface",
                return_value="pangolin",
            ),
            patch("tunnelboard_tunnel_pangolin.driver.activate_dns", return_value=True),
        ):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.CONNECTING)
        self.assertEqual(state.message_code, "driver.pangolin.peer_waiting")
        self.assertTrue(driver._dns_configured)

    async def test_registration_waits_for_the_olm_dns_proxy(self):
        driver = plugin()
        driver._tunnel = Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={"connected": True, "registered": True, "peers": {}}
        )

        with patch(
            "tunnelboard_tunnel_pangolin.driver.find_interface",
            return_value="pangolin",
        ):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.CONNECTING)
        self.assertEqual(state.message_code, "driver.pangolin.dns_waiting")

    async def test_a_dns_install_failure_fails_closed(self):
        driver = plugin()
        driver._dns_proxy = "100.96.0.2"
        driver._tunnel = Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={"connected": True, "registered": True, "peers": {}}
        )

        with (
            patch(
                "tunnelboard_tunnel_pangolin.driver.find_interface",
                return_value="pangolin",
            ),
            patch(
                "tunnelboard_tunnel_pangolin.driver.activate_dns", return_value=False
            ),
        ):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.FAILED)
        self.assertEqual(state.error_code.value, "tunnel_setup_failed")

    async def test_stop_restores_agent_owned_dns(self):
        driver = plugin()
        driver._dns_proxy = "100.96.0.2"
        driver._dns_configured = True

        with tempfile.TemporaryDirectory() as directory, patch(
            "tunnelboard_tunnel_pangolin.driver.restore_dns"
        ) as restore, patch(
            "tunnelboard_tunnel_pangolin.driver.SOCKET_PATH",
            Path(directory) / "olm.sock",
        ):
            await driver.stop()

        restore.assert_called_once_with()
        self.assertFalse(driver._dns_configured)
        self.assertIsNone(driver._dns_proxy)

    async def test_a_process_and_interface_without_registration_are_not_healthy(self):
        driver = plugin()
        driver._tunnel = unittest.mock.Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={"connected": True, "registered": False, "peers": {}}
        )
        with patch(
            "tunnelboard_tunnel_pangolin.driver.find_interface",
            return_value="pangolin",
        ):
            state = await driver.observe()
        self.assertIs(state.state, TunnelState.CONNECTING)

    async def test_a_status_error_preserves_its_peer_and_safe_reason(self):
        driver = plugin()
        driver._tunnel = unittest.mock.Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={
                "connected": False,
                "registered": False,
                "peers": {"5": {"endpoint": "198.51.100.20:21820"}},
                "error": {
                    "code": "relay_unavailable",
                    "message": "token=secret-value could not reach a peer",
                },
            }
        )

        state = await driver.observe()

        self.assertIs(state.state, TunnelState.FAILED)
        self.assertEqual(
            state.transport_endpoints,
            (Endpoint("198.51.100.20", 21820, "udp"),),
        )
        self.assertEqual(state.message_code, "driver.error.tunnel_setup_failed")
        self.assertNotIn("secret-value", repr(state.message_arguments))

    async def test_a_process_exit_includes_its_last_sanitized_error(self):
        driver = plugin()
        driver._on_line("ERROR token=secret-value failed to create interface")
        driver._tunnel = unittest.mock.Mock(running=False, returncode=1)

        state = await driver.observe()

        self.assertIs(state.state, TunnelState.FAILED)
        self.assertEqual(state.message_code, "driver.error.vendor_process_failed")
        self.assertNotIn("secret-value", repr(state.message_arguments))


def _proc_routes(directory: Path, routes: dict[str, list[str]]) -> Path:
    """Write a `/proc/net/route` the way the kernel prints it."""
    def encode(address) -> str:
        return "%08X" % struct.unpack("=L", ipaddress.IPv4Address(address).packed)[0]

    lines = ["Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"]
    for interface, cidrs in routes.items():
        for cidr in cidrs:
            network = ipaddress.IPv4Network(cidr)
            lines.append(
                "\t".join(
                    [interface, encode(network.network_address), encode("0.0.0.0"),
                     "0001", "0", "0", "0", encode(network.netmask), "0", "0", "0"]
                )
            )
    (directory / "net").mkdir(exist_ok=True)
    (directory / "net/route").write_text("\n".join(lines) + "\n", encoding="ascii")
    (directory / "net/ipv6_route").write_text("", encoding="ascii")
    return directory


# Status-socket documents shaped like Olm v1.11.2's `StatusResponse`. The exit-node
# endpoint is the bare server address its monitor publishes; `peerAddress` is the
# declared field the pinned Olm never fills, used here as the forward-compatible form.
STATUS_WITHOUT_PEER_ADDRESS = {
    "connected": True,
    "registered": True,
    "peers": {
        "5": {"siteId": 5, "name": "site-a", "connected": True,
              "endpoint": "198.51.100.20:21820", "isRelay": False},
    },
}
STATUS_WITH_SERVERS = {
    "connected": True,
    "registered": True,
    "peers": {
        "5": {"siteId": 5, "connected": True, "endpoint": "198.51.100.20:21820",
              "peerAddress": "100.89.128.1"},
        "6": {"siteId": 6, "connected": True, "endpoint": "relay.example:21820",
              "peerAddress": "100.89.129.1/24"},
        "7": {"siteId": 7, "connected": False, "peerAddress": "site.example"},
    },
    "exitNode": {"connected": True, "endpoint": "100.89.200.1"},
}
RESOURCE_ROUTES = [
    "100.90.128.0/24",   # the client pool
    "100.96.128.0/24",   # the utility subnet: DNS proxy and every alias address
    "10.40.0.0/16",
    "192.168.50.0/24",
]


class InfrastructureNetworksTest(unittest.TestCase):
    def driver(self, status, routes, proxy="100.96.128.1"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        driver = plugin()
        driver._proc_root = _proc_routes(Path(directory.name), routes)
        driver._dns_proxy = proxy
        driver._last_status = status
        return driver

    def test_the_utility_subnet_is_the_route_holding_the_dns_proxy(self):
        driver = self.driver(
            STATUS_WITHOUT_PEER_ADDRESS,
            {"pangolin": RESOURCE_ROUTES + ["100.96.0.0/16"], "eth0": ["100.96.128.0/25"]},
        )
        self.assertEqual(
            driver.infrastructure_networks(), (ipaddress.ip_network("100.96.128.0/24"),)
        )

    def test_a_wide_resource_is_never_the_utility_subnet(self):
        # The utility route is missing: the narrowest route holding the DNS proxy is
        # a resource network, which stays offered.
        driver = self.driver(
            STATUS_WITHOUT_PEER_ADDRESS,
            {"pangolin": ["100.90.128.0/24", "100.64.0.0/10", "10.40.0.0/16"]},
        )
        self.assertEqual(driver.infrastructure_networks(), ())

    def test_a_listed_resource_is_never_the_utility_subnet(self):
        status = {
            **STATUS_WITHOUT_PEER_ADDRESS,
            "peers": {
                "5": {
                    **STATUS_WITHOUT_PEER_ADDRESS["peers"]["5"],
                    "remoteSubnets": ["100.96.128.0/24", "10.40.0.0/16"],
                }
            },
        }
        driver = self.driver(status, {"pangolin": ["100.96.128.0/24", "10.40.0.0/16"]})
        self.assertEqual(driver.infrastructure_networks(), ())

    def test_server_addresses_come_from_the_status_socket(self):
        driver = self.driver(
            STATUS_WITH_SERVERS,
            {"pangolin": RESOURCE_ROUTES + ["100.89.128.1/32", "100.89.129.1/32"]},
        )
        self.assertEqual(
            driver.infrastructure_networks(),
            (
                ipaddress.ip_network("100.96.128.0/24"),
                ipaddress.ip_network("100.89.128.1/32"),
                ipaddress.ip_network("100.89.129.1/32"),
                ipaddress.ip_network("100.89.200.1/32"),
            ),
        )

    def test_nothing_is_declared_before_the_client_reports_it(self):
        driver = self.driver(None, {"pangolin": RESOURCE_ROUTES}, proxy=None)
        self.assertEqual(driver.infrastructure_networks(), ())

    def test_gateway_mode_halves_never_become_the_utility_subnet(self):
        driver = self.driver(
            STATUS_WITHOUT_PEER_ADDRESS,
            {"pangolin": ["0.0.0.0/1", "128.0.0.0/1"]},
        )
        self.assertEqual(driver.infrastructure_networks(), ())

    def test_no_fixture_offers_an_alias_address(self):
        alias_addresses = [ipaddress.ip_network("100.96.128.10/32").network_address,
                           ipaddress.ip_network("100.96.128.11/32").network_address]
        for status in (STATUS_WITHOUT_PEER_ADDRESS, STATUS_WITH_SERVERS):
            routes = {"pangolin": RESOURCE_ROUTES + ["100.89.128.1/32", "100.89.129.1/32"]}
            driver = self.driver(status, routes)
            result = classify_routes(
                read_interface_routes("pangolin", driver._proc_root),
                InterfaceAddresses(ipv4=ipaddress.IPv4Interface("100.90.128.5/24")),
                driver.infrastructure_networks(),
            )
            with self.subTest(status=sorted(status)):
                for offered in result.offered:
                    for alias in alias_addresses:
                        self.assertNotIn(alias, offered)
                self.assertIn(ipaddress.ip_network("10.40.0.0/16"), result.offered)
                self.assertNotIn(ipaddress.ip_network("100.96.128.0/24"), result.offered)

    def test_stopping_forgets_the_status(self):
        driver = self.driver(STATUS_WITH_SERVERS, {"pangolin": RESOURCE_ROUTES})
        with patch("tunnelboard_tunnel_pangolin.driver.SOCKET_PATH") as socket_path:
            socket_path.unlink = Mock()
            asyncio.run(driver.stop())
        self.assertEqual(driver.infrastructure_networks(), ())
