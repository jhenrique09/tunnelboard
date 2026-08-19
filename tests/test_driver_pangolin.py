"""The Pangolin plugin, without a server, browser, or WireGuard interface."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import vpnhub  # noqa: F401  installs the contract source path in a bare checkout

for _source in ("drivers/agent/src", "drivers/plugins/pangolin/src"):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vpnhub_tunnel_agent.plugin import PluginContext  # noqa: E402
from vpnhub_tunnel_contract import (  # noqa: E402
    AuthMethod,
    DriverConfig,
    Endpoint,
    TunnelState,
)
from vpnhub_tunnel_pangolin.driver import (  # noqa: E402
    LOGIN_TIMEOUT,
    PangolinPlugin,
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
        self.assertEqual(challenge.expires_in, LOGIN_TIMEOUT)
        self.assertEqual(
            challenge.sign_in_url,
            "https://pangolin.example/auth/login/device?code=ABCD-EFGH",
        )

    def test_the_tunnel_is_always_attached_and_never_receives_a_secret_argument(self):
        source = Path(
            "drivers/plugins/pangolin/src/vpnhub_tunnel_pangolin/driver.py"
        ).read_text(encoding="utf-8")
        self.assertIn('"--attach"', source)
        self.assertNotIn('"--secret"', source)
        self.assertNotIn('"--id"', source)

    def test_the_tunnel_keeps_the_cli_holepunch_default_enabled(self):
        source = Path(
            "drivers/plugins/pangolin/src/vpnhub_tunnel_pangolin/driver.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn('"--holepunch=false"', source)


class StatusTest(unittest.IsolatedAsyncioTestCase):
    async def test_literal_peer_endpoints_become_udp_transport_holes(self):
        endpoints = await _resolve_udp_endpoint("198.51.100.20:21820")
        self.assertEqual(endpoints, (Endpoint("198.51.100.20", 21820, "udp"),))

    async def test_a_transient_dns_failure_keeps_the_last_peer_hole(self):
        driver = plugin()
        status = {"peers": {"5": {"endpoint": "relay.example:21820"}}}
        resolved = (Endpoint("198.51.100.20", 21820, "udp"),)
        with patch(
            "vpnhub_tunnel_pangolin.driver._resolve_udp_endpoint",
            new=AsyncMock(side_effect=(resolved, ())),
        ):
            first = await driver._peer_endpoints(status)
            second = await driver._peer_endpoints(status)
        self.assertEqual(first, resolved)
        self.assertEqual(second, resolved)

    async def test_health_needs_registered_connected_and_a_live_interface(self):
        driver = plugin()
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

        with patch(
            "vpnhub_tunnel_pangolin.driver.find_interface",
            return_value="pangolin",
        ):
            state = await driver.observe()

        self.assertIs(state.state, TunnelState.CONNECTED)
        self.assertEqual(state.tunnel_interface, "pangolin")
        self.assertEqual(
            state.transport_endpoints,
            (Endpoint("198.51.100.20", 21820, "udp"),),
        )

    async def test_a_process_and_interface_without_registration_are_not_healthy(self):
        driver = plugin()
        driver._tunnel = unittest.mock.Mock(running=True, returncode=None)
        driver._read_status = AsyncMock(
            return_value={"connected": True, "registered": False, "peers": {}}
        )
        with patch(
            "vpnhub_tunnel_pangolin.driver.find_interface",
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
        self.assertIn("relay_unavailable", state.message)
        self.assertIn("token=[redacted]", state.message)
        self.assertNotIn("secret-value", state.message)

    async def test_a_process_exit_includes_its_last_sanitized_error(self):
        driver = plugin()
        driver._on_line("ERROR token=secret-value failed to create interface")
        driver._tunnel = unittest.mock.Mock(running=False, returncode=1)

        state = await driver.observe()

        self.assertIs(state.state, TunnelState.FAILED)
        self.assertIn("failed to create interface", state.message)
        self.assertNotIn("secret-value", state.message)
