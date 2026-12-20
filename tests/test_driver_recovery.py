# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Gateway outage recovery through real plugins and an offline agent."""

from __future__ import annotations

import asyncio
import base64
import ssl
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import tunnelboard  # noqa: F401

for _source in ("drivers/agent/src", *(
    f"drivers/plugins/{kind}/src" for kind in ("openvpn", "fortinet", "azure")
)):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tests import test_driver_agent as fixtures  # noqa: E402
from tunnelboard_tunnel_agent.agent import DriverAgent  # noqa: E402
from tunnelboard_tunnel_agent.management import ManagementClient  # noqa: E402
from tunnelboard_tunnel_azure.driver import AzurePlugin  # noqa: E402
from tunnelboard_tunnel_azure.entra import (  # noqa: E402
    EntraAuthError, EntraCertificateError, EntraClient, EntraError, Tokens,
)
from tunnelboard_tunnel_fortinet.driver import FortinetPlugin  # noqa: E402
from tunnelboard_tunnel_openvpn.driver import OpenvpnPlugin  # noqa: E402
from tunnelboard_tunnel_contract import (  # noqa: E402
    AuthMethod, Challenge, DriverConfig, ErrorCode, TunnelState,
)


async def settle(driver) -> None:
    """Wait for an Azure renewal the last cycle started in the background."""
    renewal = getattr(driver, "_renewal", None)
    if renewal is not None:
        await renewal


class RecoveryTest(unittest.IsolatedAsyncioTestCase):
    async def connected(self, kind, *, authentication=None, persistent_interval=5):
        self.resets: list[str] = []
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        module = f"tunnelboard_tunnel_{kind}.driver"
        auth = authentication or (AuthMethod.OIDC if kind == "azure" else AuthMethod.PASSWORD)
        config = DriverConfig(
            kind=kind, client="customer-a", authentication=auth,
            options={"profile": "profile.xml" if kind == "azure" else "profile.ovpn",
                     "gateway": "vpn.example.com", "persistent_interval": persistent_interval},
        )
        agent = DriverAgent(
            config, {"openvpn": OpenvpnPlugin, "fortinet": FortinetPlugin, "azure": AzurePlugin}[kind],
            firewall=fixtures.RecordingFirewall(), proxy=fixtures.FakeProxy(),
            control=fixtures.FakeControl(), log_sink=lambda _line: None,
            resolver_reset=lambda: self.resets.append(kind) or True,
        )
        driver = agent.plugin
        driver.prepare = AsyncMock()
        driver.start = AsyncMock()
        driver._process = Mock(running=True, returncode=1, stop=AsyncMock())
        driver._recovery.clock = Mock(return_value=0)
        if kind == "fortinet":
            driver._secrets.path = root / "secrets.sock"
            driver._username, driver._password = "operator", "password-placeholder"
            interface = self.enterContext(patch(f"{module}.find_ppp_interface", return_value="ppp0"))
        else:
            driver._management = ManagementClient("unused", on_password=AsyncMock())
            driver._management.send = AsyncMock()
            driver._management.state = "CONNECTED"
            interface = self.enterContext(patch(f"{module}.find_interface", return_value="tun0"))
            self.enterContext(patch(
                f"{module}.{'GENERATED_PROFILE' if kind == 'azure' else 'RUNTIME_PROFILE'}", str(root / "runtime.ovpn")
            ))
            if kind == "azure":
                driver._clock = Mock(return_value=0)
                driver._tokens = Tokens("access-placeholder", "refresh-placeholder", 3600, "operator@example.com")
                driver._entra = Mock()
            else:
                driver._username, driver._password = "operator", "password-placeholder"
        await agent._startup()
        await agent._cycle()
        self.assertTrue(agent.observation().healthy)
        driver.start.reset_mock()
        return agent, driver, interface

    async def test_native_reconnect_survives_ten_minutes_and_reopens_socks_only_on_recovery(self):
        for kind in ("openvpn", "fortinet", "azure"):
            with self.subTest(kind=kind):
                agent, driver, interface = await self.connected(kind)
                interface.return_value = None
                if kind != "fortinet":
                    driver._management.state = "RECONNECTING"
                original = driver._process
                await agent._cycle()
                agent._reconnect_started_at = agent._clock().time() - 600
                driver._recovery.clock.return_value = 600
                await agent._cycle()
                self.assertIs(agent.observation().state, TunnelState.DEGRADED)
                self.assertEqual(agent.observation().message_code, "driver.state.reconnecting")
                self.assertFalse(agent.proxy.listening)
                self.assertNotIn("oifname", agent.firewall.transactions[-1])
                self.assertIs(driver._process, original)
                self.assertFalse(agent._stopping.is_set())
                interface.return_value = "ppp0" if kind == "fortinet" else "tun0"
                if kind != "fortinet":
                    driver._management.state = "CONNECTED"
                await agent._cycle()
                self.assertTrue(agent.observation().healthy)
                self.assertEqual(agent.observation().restart_count, 1)

    async def test_exited_clients_restart_with_retained_authorization(self):
        for kind in ("openvpn", "fortinet", "azure"):
            with self.subTest(kind=kind):
                agent, driver, interface = await self.connected(kind)
                credentials = driver._tokens if kind == "azure" else driver._password
                original = driver._process
                original.running = False
                interface.return_value = None

                resets_before = len(self.resets)
                resets_at_launch: list[int] = []

                async def launch(*_args, **_kwargs):
                    # A killed client never restored the resolver it changed.
                    resets_at_launch.append(len(self.resets) - resets_before)
                    driver._process = Mock(running=True, stop=AsyncMock())

                callback = AsyncMock(side_effect=launch)
                if kind == "openvpn":
                    driver.start = callback
                    driver._response = "spent-code"
                else:
                    driver._launch = callback
                await agent._cycle()
                callback.assert_not_awaited()
                driver._recovery.clock.return_value = 5
                await agent._cycle()
                callback.assert_awaited_once()
                self.assertEqual(resets_at_launch, [1])
                original.stop.assert_awaited_once()
                self.assertIsNot(driver._process, original)
                self.assertEqual(driver._tokens if kind == "azure" else driver._password, credentials)
                self.assertFalse(agent.proxy.listening)
                if kind == "openvpn":
                    self.assertIsNone(driver._response)

    async def test_repeated_process_exits_back_off_to_sixty_seconds(self):
        agent, driver, interface = await self.connected("openvpn")
        interface.return_value = None
        driver._process.running = False

        async def exits_again():
            driver._process = Mock(running=False, returncode=1, stop=AsyncMock())

        driver.start = AsyncMock(side_effect=exits_again)
        now = 0
        for attempt, delay in enumerate((5, 10, 20, 40, 60, 60), start=1):
            await agent._cycle()
            driver._recovery.clock.return_value = now + delay - 1
            await agent._cycle()
            self.assertEqual(driver.start.await_count, attempt - 1)
            now += delay
            driver._recovery.clock.return_value = now
            await agent._cycle()
            self.assertEqual(driver.start.await_count, attempt)
            self.assertFalse(agent.proxy.listening)

    async def test_authentication_and_security_failures_are_terminal(self):
        for kind in ("openvpn", "fortinet", "azure"):
            for code in (ErrorCode.CREDENTIALS_REJECTED, ErrorCode.CERTIFICATE_REJECTED, ErrorCode.CONFIG_INVALID):
                with self.subTest(kind=kind, code=code):
                    agent, driver, _interface = await self.connected(kind)
                    driver._failure = (code, "rejected")
                    await agent._cycle()
                    self.assertIs(agent.observation().state, TunnelState.FAILED)
                    self.assertIs(agent.observation().error_code, code)
                    self.assertFalse(agent.proxy.listening)

    async def test_authentication_rejection_is_not_hidden_by_a_simultaneous_process_exit(self):
        for kind in ("openvpn", "azure"):
            with self.subTest(kind=kind):
                agent, driver, _interface = await self.connected(kind)
                driver._management.auth_failed = True
                driver._management.auth_failure = "Verification Failed: 'Auth'"
                driver._process.running = False
                await agent._cycle()
                self.assertIs(agent.observation().error_code, ErrorCode.CREDENTIALS_REJECTED)

    async def test_late_authentication_rejection_cancels_a_scheduled_process_restart(self):
        agent, driver, _interface = await self.connected("openvpn")
        driver._process.running = False
        await agent._cycle()
        driver._management.auth_failed = True
        driver._management.auth_failure = "Verification Failed: 'Auth'"
        driver._recovery.clock.return_value = 5
        await agent._cycle()
        self.assertIs(agent.observation().error_code, ErrorCode.CREDENTIALS_REJECTED)
        driver.start.assert_not_awaited()

    async def test_explicit_gateway_certificate_errors_are_not_treated_as_tls_timeouts(self):
        for kind in ("openvpn", "azure"):
            for line in ("VERIFY ERROR: depth=0, error=certificate expired",
                         "VERIFY X509NAME ERROR: name mismatch", "VERIFY KU ERROR"):
                with self.subTest(kind=kind, line=line):
                    agent, driver, _interface = await self.connected(kind)
                    driver._on_line("TLS Error: TLS handshake failed")
                    self.assertIsNone(driver._failure)
                    driver._on_line(line)
                    await agent._cycle()
                    self.assertIs(agent.observation().error_code, ErrorCode.CERTIFICATE_REJECTED)
                    self.assertFalse(agent.proxy.listening)

    async def test_kill_switch_loss_during_a_long_outage_is_terminal(self):
        for kind in ("openvpn", "fortinet", "azure"):
            with self.subTest(kind=kind):
                agent, driver, interface = await self.connected(kind)
                interface.return_value = None
                await agent._cycle()
                self.assertFalse(agent.proxy.listening)
                agent.firewall.loaded = False
                await agent._cycle()
                self.assertIs(agent.observation().error_code, ErrorCode.KILLSWITCH_FAILED)
                driver.start.assert_not_awaited()

    async def test_stop_cancels_scheduled_restarts_and_clears_credentials(self):
        for kind in ("openvpn", "fortinet", "azure"):
            with self.subTest(kind=kind):
                agent, driver, _interface = await self.connected(kind)
                driver._process.running = False
                await agent._cycle()
                await driver.stop()
                driver._recovery.clock.return_value = 1000
                self.assertIs((await driver.observe()).state, TunnelState.STOPPED)
                self.assertIsNone(driver._tokens if kind == "azure" else driver._password)
                driver.start.assert_not_awaited()

    async def test_a_new_otp_request_is_exposed_instead_of_replaying_a_spent_code(self):
        agent, driver, interface = await self.connected("openvpn")
        interface.return_value = None
        driver._management.state = "RECONNECTING"
        await driver._on_password("Need 'Auth' username/password SC:1,Enter your token")
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.AUTH_REQUIRED)
        self.assertIs(agent.observation().challenge.method, AuthMethod.OTP)
        self.assertFalse(agent._vendor_retrying)

    async def test_fortinet_transport_failure_can_recover_in_the_same_process(self):
        agent, driver, interface = await self.connected("fortinet")
        interface.return_value = None
        driver._on_line("Could not connect to gateway")
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)
        self.assertIsNone(driver._failure)
        interface.return_value = "ppp0"
        await agent._cycle()
        self.assertTrue(agent.observation().healthy)

    async def test_fortinet_saml_keeps_its_live_session_but_does_not_relaunch_browser_login(self):
        agent, driver, interface = await self.connected("fortinet", authentication=AuthMethod.SAML)
        interface.return_value = None
        await agent._cycle()
        driver._recovery.clock.return_value = 600
        agent._reconnect_started_at = agent._clock().time() - 600
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)
        driver._process.running = False
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.FAILED)
        driver.start.assert_not_awaited()

    async def test_fortinet_explicitly_disabled_persistence_keeps_the_existing_deadline(self):
        agent, driver, interface = await self.connected("fortinet", persistent_interval=0)
        interface.return_value = None
        await agent._cycle()
        agent._reconnect_started_at = agent._clock().time() - 91
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.FAILED)

    async def test_azure_waits_for_token_renewal_instead_of_sending_an_expired_token(self):
        agent, driver, interface = await self.connected("azure")
        interface.return_value = None
        driver._management.state = "RECONNECTING"
        driver._clock.return_value = 4000
        driver._entra.refresh.side_effect = EntraError("unavailable")
        driver._management.send.reset_mock()
        await driver._answer_password("Need 'Auth' username/password")
        driver._management.send.assert_not_awaited()
        await settle(driver)
        await agent._cycle()
        await settle(driver)
        driver._entra.refresh.assert_called_once()
        self.assertFalse(agent.proxy.listening)
        driver._clock.return_value = 4005
        driver._entra.refresh.side_effect = None
        driver._entra.refresh.return_value = Tokens("new-access", "new-refresh", 7605, "operator@example.com")
        await agent._cycle()
        await settle(driver)
        self.assertEqual(driver._tokens.refresh_token, "new-refresh")
        sent = [call.args[0] for call in driver._management.send.call_args_list]
        self.assertEqual(sent[-3:], ['password "Auth"', base64.b64encode(b"new-access").decode("ascii"), "END"])
        self.assertFalse(driver._password_requested)

    async def test_azure_refresh_rejection_or_certificate_failure_closes_socks_immediately(self):
        for error, code in ((EntraAuthError("rejected"), ErrorCode.CREDENTIALS_REJECTED),
                            (EntraCertificateError("rejected"), ErrorCode.CERTIFICATE_REJECTED)):
            with self.subTest(code=code):
                agent, driver, _interface = await self.connected("azure")
                driver._clock.return_value = 4000
                driver._entra.refresh.side_effect = error
                await agent._cycle()
                await settle(driver)
                await agent._cycle()
                self.assertIs(agent.observation().state, TunnelState.FAILED)
                self.assertIs(agent.observation().error_code, code)
                self.assertFalse(agent.proxy.listening)

    async def test_azure_concurrent_renewal_rotates_the_token_only_once(self):
        _agent, driver, _interface = await self.connected("azure")
        driver._clock.return_value = 4000
        driver._entra.refresh.return_value = Tokens("new-access", "new-refresh", 8000, "operator@example.com")
        await asyncio.gather(driver._renew_if_expiring(), driver._renew_if_expiring())
        driver._entra.refresh.assert_called_once()

    async def test_azure_renewal_outage_uses_capped_delays_and_keeps_the_request_pending(self):
        agent, driver, interface = await self.connected("azure")
        interface.return_value = None
        driver._management.state = "RECONNECTING"
        driver._entra.refresh.side_effect = EntraError("unavailable")
        driver._clock.return_value = 4000
        await driver._answer_password("Need 'Auth' username/password")
        await settle(driver)
        now = 4000
        for count, delay in enumerate((5, 10, 20, 40, 60, 60), start=1):
            driver._clock.return_value = now + delay - 1
            await agent._cycle()
            await settle(driver)
            self.assertEqual(driver._entra.refresh.call_count, count)
            now += delay
            driver._clock.return_value = now
            await agent._cycle()
            await settle(driver)
            self.assertEqual(driver._entra.refresh.call_count, count + 1)
            self.assertTrue(driver._password_requested)
            self.assertFalse(agent.proxy.listening)

    async def test_stop_during_azure_renewal_does_not_restore_cleared_tokens(self):
        _agent, driver, _interface = await self.connected("azure")
        driver._clock.return_value = 4000
        started, release = asyncio.Event(), asyncio.Event()

        async def refresh(*_args):
            started.set()
            await release.wait()
            return Tokens("new-access", "new-refresh", 8000, "operator@example.com")

        with patch("tunnelboard_tunnel_azure.driver.asyncio.to_thread", new=refresh):
            task = asyncio.create_task(driver._renew_if_expiring())
            await started.wait()
            await driver.stop()
            release.set()
            await task
        self.assertIsNone(driver._tokens)
        self.assertIs((await driver.observe()).state, TunnelState.STOPPED)

    async def test_azure_first_gateway_rejection_forces_one_token_refresh(self):
        agent, driver, interface = await self.connected("azure")
        interface.return_value = None
        driver._management.state = "RECONNECTING"
        driver._entra.refresh.return_value = Tokens(
            "fresh-access", "fresh-refresh", 7200, "operator@example.com"
        )
        driver._management.send.reset_mock()
        await driver._management._handle(">PASSWORD:Verification Failed: 'Auth'")
        await driver._answer_password("Need 'Auth' username/password")
        await settle(driver)
        await agent._cycle()
        await settle(driver)

        self.assertIsNot(agent.observation().state, TunnelState.FAILED)
        driver._entra.refresh.assert_called_once()
        sent = [call.args[0] for call in driver._management.send.call_args_list]
        # Only the refreshed token was sent; the rejected one was not replayed.
        self.assertEqual(
            sent[-3:],
            ['password "Auth"', base64.b64encode(b"fresh-access").decode("ascii"), "END"],
        )
        self.assertNotIn(base64.b64encode(b"access-placeholder").decode("ascii"), sent)

    async def test_azure_second_gateway_rejection_is_terminal(self):
        agent, driver, interface = await self.connected("azure")
        interface.return_value = None
        driver._management.state = "RECONNECTING"
        driver._entra.refresh.return_value = Tokens(
            "fresh-access", "fresh-refresh", 7200, "operator@example.com"
        )
        await driver._management._handle(">PASSWORD:Verification Failed: 'Auth'")
        await driver._answer_password("Need 'Auth' username/password")
        await settle(driver)
        await driver._management._handle(">PASSWORD:Verification Failed: 'Auth'")
        await agent._cycle()
        self.assertIs(agent.observation().error_code, ErrorCode.CREDENTIALS_REJECTED)
        driver._entra.refresh.assert_called_once()

    async def test_azure_supervision_does_not_wait_for_a_slow_renewal(self):
        agent, driver, _interface = await self.connected("azure")
        driver._clock.return_value = 4000
        release = asyncio.Event()

        async def slow(*_args):
            await release.wait()
            return Tokens("new-access", "new-refresh", 8000, "operator@example.com")

        with patch("tunnelboard_tunnel_azure.driver.asyncio.to_thread", new=slow):
            await asyncio.wait_for(agent._cycle(), 0.5)
            self.assertTrue(agent.observation().healthy)
            release.set()
            await settle(driver)
        self.assertEqual(driver._tokens.access_token, "new-access")

    async def test_azure_renewal_that_never_answers_is_a_temporary_failure(self):
        _agent, driver, _interface = await self.connected("azure")
        driver._clock.return_value = 4000

        async def hung(*_args):
            await asyncio.Event().wait()

        with (
            patch("tunnelboard_tunnel_azure.driver.asyncio.to_thread", new=hung),
            patch("tunnelboard_tunnel_azure.driver.RENEWAL_TIMEOUT", 0.05),
        ):
            await driver._renew_if_expiring()
        self.assertIsNone(driver._failure)
        self.assertEqual(driver._refresh_retry_at, 4005)

    def test_entra_certificate_errors_are_not_classified_as_temporary_network_failures(self):
        client = EntraClient("https://login.example.com/token", "scope", opener=Mock(
            side_effect=urllib.error.URLError(ssl.SSLCertVerificationError())
        ))
        with self.assertRaises(EntraCertificateError):
            client.refresh(Tokens("access", "refresh", 1, "operator@example.com"))
