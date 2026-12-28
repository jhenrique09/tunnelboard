# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The in-container supervisor, exercised without a container.

Everything here runs offline: no vendor client, no nftables, no VPN. What is under
test is the ordering and the failure behaviour that the kill-switch invariant
depends on, which is exactly the part a live run is worst at proving.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import io
import ipaddress
import json
import os
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import tunnelboard  # noqa: F401  installs the contract source path in a bare checkout

# The agent is installed only inside driver images, so a checkout has to point at
# its source explicitly. The host application must never do this; a test may.
AGENT_SOURCE = Path(__file__).resolve().parent.parent / "drivers/agent/src"
if str(AGENT_SOURCE) not in sys.path:
    sys.path.insert(0, str(AGENT_SOURCE))

from tunnelboard_tunnel_agent.agent import (  # noqa: E402
    RECONNECT_TIMEOUT,
    RECOVERY_ATTEMPT_DELAY,
    STARTUP_TIMEOUT,
    DriverAgent,
)
from tunnelboard_tunnel_agent.bridge import LoopbackBridge  # noqa: E402
from tunnelboard_tunnel_agent.callback import (  # noqa: E402
    SUCCESS_CALLBACK_BODY,
    SUCCESS_CALLBACK_RESPONSE,
    callback_body,
)
from tunnelboard_tunnel_agent.cli import (  # noqa: E402
    command_routes,
    main as cli_main,
    read_response_fields,
)
from tunnelboard_tunnel_agent.offered_routes import (  # noqa: E402
    InterfaceAddresses,
    OfferedRouteMonitor,
)
from tunnelboard_tunnel_agent.control import ControlServer, request  # noqa: E402
from tunnelboard_tunnel_agent.firewall import (  # noqa: E402
    Firewall,
    FirewallError,
    FirewallPolicy,
    render,
    render_transaction,
)
from tunnelboard_tunnel_agent.plugin import (  # noqa: E402
    InvalidResponse,
    PluginContext,
    TunnelPlugin,
    UnsupportedProfile,
    VendorState,
    new_challenge_id,
)
from tunnelboard_tunnel_agent.redact import redact, redact_line  # noqa: E402
from tunnelboard_tunnel_agent.socks import (  # noqa: E402
    REPLY_HOST_UNREACHABLE,
    REPLY_NETWORK_UNREACHABLE,
    Socks5Proxy,
    _reply_for,
)
from tunnelboard_tunnel_agent import uot  # noqa: E402
from tunnelboard_tunnel_agent.dns_hook import (  # noqa: E402
    DEFAULT_RESOLV_CONF,
    activate,
    pushed_dns,
    reset_resolver,
    restore,
    runtime_resolver,
)
from tunnelboard_tunnel_agent.supervise import SupervisedProcess  # noqa: E402
from tunnelboard_tunnel_contract import (  # noqa: E402
    MAX_INFRASTRUCTURE_NETWORKS,
    AuthMethod,
    Challenge,
    ChallengeResponse,
    ContractError,
    DriverConfig,
    Endpoint,
    ErrorCode,
    TunnelState,
)


class DnsHookTest(unittest.TestCase):
    def test_only_valid_pushed_dns_addresses_are_accepted(self):
        environment = {
            "foreign_option_1": "dhcp-option DNS 10.20.0.10",
            "foreign_option_10": "dhcp-option DNS 10.20.0.11",
            "foreign_option_2": "dhcp-option DNS 2001:db8::53",
            "foreign_option_3": "dhcp-option DNS not-an-address",
            "foreign_option_4": "dhcp-option DOMAIN corp.internal",
            "foreign_option_5": "dhcp-option DNS 10.20.0.10",
        }

        self.assertEqual(
            pushed_dns(environment),
            ("10.20.0.10", "2001:db8::53", "10.20.0.11"),
        )

    def test_activation_and_restore_only_change_the_container_resolver(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolv_conf = root / "resolv.conf"
            backup = root / "runtime/resolv.conf.original"
            original = "nameserver 127.0.0.11\noptions ndots:0\n"
            resolv_conf.write_text(original, encoding="utf-8")

            self.assertTrue(
                activate(
                    ("10.20.0.10", "10.20.0.11"),
                    resolv_conf=resolv_conf,
                    backup=backup,
                )
            )
            self.assertEqual(
                resolv_conf.read_text(encoding="utf-8"),
                "# Managed inside this TunnelBoard driver container.\n"
                "nameserver 10.20.0.10\n"
                "nameserver 10.20.0.11\n",
            )
            self.assertTrue(restore(resolv_conf=resolv_conf, backup=backup))
            self.assertEqual(resolv_conf.read_text(encoding="utf-8"), original)
            self.assertFalse(backup.exists())

    def test_restore_is_best_effort_when_the_runtime_mount_disappears(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolv_conf = root / "etc/resolv.conf"
            backup = root / "runtime/resolv.conf.original"
            resolv_conf.parent.mkdir()
            resolv_conf.write_text("nameserver 127.0.0.11\n", encoding="utf-8")
            activate(("10.20.0.10",), resolv_conf=resolv_conf, backup=backup)
            resolv_conf.unlink()
            resolv_conf.parent.rmdir()

            self.assertFalse(restore(resolv_conf=resolv_conf, backup=backup))
            # The original is the only copy of Docker's resolver left. Losing it
            # here would leave the tunnel's nameservers for the next start.
            self.assertTrue(backup.exists())

    def test_reset_writes_the_host_default_and_discards_the_backup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolv_conf = root / "resolv.conf"
            backup = root / "runtime/resolv.conf.original"
            resolv_conf.write_text("nameserver 10.20.0.10\n", encoding="utf-8")
            backup.parent.mkdir()
            backup.write_text("nameserver 10.20.0.10\n", encoding="utf-8")

            self.assertTrue(reset_resolver(resolv_conf=resolv_conf, backup=backup))

            self.assertEqual(
                resolv_conf.read_text(encoding="utf-8"), DEFAULT_RESOLV_CONF
            )
            self.assertFalse(backup.exists())

    def test_reset_writes_the_resolver_the_runtime_really_has(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolv_conf = root / "resolv.conf"

            self.assertTrue(
                reset_resolver(
                    server="192.0.2.1",
                    resolv_conf=resolv_conf,
                    backup=root / "runtime/resolv.conf.original",
                )
            )

            content = resolv_conf.read_text(encoding="utf-8")
            self.assertIn("nameserver 192.0.2.1\n", content)
            self.assertNotIn("127.0.0.11", content)

    def _runtime_resolver(self, connection, routes: str) -> str:
        with tempfile.TemporaryDirectory() as temporary:
            proc_route = Path(temporary) / "route"
            proc_route.write_text(routes, encoding="ascii")
            with patch(
                "tunnelboard_tunnel_agent.dns_hook.socket.create_connection",
                side_effect=connection,
            ):
                return runtime_resolver(proc_route=proc_route)

    def test_a_refused_embedded_resolver_selects_the_network_gateway(self):
        # Podman: nothing listens on 127.0.0.11, and the gateway serves DNS.
        gateway = struct.unpack("=I", socket.inet_aton("192.0.2.1"))[0]
        header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
        onlink = "eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
        default = f"eth0\t00000000\t{gateway:08X}\t0003\t0\t0\t100\t00000000\n"
        self.assertEqual(
            self._runtime_resolver(ConnectionRefusedError, header + onlink + default),
            "192.0.2.1",
        )
        for routes in (header + onlink, header + "truncated\n", ""):
            with self.subTest(routes=routes):
                self.assertEqual(
                    self._runtime_resolver(ConnectionRefusedError, routes), "127.0.0.11"
                )

    def test_the_embedded_resolver_is_kept_unless_it_refuses(self):
        default = "header\neth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\n"
        for connection in ([MagicMock()], TimeoutError, OSError("unreachable")):
            with self.subTest(connection=connection):
                self.assertEqual(
                    self._runtime_resolver(connection, default), "127.0.0.11"
                )

    def test_reset_reports_a_resolver_it_cannot_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertFalse(
                reset_resolver(
                    resolv_conf=root / "missing/resolv.conf",
                    backup=root / "runtime/resolv.conf.original",
                )
            )

    def test_the_default_resolver_matches_the_one_the_host_generates(self):
        from tunnelboard.core import DEFAULT_CONTAINER_RESOLV_CONF

        self.assertEqual(DEFAULT_RESOLV_CONF, DEFAULT_CONTAINER_RESOLV_CONF)


def driver_config(**overrides) -> DriverConfig:
    values = {
        "kind": "fake-vpn",
        "client": "customer-a",
        "authentication": AuthMethod.PASSWORD,
        "endpoints": (Endpoint("203.0.113.10", 443),),
    }
    values.update(overrides)
    return DriverConfig(**values)


class RedactionTest(unittest.TestCase):
    def test_named_credentials_are_replaced_but_still_named(self):
        line = redact("username=ana password=hunter2 token: abcdef")
        self.assertNotIn("ana", line)
        self.assertNotIn("hunter2", line)
        self.assertNotIn("abcdef", line)
        self.assertIn("username", line)
        self.assertIn("password", line)
        self.assertIn("token", line)

    def test_session_cookie_never_survives(self):
        self.assertNotIn(
            "9f8a7b", redact("Set-Cookie: SVPNCOOKIE=9f8a7b; path=/")
        )

    def test_a_sign_in_url_keeps_its_origin_and_loses_its_query(self):
        line = redact("opening https://vpn.example/remote/saml/start?id=abc123&x=1")
        self.assertIn("https://vpn.example/remote/saml/start", line)
        self.assertNotIn("abc123", line)

    def test_a_bearer_authorization_header_loses_its_credential(self):
        line = redact("Authorization: Bearer eyJhbGciOi.payload-part")
        self.assertNotIn("eyJhbGciOi", line)
        self.assertNotIn("payload-part", line)
        self.assertIn("Authorization", line)
        self.assertNotIn("abc", redact("sent bearer abc to the gateway"))

    def test_quoted_json_keys_are_redacted(self):
        line = redact('{"password": "two words", "user": "ana", "access_token": "xyz"}')
        self.assertNotIn("two words", line)
        self.assertNotIn("ana", line)
        self.assertNotIn("xyz", line)
        self.assertIn("password", line)

    def test_every_cookie_pair_is_redacted(self):
        line = redact("Cookie: theme=dark; SVPNCOOKIE=9f8a7b; gw_state=xyz")
        self.assertNotIn("9f8a7b", line)
        self.assertNotIn("xyz", line)
        self.assertIn("Cookie", line)

    def test_a_multi_word_password_is_redacted_whole(self):
        line = redact("password=correct horse battery user=ana")
        for word in ("correct", "horse", "battery", "ana"):
            self.assertNotIn(word, line)
        self.assertIn("user", line)

    def test_a_relative_url_loses_its_query(self):
        line = redact("GET /auth/callback?code=abc123&state=s1 HTTP/1.1")
        self.assertIn("/auth/callback", line)
        self.assertNotIn("abc123", line)
        self.assertNotIn("s1", line)
        self.assertIn("HTTP/1.1", line)

    def test_ordinary_text_is_left_alone(self):
        text = "tunnel is up on tun0; peer 198.51.100.20:51820 is connected"
        self.assertEqual(redact(text), text)

    def test_long_opaque_blobs_are_dropped(self):
        self.assertNotIn("A" * 80, redact("assertion " + "A" * 80))

    def test_lines_are_flattened_and_bounded(self):
        self.assertEqual(redact_line("a\nb\tc"), "a b c")
        # A long run of word characters is treated as an opaque blob first, so the
        # bound is exercised with text that survives redaction.
        self.assertEqual(len(redact_line("word " * 400)), 500)

    def test_an_accidental_argument_in_a_line_does_not_leak(self):
        rendered = redact_line("openfortivpn --password=hunter2")
        self.assertNotIn("hunter2", rendered)


class ProcessSupervisionTest(unittest.IsolatedAsyncioTestCase):
    async def test_an_explicit_descriptor_is_inherited_by_the_vendor_process(self):
        lines: list[str] = []
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b"descriptor-ok")
        finally:
            os.close(write_fd)
        process = SupervisedProcess(
            [
                sys.executable,
                "-c",
                "import os,sys; print(os.read(int(sys.argv[1]), 32).decode())",
                str(read_fd),
            ],
            pass_fds=(read_fd,),
            on_line=lines.append,
        )
        try:
            await process.start()
        finally:
            os.close(read_fd)
        self.assertEqual(await process.wait(), 0)
        for _ in range(10):
            if lines:
                break
            await asyncio.sleep(0)
        await process.stop()
        self.assertEqual(lines, ["descriptor-ok"])


    async def test_a_failing_line_handler_does_not_stop_the_output_pump(self):
        lines: list[str] = []

        def handler(line: str) -> None:
            if line == "first":
                raise RuntimeError("a classifier bug")
            lines.append(line)

        process = SupervisedProcess(
            [sys.executable, "-c", "print('first'); print('second')"],
            on_line=handler,
        )
        await process.start()
        await process.wait()
        await _until(lambda: not process.running)
        await process.stop()
        self.assertEqual(lines, ["second"])

    async def test_an_exit_is_reported_only_after_its_last_lines_are_read(self):
        # A vendor's final line says why it exited. Reporting the exit before that
        # line is classified turns a rejected sign-in into a generic process failure.
        lines: list[str] = []

        async def slow(line: str) -> None:
            await asyncio.sleep(0.05)
            lines.append(line)

        process = SupervisedProcess(
            [sys.executable, "-c", "print('progress'); print('final reason')"],
            on_line=slow,
        )
        await process.start()
        await process.wait()
        await _until(lambda: not process.running)
        self.assertEqual(lines, ["progress", "final reason"])
        await process.stop()


async def _until(condition, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not condition():
        if loop.time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.001)


class ManagementReadLoopTest(unittest.IsolatedAsyncioTestCase):
    async def test_an_over_long_line_does_not_end_state_tracking(self):
        from tunnelboard_tunnel_agent.management import ManagementClient

        reader = asyncio.StreamReader(limit=1024)
        client = ManagementClient("unused", on_password=_noop_password)
        client._reader = reader
        reader.feed_data(b">LOG:" + b"x" * 4096 + b"\n")
        reader.feed_data(b">STATE:1,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10\n")
        reader.feed_eof()
        await asyncio.wait_for(client._read_loop(), 1)
        self.assertTrue(client.connected)

    async def test_a_failing_password_handler_does_not_end_state_tracking(self):
        from tunnelboard_tunnel_agent.management import ManagementClient

        async def broken(_notice: str) -> None:
            raise RuntimeError("handler bug")

        reader = asyncio.StreamReader()
        client = ManagementClient("unused", on_password=broken)
        client._reader = reader
        reader.feed_data(b">PASSWORD:Need 'Auth' username/password\n")
        reader.feed_data(b">STATE:1,CONNECTED,SUCCESS,10.8.0.2,203.0.113.10\n")
        reader.feed_eof()
        await asyncio.wait_for(client._read_loop(), 1)
        self.assertTrue(client.connected)


async def _noop_password(_notice: str) -> None:
    return None


class FirewallRenderTest(unittest.TestCase):
    """The ruleset is a pure function, so it is verifiable on any host."""

    def test_every_chain_defaults_to_drop(self):
        ruleset = render(FirewallPolicy())
        self.assertEqual(ruleset.count("policy drop;"), 3)

    def test_the_proxy_port_is_the_only_inbound_hole_by_default(self):
        ruleset = render(FirewallPolicy(proxy_port=1080))
        self.assertIn("tcp dport 1080 accept", ruleset)

    def test_approved_endpoints_are_the_only_pre_tunnel_egress(self):
        ruleset = render(
            FirewallPolicy(endpoints=(Endpoint("203.0.113.10", 443, "tcp"),))
        )
        self.assertIn("ip daddr 203.0.113.10 tcp dport 443 accept", ruleset)
        self.assertNotIn("oifname", ruleset)

    def test_ipv6_endpoints_use_the_matching_family(self):
        ruleset = render(FirewallPolicy(endpoints=(Endpoint("2001:db8::1", 443),)))
        self.assertIn("ip6 daddr 2001:db8::1", ruleset)

    def test_the_tunnel_rule_appears_only_once_an_interface_exists(self):
        ruleset = render(FirewallPolicy(tunnel_interface="ppp0"))
        self.assertIn('oifname "ppp0" accept', ruleset)

    def test_pre_tunnel_dns_is_scoped_to_named_servers(self):
        ruleset = render(FirewallPolicy(pre_tunnel_dns=("192.0.2.53",)))
        self.assertIn("ip daddr 192.0.2.53 udp dport 53 accept", ruleset)
        self.assertIn("ip daddr 192.0.2.53 tcp dport 53 accept", ruleset)
        # Every DNS rule names its server. A bare `dport 53 accept` would be a hole
        # to any resolver on the operator's network.
        for line in ruleset.splitlines():
            if "dport 53" in line:
                self.assertIn("daddr 192.0.2.53", line)

    def test_docker_dns_matches_its_original_redirected_tuple(self):
        ruleset = render(FirewallPolicy(pre_tunnel_dns=("127.0.0.11",)))
        self.assertIn(
            "meta l4proto udp ct original ip daddr 127.0.0.11 "
            "ct original proto-dst 53 accept",
            ruleset,
        )
        self.assertIn(
            "meta l4proto tcp ct original ip daddr 127.0.0.11 "
            "ct original proto-dst 53 accept",
            ruleset,
        )
        self.assertNotIn("udp dport 21820", ruleset)

    def test_pre_tunnel_dns_requires_a_literal_address(self):
        with self.assertRaises(ValueError):
            render(FirewallPolicy(pre_tunnel_dns=("resolver.example",)))

    def test_a_vendor_callback_port_is_inbound_only(self):
        ruleset = render(FirewallPolicy(extra_inbound_ports=(8020,)))
        input_chain, output_chain = ruleset.split("chain output")
        self.assertIn("tcp dport 8020 accept", input_chain)
        self.assertNotIn("8020", output_chain)

    def test_the_transaction_replaces_the_table_atomically(self):
        transaction = render_transaction(FirewallPolicy())
        self.assertTrue(transaction.startswith("add table inet tunnelboard\ndelete table"))


class RecordingFirewall(Firewall):
    """A firewall that records transactions instead of programming a kernel."""

    def __init__(self, *, fail_on: int | None = None) -> None:
        super().__init__()
        self.transactions: list[str] = []
        self.queries = 0
        self.loaded = True
        self._fail_on = fail_on

    def available(self) -> bool:
        return True

    async def _run(self, ruleset: str) -> None:
        self.transactions.append(ruleset)
        if self._fail_on is not None and len(self.transactions) == self._fail_on:
            raise FirewallError("simulated transaction failure")

    async def _run_output(self, arguments):
        self.queries += 1
        if not self.loaded:
            raise FirewallError("table not found")
        return "table inet tunnelboard { chain output { policy drop; } }"


class FirewallSpawnFailureTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_query_that_cannot_spawn_is_a_firewall_error(self):
        # Descriptor exhaustion makes the spawn itself fail. That must stay inside
        # the kill-switch check, which fails closed, instead of killing the agent.
        firewall = Firewall(binary="/nonexistent/tunnelboard-nft")
        firewall._installed = True
        self.assertFalse(await firewall.active())
        with self.assertRaises(FirewallError):
            await firewall._run("")


class OpenFileLimitTest(unittest.TestCase):
    def test_the_soft_limit_is_raised_to_the_hard_limit(self):
        from tunnelboard_tunnel_agent import cli

        resource = Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
        resource.getrlimit.return_value = (1024, 1048576)
        with patch.object(cli, "resource", resource):
            cli.raise_open_file_limit()
        resource.setrlimit.assert_called_once_with(7, (cli.OPEN_FILE_TARGET, 1048576))

    def test_a_refused_limit_change_is_not_fatal(self):
        from tunnelboard_tunnel_agent import cli

        resource = Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
        resource.getrlimit.return_value = (1024, 4096)
        resource.setrlimit.side_effect = ValueError("not permitted")
        with patch.object(cli, "resource", resource):
            cli.raise_open_file_limit()


class FirewallTransitionTest(unittest.IsolatedAsyncioTestCase):
    async def test_dynamic_transport_holes_replace_atomically_without_losing_state(self):
        firewall = RecordingFirewall()
        await firewall.apply(
            FirewallPolicy(
                endpoints=(Endpoint("203.0.113.10", 443),),
                tunnel_interface="pangolin",
            )
        )
        await firewall.replace_endpoints(
            (
                Endpoint("203.0.113.10", 443),
                Endpoint("198.51.100.20", 21820, "udp"),
            )
        )
        self.assertIn("198.51.100.20 udp dport 21820", firewall.transactions[-1])
        self.assertIn('oifname "pangolin"', firewall.transactions[-1])

    async def test_widening_to_the_tunnel_keeps_the_endpoint_holes(self):
        firewall = RecordingFirewall()
        await firewall.apply(
            FirewallPolicy(endpoints=(Endpoint("203.0.113.10", 443),))
        )
        await firewall.allow_tunnel("ppp0")
        self.assertIn("203.0.113.10", firewall.transactions[-1])
        self.assertIn('oifname "ppp0"', firewall.transactions[-1])

    async def test_widening_drops_the_pre_tunnel_dns_hole(self):
        firewall = RecordingFirewall()
        await firewall.apply(FirewallPolicy(pre_tunnel_dns=("192.0.2.53",)))
        await firewall.allow_tunnel("tun0")
        self.assertNotIn("192.0.2.53", firewall.transactions[-1])
        await firewall.replace_endpoints((Endpoint("203.0.113.10", 443),))
        self.assertNotIn("192.0.2.53", firewall.transactions[-1])

    async def test_revoking_reopens_the_pre_tunnel_dns_hole_for_a_reconnect(self):
        # A resolver outside the loopback interface is unreachable without it, so
        # a reconnect could not resolve its gateway again.
        firewall = RecordingFirewall()
        await firewall.apply(FirewallPolicy(pre_tunnel_dns=("192.0.2.53",)))
        await firewall.allow_tunnel("tun0")
        await firewall.revoke_tunnel()
        self.assertIn("ip daddr 192.0.2.53 udp dport 53", firewall.transactions[-1])
        self.assertNotIn("oifname", firewall.transactions[-1])

    async def test_revoking_narrows_back_and_removes_the_tunnel_rule(self):
        firewall = RecordingFirewall()
        await firewall.apply(FirewallPolicy())
        await firewall.allow_tunnel("tun0")
        await firewall.revoke_tunnel()
        self.assertNotIn("oifname", firewall.transactions[-1])
        self.assertIsNone(firewall._policy.tunnel_interface)

    async def test_a_failed_transaction_leaves_the_previous_policy_recorded(self):
        firewall = RecordingFirewall(fail_on=2)
        await firewall.apply(FirewallPolicy())
        with self.assertRaises(FirewallError):
            await firewall.allow_tunnel("tun0")
        self.assertIsNone(firewall._policy.tunnel_interface)

    async def test_the_tunnel_cannot_be_allowed_before_a_base_policy(self):
        with self.assertRaises(FirewallError):
            await RecordingFirewall().allow_tunnel("tun0")

    async def test_activity_is_verified_against_the_kernel_not_our_own_flag(self):
        firewall = RecordingFirewall()
        await firewall.apply(FirewallPolicy())
        self.assertTrue(await firewall.active())
        firewall.loaded = False
        self.assertFalse(await firewall.active())


async def _socks_connect(
    port: int, host: str, target_port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    assert await reader.readexactly(2) == b"\x05\x00"
    encoded = host.encode("ascii")
    writer.write(b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded)
    writer.write(target_port.to_bytes(2, "big"))
    await writer.drain()
    reply = await reader.readexactly(10)
    assert reply[0] == 5, reply
    if reply[1] != 0:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
        raise ConnectionError(f"SOCKS5 reply code {reply[1]}")
    return reader, writer


class LoopbackBridgeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.lines: list[str] = []
        self.bridge = LoopbackBridge(
            self.port, address="::1", logger=self.lines.append
        )
        self.target: asyncio.AbstractServer | None = None
        await self.bridge.start()

    async def asyncTearDown(self) -> None:
        await self.bridge.stop()
        if self.target is not None:
            self.target.close()
            await self.target.wait_closed()

    @staticmethod
    async def _echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while chunk := await reader.read(4096):
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()

    @staticmethod
    async def _respond(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            await reader.read(4096)
            writer.write(b"vendor response")
            await writer.drain()
        finally:
            writer.close()

    async def test_a_callback_waits_for_the_vendor_listener(self):
        reader, writer = await asyncio.open_connection("::1", self.port)
        writer.write(b"callback")
        await writer.drain()

        # The published bridge must exist before the vendor starts. A request in
        # this window is retained until the loopback-only listener appears.
        await asyncio.sleep(0.1)
        self.target = await asyncio.start_server(
            self._echo, "127.0.0.1", self.port
        )

        self.assertEqual(await asyncio.wait_for(reader.readexactly(8), 1), b"callback")
        writer.close()
        await writer.wait_closed()

    async def test_auxiliary_requests_after_a_one_shot_callback_are_silent(self):
        self.target = await asyncio.start_server(
            self._echo, "127.0.0.1", self.port
        )
        reader, writer = await asyncio.open_connection("::1", self.port)
        writer.write(b"callback")
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(8), 1), b"callback")
        writer.close()
        await writer.wait_closed()

        self.target.close()
        await self.target.wait_closed()
        self.target = None
        auxiliary_reader, auxiliary_writer = await asyncio.open_connection(
            "::1", self.port
        )
        auxiliary_writer.write(b"GET /favicon.ico HTTP/1.0\r\n\r\n")
        await auxiliary_writer.drain()
        self.assertEqual(await asyncio.wait_for(auxiliary_reader.read(), 1), b"")
        auxiliary_writer.close()
        await auxiliary_writer.wait_closed()
        self.assertFalse(any("session ended" in line for line in self.lines))

    async def test_stopping_drops_a_connection_accepted_just_before_it(self):
        reader, writer = await asyncio.open_connection("::1", self.port)
        await asyncio.wait_for(self.bridge.stop(), 1)
        self.assertFalse(self.bridge.listening)
        # A vendor listener that appears afterwards must not receive it.
        self.target = await asyncio.start_server(self._echo, "127.0.0.1", self.port)
        writer.write(b"late")
        with contextlib.suppress(OSError):
            await writer.drain()
        self.assertTrue(await _dropped(reader))
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    async def test_a_vendor_callback_response_can_be_replaced_after_delivery(self):
        await self.bridge.stop()
        self.bridge = LoopbackBridge(
            self.port,
            address="::1",
            response_transform=lambda response: (
                b"shared page" if response == b"vendor response" else response
            ),
        )
        await self.bridge.start()
        self.target = await asyncio.start_server(
            self._respond, "127.0.0.1", self.port
        )

        reader, writer = await asyncio.open_connection("::1", self.port)
        writer.write(b"GET /callback HTTP/1.1\r\n\r\n")
        await writer.drain()

        self.assertEqual(await asyncio.wait_for(reader.read(), 1), b"shared page")
        writer.close()
        await writer.wait_closed()


class CallbackPageTest(unittest.TestCase):
    def test_the_shared_success_page_does_not_promise_browser_control(self):
        self.assertIn(b"You can close this tab", SUCCESS_CALLBACK_BODY)
        self.assertIn("Você pode fechar esta aba".encode(), SUCCESS_CALLBACK_BODY)
        self.assertNotIn(b"class=brand", SUCCESS_CALLBACK_BODY)
        self.assertNotIn(b">TB<", SUCCESS_CALLBACK_BODY)
        self.assertNotIn(b"window.close", SUCCESS_CALLBACK_BODY)
        self.assertTrue(SUCCESS_CALLBACK_RESPONSE.endswith(SUCCESS_CALLBACK_BODY))

    def test_callback_outcomes_are_allowlisted(self):
        self.assertIn(b"Return to TunnelBoard", callback_body("failed"))
        self.assertIn(b"document.title=", callback_body("completed"))
        self.assertIn(b"prefers-color-scheme:dark", callback_body("completed"))
        self.assertIn(b"data-outcome=completed", callback_body("completed"))
        self.assertIn("Acesso concluído".encode(), callback_body("completed"))
        with self.assertRaises(ValueError):
            callback_body("vendor-output")


class Socks5ProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.echo = await asyncio.start_server(self._echo, "127.0.0.1", 0)
        self.echo_port = self.echo.sockets[0].getsockname()[1]
        self.lines: list[str] = []
        self.proxy = Socks5Proxy(
            port=self._free_port(), host="127.0.0.1", logger=self.lines.append
        )
        await self.proxy.start()
        self.lines.clear()

    async def asyncTearDown(self) -> None:
        await self.proxy.stop()
        self.echo.close()
        await self.echo.wait_closed()

    @staticmethod
    def _free_port() -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    @staticmethod
    async def _echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while chunk := await reader.read(4096):
                writer.write(chunk)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    async def test_stopping_drops_a_connection_accepted_just_before_it(self):
        # The handler task of a just-accepted connection has not run yet, so it is
        # not tracked. Stopping must neither wait on it nor let it serve afterwards.
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        await asyncio.wait_for(self.proxy.stop(), 1)
        self.assertFalse(self.proxy.listening)
        writer.write(b"\x05\x01\x00")
        with contextlib.suppress(OSError):
            await writer.drain()
        self.assertTrue(await _dropped(reader))
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    async def test_a_connect_request_relays_both_directions(self):
        reader, writer = await _socks_connect(
            self.proxy.port, "127.0.0.1", self.echo_port
        )
        writer.write(b"ping")
        await writer.drain()
        self.assertEqual(await reader.readexactly(4), b"ping")
        writer.close()

    async def udp_echo(self, *, ipv6=False):
        loop = asyncio.get_running_loop()
        datagram = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        datagram.setblocking(False)
        try:
            datagram.bind(("::1" if ipv6 else "127.0.0.1", 0))
        except OSError:
            datagram.close()
            self.skipTest("IPv6 loopback is unavailable")

        async def echo():
            while True:
                data, peer = await loop.sock_recvfrom(datagram, 65535)
                await loop.sock_sendto(datagram, data, peer)

        task = asyncio.create_task(echo())

        async def cleanup():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            datagram.close()

        self.addAsyncCleanup(cleanup)
        return datagram.getsockname()[1]

    async def uot_connect(self, destination, *, connected=True):
        reader, writer = await _socks_connect(self.proxy.port, uot.MAGIC_ADDRESS, 0)
        writer.write(bytes([int(connected)]) + destination)
        await writer.drain()
        self.addCleanup(writer.close)
        return reader, writer

    async def test_udp_connect_preserves_datagram_boundaries_and_empty_packets(self):
        port = await self.udp_echo()
        destination = b"\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big")
        reader, writer = await self.uot_connect(destination)
        for data in (b"first", b"", b"second" * 200):
            writer.write(len(data).to_bytes(2, "big") + data)
            await writer.drain()
            size = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 1), "big")
            self.assertEqual(await asyncio.wait_for(reader.readexactly(size), 1), data)

    async def test_udp_non_connect_supports_multiple_peers_and_domain_destinations(self):
        reader, writer = await self.uot_connect(b"\x01" + b"\x00" * 6, connected=False)
        for domain in (False, True):
            port = await self.udp_echo()
            address = b"\x02\x09localhost" if domain else b"\x00\x7f\x00\x00\x01"
            # Keep this fixture independent of the host's localhost address ordering.
            with patch.object(asyncio.get_running_loop(), "getaddrinfo", return_value=[
                (socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP, "", ("127.0.0.1", port))
            ]):
                writer.write(address + port.to_bytes(2, "big") + b"\x00\x04ping")
                await writer.drain()
                header = await asyncio.wait_for(reader.readexactly(7), 1)
                self.assertEqual(header, b"\x00\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
                self.assertEqual(await asyncio.wait_for(reader.readexactly(6), 1), b"\x00\x04ping")

    async def test_udp_connect_supports_ipv6(self):
        port = await self.udp_echo(ipv6=True)
        reader, writer = await self.uot_connect(b"\x04" + socket.inet_pton(socket.AF_INET6, "::1") + port.to_bytes(2, "big"))
        writer.write(b"\x00\x04ipv6")
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(6), 1), b"\x00\x04ipv6")

    async def test_tunnel_loss_closes_udp_sessions_and_their_sockets(self):
        port = await self.udp_echo()
        reader, writer = await self.uot_connect(b"\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
        opened = []
        original = socket.socket

        def record(*args, **kwargs):
            result = original(*args, **kwargs)
            opened.append(result)
            return result

        with patch.object(uot.socket, "socket", side_effect=record):
            writer.write(b"\x00\x04ping")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(6), 1), b"\x00\x04ping")
        await self.proxy.stop()
        self.assertEqual(await asyncio.wait_for(reader.read(), 1), b"")
        self.assertTrue(opened)
        self.assertTrue(all(sock.fileno() == -1 for sock in opened))
        self.assertFalse(self.proxy._sessions)

    async def test_malformed_udp_request_is_closed_without_resolving_it(self):
        with patch.object(asyncio.get_running_loop(), "getaddrinfo") as resolve:
            reader, writer = await self.uot_connect(b"\x09")
            self.assertEqual(await asyncio.wait_for(reader.read(), 1), b"")
            resolve.assert_not_called()

    async def test_udp_destination_limit_closes_the_session(self):
        reader, writer = await self.uot_connect(b"\x01" + b"\x00" * 6, connected=False)
        with patch.object(uot, "MAX_DESTINATIONS", 0):
            writer.write(b"\x00\x7f\x00\x00\x01\x00\x50\x00\x04ping")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.read(), 1), b"")

    async def test_pinned_sing_box_forwards_udp_through_the_agent(self):
        from tunnelboard.app_paths import DEFAULT_PATHS

        binary = DEFAULT_PATHS.bundled_sing_box
        if not binary.is_file():
            self.skipTest("checkout sing-box resources are not prepared")
        loop = asyncio.get_running_loop()
        echo_port = await self.udp_echo()
        # A direct loopback UDP inbound exercises the real UoT encoder without TUN.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            inbound_port = probe.getsockname()[1]
        configuration = {
            "log": {"disabled": True},
            "inbounds": [{
                "type": "direct", "listen": "127.0.0.1", "listen_port": inbound_port,
                "network": "udp", "override_address": "127.0.0.1", "override_port": echo_port,
            }],
            "outbounds": [{
                "type": "socks", "tag": "vpn-test", "server": "127.0.0.1",
                "server_port": self.proxy.port, "version": "5",
                "udp_over_tcp": {"enabled": True, "version": 2},
            }],
            "route": {"final": "vpn-test"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "config.json"
            config.write_text(json.dumps(configuration))
            process = await asyncio.create_subprocess_exec(
                str(binary), "run", "-c", str(config),
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
            )
            datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            datagram.setblocking(False)
            try:
                for _ in range(30):
                    if process.returncode is not None:
                        self.fail((await process.stderr.read()).decode())
                    await loop.sock_sendto(datagram, b"udp-through-sing-box", ("127.0.0.1", inbound_port))
                    try:
                        data, _peer = await asyncio.wait_for(loop.sock_recvfrom(datagram, 1024), 0.1)
                    except asyncio.TimeoutError:
                        continue
                    self.assertEqual(data, b"udp-through-sing-box")
                    break
                else:
                    self.fail("sing-box did not relay the UDP datagram")
            finally:
                datagram.close()
                if process.returncode is None:
                    process.terminate()
                await asyncio.wait_for(process.communicate(), 3)

    async def test_an_unreachable_target_is_answered_not_dropped(self):
        with self.assertRaises(ConnectionError):
            await _socks_connect(self.proxy.port, "127.0.0.1", self._free_port())

    async def test_resolution_and_route_errors_have_portable_socks_replies(self):
        self.assertEqual(
            _reply_for(socket.gaierror(socket.EAI_AGAIN, "temporary DNS failure")),
            REPLY_HOST_UNREACHABLE,
        )
        self.assertEqual(
            _reply_for(OSError(errno.EHOSTUNREACH, "host unreachable")),
            REPLY_HOST_UNREACHABLE,
        )
        self.assertEqual(
            _reply_for(OSError(errno.ENETUNREACH, "network unreachable")),
            REPLY_NETWORK_UNREACHABLE,
        )

    async def test_stopping_drops_connections_that_were_already_established(self):
        reader, writer = await _socks_connect(
            self.proxy.port, "127.0.0.1", self.echo_port
        )
        writer.write(b"before-stop")
        self.assertEqual(await reader.readexactly(11), b"before-stop")
        self.assertTrue(self.proxy.listening)

        await self.proxy.stop()

        self.assertFalse(self.proxy.listening)
        # The firewall alone would leave this hanging; closing the endpoint is what
        # makes an already-negotiated tunnelled connection stop working.
        writer.write(b"after-stop")
        with self.assertRaises((asyncio.IncompleteReadError, ConnectionError, OSError)):
            await asyncio.wait_for(reader.readexactly(1), timeout=2)
        writer.close()

    async def test_sessions_beyond_the_cap_are_dropped(self):
        self.proxy.max_sessions = 1
        reader, writer = await _socks_connect(
            self.proxy.port, "127.0.0.1", self.echo_port
        )
        extra_reader, extra_writer = await asyncio.open_connection(
            "127.0.0.1", self.proxy.port
        )
        extra_writer.write(b"\x05\x01\x00")
        with contextlib.suppress(OSError):
            await extra_writer.drain()
        self.assertTrue(await _dropped(extra_reader))
        # The session within the cap is untouched.
        writer.write(b"ping")
        self.assertEqual(await reader.readexactly(4), b"ping")
        for stream in (writer, extra_writer):
            stream.close()

    async def test_a_half_closed_relay_ends_once_it_goes_idle(self):
        silent_reads: list[bytes] = []

        async def silent(target_reader, target_writer):
            # Reads the client's EOF and then neither answers nor closes.
            silent_reads.append(await target_reader.read())
            await asyncio.sleep(30)

        server = await asyncio.start_server(silent, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            with patch("tunnelboard_tunnel_agent.socks.HALF_CLOSE_IDLE", 0.1):
                reader, writer = await _socks_connect(self.proxy.port, "127.0.0.1", port)
                writer.write_eof()
                self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")
            self.assertEqual(silent_reads, [b""])
            writer.close()
        finally:
            server.close()
            for task in asyncio.all_tasks():
                if task is not asyncio.current_task() and "silent" in repr(task.get_coro()):
                    task.cancel()

    async def test_an_unsupported_command_is_refused_cleanly(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        await reader.readexactly(2)
        writer.write(b"\x05\x02\x00\x01\x7f\x00\x00\x01\x00\x50")  # BIND
        await writer.drain()
        self.assertEqual((await reader.readexactly(10))[1], 0x07)
        writer.close()

    async def test_clean_eof_after_method_selection_is_not_logged(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        self.assertEqual(await reader.readexactly(2), b"\x05\x00")

        writer.close()
        await writer.wait_closed()
        while self.proxy._sessions:
            await asyncio.sleep(0)

        self.assertEqual(self.lines, [])

    async def test_partial_request_before_eof_is_logged(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.proxy.port)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        self.assertEqual(await reader.readexactly(2), b"\x05\x00")
        writer.write(b"\x05\x01")
        await writer.drain()

        writer.close()
        await writer.wait_closed()
        while self.proxy._sessions:
            await asyncio.sleep(0)

        self.assertEqual(len(self.lines), 1)
        self.assertIn("2 bytes read on a total of 4 expected bytes", self.lines[0])


class FakePlugin(TunnelPlugin):
    """A vendor stand-in whose state the test drives directly."""

    kind = "fake-vpn"
    auth_methods = (AuthMethod.PASSWORD, AuthMethod.SAML)

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self.next_state = VendorState(TunnelState.CONNECTING)
        self.started = False
        self.stopped = False
        self.answers: list[ChallengeResponse] = []
        self.reject = False
        self.recovery_attempts = 0
        self.recovery_supported = True

    async def start(self) -> None:
        self.started = True

    async def observe(self) -> VendorState:
        return self.next_state

    async def submit_auth(self, response: ChallengeResponse) -> None:
        if self.reject:
            raise ValueError("the gateway rejected these credentials")
        self.answers.append(response)

    async def recover(self) -> bool:
        self.recovery_attempts += 1
        return self.recovery_supported

    async def stop(self) -> None:
        self.stopped = True


class FakeProxy:
    def __init__(self) -> None:
        self.port = 1080
        self.listening = False
        self.events: list[str] = []

    async def start(self) -> None:
        self.listening = True
        self.events.append("start")

    async def stop(self) -> None:
        if self.listening:
            self.events.append("stop")
        self.listening = False


async def _dropped(reader: asyncio.StreamReader) -> bool:
    """Whether the peer closed or reset the connection without sending anything."""
    try:
        return await asyncio.wait_for(reader.read(), 1) == b""
    except ConnectionResetError:
        return True


class SteppingClock:
    """A loop stand-in whose time the test sets explicitly."""

    def __init__(self) -> None:
        self.now = 0.0

    def time(self) -> float:
        return self.now


class FakeControl:
    def __init__(self) -> None:
        self.started = False

    async def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.started = False


class DriverAgentTest(unittest.IsolatedAsyncioTestCase):
    def build(self, **config_overrides) -> DriverAgent:
        self.firewall = RecordingFirewall()
        self.proxy = FakeProxy()
        agent = DriverAgent(
            driver_config(**config_overrides),
            FakePlugin,
            firewall=self.firewall,
            proxy=self.proxy,  # type: ignore[arg-type]
            control=FakeControl(),  # type: ignore[arg-type]
            log_sink=lambda _line: None,
        )
        self.plugin: FakePlugin = agent.plugin  # type: ignore[assignment]
        return agent

    async def test_the_policy_is_installed_before_the_vendor_client_starts(self):
        agent = self.build()
        await agent._startup()
        self.assertTrue(self.firewall.transactions)
        self.assertTrue(self.plugin.started)
        # And the endpoint is still shut at that point.
        self.assertFalse(self.proxy.listening)

    async def test_the_default_resolver_is_written_before_the_vendor_starts(self):
        # After an unclean stop the generated resolver can still name the tunnel's
        # nameservers, which the next start cannot reach to resolve its gateway.
        order: list[str] = []
        agent = self.build()
        agent._reset_resolver = lambda: order.append("resolver") or True  # type: ignore[method-assign]
        original_start = self.plugin.start

        async def start() -> None:
            order.append("vendor")
            await original_start()

        self.plugin.start = start  # type: ignore[method-assign]
        await agent._startup()
        self.assertEqual(order, ["resolver", "vendor"])

    async def test_plugins_reset_the_resolver_through_their_context(self):
        calls: list[str] = []
        agent = self.build()
        agent._reset_resolver = lambda: calls.append("reset") or True  # type: ignore[method-assign]
        agent.context.reset_resolver()
        self.assertEqual(calls, ["reset"])

    async def test_a_resolver_that_cannot_be_reset_is_logged_not_fatal(self):
        agent = self.build()
        lines: list[str] = []
        agent._sink = lines.append  # type: ignore[assignment]
        agent._reset_resolver = lambda: False  # type: ignore[method-assign]
        await agent._startup()
        self.assertTrue(self.plugin.started)
        self.assertTrue(any("resolver" in line for line in lines))

    async def test_a_vendor_can_request_narrow_pre_tunnel_dns(self):
        agent = self.build()
        agent.context.request_pre_tunnel_dns("127.0.0.11")

        await agent._startup()

        ruleset = self.firewall.transactions[0]
        self.assertIn("ct original ip daddr 127.0.0.11", ruleset)
        self.assertIn("ct original proto-dst 53", ruleset)

    async def test_the_proxy_never_opens_without_a_kill_switch(self):
        agent = self.build()
        agent.firewall.available = lambda: False  # type: ignore[method-assign]
        with self.assertRaises(FirewallError):
            await agent._startup()
        self.assertFalse(self.proxy.listening)

    async def test_the_endpoint_opens_only_after_the_tunnel_is_up(self):
        agent = self.build()
        await agent._startup()

        await agent._cycle()
        self.assertFalse(self.proxy.listening)
        self.assertIs(agent.observation().state, TunnelState.CONNECTING)

        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        observation = agent.observation()
        self.assertTrue(self.proxy.listening)
        self.assertTrue(observation.healthy)
        self.assertEqual(observation.tunnel_interface, "tun0")
        self.assertIn('oifname "tun0"', self.firewall.transactions[-1])

    async def test_a_public_gateway_fingerprint_reaches_the_host_observation(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(
            TunnelState.CONNECTED,
            "tun0",
            gateway_certificate_sha256="a" * 64,
        )

        await agent._cycle()

        self.assertEqual(agent.observation().gateway_certificate_sha256, "a" * 64)

    async def test_vendor_discovered_transport_endpoints_join_the_base_policy(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(
            TunnelState.CONNECTING,
            transport_endpoints=(Endpoint("198.51.100.20", 21820, "udp"),),
        )

        await agent._cycle()

        ruleset = self.firewall.transactions[-1]
        self.assertIn("203.0.113.10 tcp dport 443", ruleset)
        self.assertIn("198.51.100.20 udp dport 21820", ruleset)
        self.assertFalse(self.proxy.listening)

    async def test_connected_without_an_interface_is_not_connected(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, None)
        await agent._cycle()
        self.assertFalse(self.proxy.listening)
        self.assertIs(agent.observation().state, TunnelState.CONNECTING)

    async def test_losing_the_tunnel_closes_the_endpoint_before_anything_else(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()

        self.assertFalse(self.proxy.listening)
        self.assertEqual(self.proxy.events, ["start", "stop"])
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)
        self.assertNotIn("oifname", self.firewall.transactions[-1])

    async def test_a_reconnecting_tunnel_keeps_its_container_and_credentials(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()
        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.DEGRADED)
        self.assertIs(observation.error_code, ErrorCode.TUNNEL_LOST)
        self.assertEqual(observation.message_code, "driver.state.reconnecting")
        self.assertEqual(observation.restart_count, 1)
        self.assertFalse(agent._stopping.is_set())

        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.CONNECTED)
        self.assertEqual(agent.observation().restart_count, 1)

        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()
        self.assertEqual(agent.observation().restart_count, 2)

    async def test_a_lost_tunnel_requests_one_in_process_recovery_after_the_grace(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()
        self.assertEqual(self.plugin.recovery_attempts, 0)

        agent._reconnect_started_at = (
            agent._clock().time() - RECOVERY_ATTEMPT_DELAY
        )
        await agent._cycle()
        await agent._cycle()

        self.assertEqual(self.plugin.recovery_attempts, 1)
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)
        self.assertFalse(agent._stopping.is_set())

        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()
        agent._reconnect_started_at = (
            agent._clock().time() - RECOVERY_ATTEMPT_DELAY
        )
        await agent._cycle()
        self.assertEqual(self.plugin.recovery_attempts, 2)

    async def test_a_reconnect_that_exceeds_the_timeout_is_fatal(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        agent._reconnect_started_at = agent._clock().time() - 91
        await agent._cycle()

        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.FAILED)
        self.assertIs(observation.error_code, ErrorCode.TUNNEL_LOST)

    async def test_session_retries_survive_a_long_outage_and_recover_with_socks_closed(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.plugin.next_state = VendorState(TunnelState.CONNECTING, retrying=True)
        await agent._cycle()
        agent._reconnect_started_at = agent._clock().time() - 600
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)
        self.assertFalse(agent.observation().healthy)
        self.assertFalse(self.proxy.listening)
        self.assertFalse(agent._stopping.is_set())
        self.assertEqual(self.plugin.recovery_attempts, 0)
        self.assertNotIn("oifname", self.firewall.transactions[-1])

        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.assertTrue(agent.observation().healthy)
        self.assertEqual(agent.observation().restart_count, 1)

    async def test_session_retries_extend_the_startup_deadline(self):
        agent = self.build()
        await agent._startup()
        agent._clock = Mock(return_value=Mock(time=Mock(side_effect=[0, 181])))
        self.plugin.next_state = VendorState(TunnelState.CONNECTING, retrying=True)
        cycle = agent._cycle

        async def final_cycle():
            await cycle()
            agent._stopping.set()

        agent._cycle = final_cycle
        await agent._supervise()
        self.assertIs(agent.observation().state, TunnelState.CONNECTING)
        self.assertFalse(self.proxy.listening)

    async def test_the_startup_deadline_restarts_after_the_operator_answers(self):
        # An operator who takes longer than the startup bound to answer must not see
        # the tunnel fail on the very next cycle with the answer already spent.
        agent = self.build(authentication=AuthMethod.SAML)
        await agent._startup()
        clock = SteppingClock()
        agent._clock = lambda: clock  # type: ignore[assignment]
        challenge = Challenge(
            new_challenge_id(),
            AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=900,
        )
        script = [
            (0, VendorState(TunnelState.AUTH_REQUIRED, challenge=challenge)),
            (STARTUP_TIMEOUT + 20, VendorState(TunnelState.AUTH_REQUIRED, challenge=challenge)),
            (STARTUP_TIMEOUT + 21, VendorState(TunnelState.CONNECTING)),
            (STARTUP_TIMEOUT + 60, VendorState(TunnelState.CONNECTING)),
        ]
        cycle = agent._cycle

        async def scripted_cycle():
            moment, state = script.pop(0)
            clock.now = moment
            self.plugin.next_state = state
            await cycle()
            if not script:
                agent._stopping.set()

        agent._cycle = scripted_cycle  # type: ignore[method-assign]
        with patch("tunnelboard_tunnel_agent.agent.POLL_INTERVAL", 0):
            await agent._supervise()

        self.assertIs(agent.observation().state, TunnelState.CONNECTING)
        self.assertIs(agent.observation().error_code, ErrorCode.NONE)

    async def test_the_restarted_startup_deadline_still_bounds_the_tunnel(self):
        agent = self.build(authentication=AuthMethod.SAML)
        await agent._startup()
        clock = SteppingClock()
        agent._clock = lambda: clock  # type: ignore[assignment]
        challenge = Challenge(
            new_challenge_id(),
            AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=900,
        )
        script = [
            (0, VendorState(TunnelState.AUTH_REQUIRED, challenge=challenge)),
            (200, VendorState(TunnelState.CONNECTING)),
            (200 + STARTUP_TIMEOUT + 1, VendorState(TunnelState.CONNECTING)),
        ]
        cycle = agent._cycle

        async def scripted_cycle():
            moment, state = script.pop(0)
            clock.now = moment
            self.plugin.next_state = state
            await cycle()
            if not script:
                agent._stopping.set()

        agent._cycle = scripted_cycle  # type: ignore[method-assign]
        with patch("tunnelboard_tunnel_agent.agent.POLL_INTERVAL", 0):
            await agent._supervise()

        self.assertIs(agent.observation().error_code, ErrorCode.TUNNEL_SETUP_FAILED)

    async def test_retry_flag_cannot_override_a_terminal_authentication_failure(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.plugin.next_state = VendorState(
            TunnelState.FAILED, error_code=ErrorCode.CREDENTIALS_REJECTED, retrying=True
        )
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.FAILED)
        self.assertFalse(agent._vendor_retrying)
        self.assertFalse(self.proxy.listening)

    async def test_session_retries_do_not_bypass_a_failed_firewall_update(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.plugin.next_state = VendorState(TunnelState.CONNECTING, retrying=True)
        await agent._cycle()
        self.assertFalse(self.proxy.listening)
        self.firewall.loaded = False
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.FAILED)
        self.assertIs(agent.observation().error_code, ErrorCode.KILLSWITCH_FAILED)
        self.assertFalse(self.proxy.listening)

    async def test_kill_switch_loss_is_immediately_fatal_and_never_debounced(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.assertTrue(self.proxy.listening)

        self.firewall.loaded = False
        await agent._cycle()

        observation = agent.observation()
        self.assertFalse(self.proxy.listening)
        self.assertIs(observation.state, TunnelState.FAILED)
        self.assertIs(observation.error_code, ErrorCode.KILLSWITCH_FAILED)

    async def test_an_unreachable_internal_target_keeps_the_endpoint_closed(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        agent = self.build(internal_probe=("127.0.0.1", closed_port))
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.assertFalse(self.proxy.listening)
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)

    async def test_an_internal_probe_that_never_recovers_is_bounded(self):
        target = await asyncio.start_server(lambda _r, w: w.close(), "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        agent = self.build(internal_probe=("127.0.0.1", port))
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.assertTrue(self.proxy.listening)
        target.close()
        await target.wait_closed()

        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        self.assertIs(agent.observation().state, TunnelState.DEGRADED)
        self.assertFalse(agent._stopping.is_set())

        agent._reconnect_started_at = agent._clock().time() - RECONNECT_TIMEOUT
        await agent._cycle()
        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.FAILED)
        self.assertIs(observation.error_code, ErrorCode.TUNNEL_SETUP_FAILED)
        self.assertFalse(self.proxy.listening)

    async def test_a_broken_plugin_fails_closed(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        async def explode() -> VendorState:
            raise RuntimeError("vendor library crashed")

        self.plugin.observe = explode  # type: ignore[method-assign]
        await agent._cycle()
        self.assertFalse(self.proxy.listening)
        self.assertIs(agent.observation().error_code, ErrorCode.VENDOR_PROCESS_FAILED)

    async def test_shutdown_closes_the_proxy_before_stopping_the_tunnel(self):
        agent = self.build()
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()

        order: list[str] = []
        original_stop = self.proxy.stop

        async def track_proxy_stop() -> None:
            order.append("proxy")
            await original_stop()

        async def track_plugin_stop() -> None:
            order.append("plugin")

        self.proxy.stop = track_proxy_stop  # type: ignore[method-assign]
        self.plugin.stop = track_plugin_stop  # type: ignore[method-assign]
        await agent._shutdown()

        self.assertEqual(order, ["proxy", "plugin"])
        self.assertFalse(self.firewall.installed)

    async def test_shutdown_does_not_wait_forever_for_a_vendor_plugin(self):
        agent = self.build()

        async def blocked_stop() -> None:
            await asyncio.Event().wait()

        self.plugin.stop = blocked_stop  # type: ignore[method-assign]
        with patch("tunnelboard_tunnel_agent.agent.PLUGIN_STOP_TIMEOUT", 0.01):
            await asyncio.wait_for(agent._shutdown(), timeout=0.1)

        self.assertFalse(self.firewall.installed)
        self.assertIs(agent.observation().state, TunnelState.STOPPED)

    async def test_an_operator_action_failure_does_not_restart_the_container(self):
        agent = self.build()
        self.plugin.next_state = VendorState(
            TunnelState.FAILED,
            error_code=ErrorCode.CERTIFICATE_REJECTED,
            message_code="driver.error.certificate_rejected",
        )
        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.01):
            self.assertEqual(await agent.run(), 0)

    async def test_an_invalid_configuration_is_typed_and_not_restarted(self):
        agent = self.build()

        def invalid(_config):
            raise ValueError("options.gateway is not a valid host name")

        self.plugin.validate = invalid  # type: ignore[method-assign]
        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.01):
            self.assertEqual(await agent.run(), 0)
        self.assertIs(agent.observation().error_code, ErrorCode.CONFIG_INVALID)
        self.assertFalse(self.plugin.started)

    async def test_an_unsupported_profile_is_typed_and_not_restarted(self):
        agent = self.build()

        async def unsupported() -> None:
            raise UnsupportedProfile("this driver runs routed TUN profiles only")

        self.plugin.prepare = unsupported  # type: ignore[method-assign]
        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.01):
            self.assertEqual(await agent.run(), 0)
        self.assertIs(agent.observation().error_code, ErrorCode.UNSUPPORTED_PROFILE)

    async def test_a_kill_switch_that_cannot_be_installed_is_typed(self):
        agent = self.build()
        agent.firewall.available = lambda: False  # type: ignore[method-assign]
        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.01):
            self.assertEqual(await agent.run(), 1)
        self.assertIs(agent.observation().error_code, ErrorCode.KILLSWITCH_FAILED)
        self.assertFalse(self.proxy.listening)

    async def test_every_failure_stays_observable_before_the_container_exits(self):
        agent = self.build()
        agent.firewall.available = lambda: False  # type: ignore[method-assign]
        seen: list[TunnelState] = []

        async def watch() -> None:
            while True:
                seen.append(agent.observation().state)
                await asyncio.sleep(0.005)

        watcher = asyncio.create_task(watch())
        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.05):
            await agent.run()
        watcher.cancel()
        self.assertGreater(seen.count(TunnelState.FAILED), 2)

    async def test_a_transient_failure_still_uses_the_bounded_restart_policy(self):
        agent = self.build()
        self.plugin.next_state = VendorState(
            TunnelState.FAILED,
            error_code=ErrorCode.ENDPOINT_UNREACHABLE,
            message_code="driver.error.endpoint_unreachable",
        )
        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.01):
            self.assertEqual(await agent.run(), 1)

    async def test_a_failure_after_interactive_auth_needs_an_explicit_retry(self):
        agent = self.build(authentication=AuthMethod.SAML)
        agent._record_challenge(
            VendorState(
                TunnelState.AUTH_REQUIRED,
                challenge=Challenge(
                    id=new_challenge_id(),
                    method=AuthMethod.SAML,
                    prompt_code="driver.auth.browser_required",
                    expires_in=180,
                ),
            )
        )
        self.plugin.next_state = VendorState(
            TunnelState.FAILED,
            error_code=ErrorCode.TUNNEL_SETUP_FAILED,
            message_code="driver.error.tunnel_setup_failed",
        )

        with patch("tunnelboard_tunnel_agent.agent.OPERATOR_FAILURE_GRACE", 0.01):
            self.assertEqual(await agent.run(), 0)


class OfferedRoutesAgentTest(unittest.IsolatedAsyncioTestCase):
    """The agent serves the offer summary in every observation and the list on request."""

    def build(self) -> DriverAgent:
        self.now = 0.0
        self.routes = tuple(
            ipaddress.ip_network(value)
            for value in ("10.20.0.0/16", "10.20.5.0/24", "100.96.128.0/24")
        )
        self.logs: list[str] = []
        self.monitor = OfferedRouteMonitor(
            clock=lambda: self.now,
            read_routes=lambda interface: self.routes if interface == "tun0" else (),
            read_addresses=lambda _interface: InterfaceAddresses(),
        )
        agent = DriverAgent(
            driver_config(),
            FakePlugin,
            firewall=RecordingFirewall(),
            proxy=FakeProxy(),  # type: ignore[arg-type]
            control=FakeControl(),  # type: ignore[arg-type]
            log_sink=self.logs.append,
            offered_routes=self.monitor,
        )
        self.plugin: FakePlugin = agent.plugin  # type: ignore[assignment]
        return agent

    async def connect(self, agent: DriverAgent) -> None:
        await agent._startup()
        self.plugin.next_state = VendorState(TunnelState.CONNECTED, "tun0")
        await agent._cycle()
        agent._refresh_offered_routes()

    async def test_an_old_observation_shape_gains_only_the_summary(self):
        agent = self.build()
        observation = agent.observation().to_dict()
        self.assertEqual(
            observation["offered_routes"],
            {
                "state": "unavailable",
                "count": 0,
                "full_tunnel": False,
                "truncated": False,
                "sha256": None,
            },
        )

    async def test_the_offer_settles_then_is_served_by_the_routes_command(self):
        agent = self.build()
        await self.connect(agent)
        self.assertEqual(agent.observation().offered_routes.state.value, "settling")
        answer = await agent._handle_control({"command": "routes"})
        self.assertEqual(answer["routes"]["state"], "settling")
        self.assertEqual(answer["routes"]["networks"], [])

        self.now = 10.0
        await agent._cycle()
        agent._refresh_offered_routes()
        summary = agent.observation().offered_routes
        self.assertEqual(summary.state.value, "ready")
        self.assertEqual(summary.count, 2)
        answer = await agent._handle_control({"command": "routes"})
        self.assertTrue(answer["ok"])
        self.assertEqual(
            answer["routes"]["networks"], ["10.20.0.0/16", "100.96.128.0/24"]
        )
        self.assertEqual(answer["routes"]["covered"], ["10.20.5.0/24"])
        self.assertEqual(answer["routes"]["sha256"], summary.sha256)
        # Topology never reaches the log.
        self.assertFalse([line for line in self.logs if "10.20" in line])

    async def test_the_plugin_hook_classifies_only_exact_matches(self):
        agent = self.build()
        self.plugin.infrastructure_networks = lambda: (  # type: ignore[method-assign]
            ipaddress.ip_network("100.96.128.0/24"),
            ipaddress.ip_network("10.20.0.0/17"),
            "10.20.0.0/16",
        )
        await self.connect(agent)
        self.now = 10.0
        agent._refresh_offered_routes()
        routes = (await agent._handle_control({"command": "routes"}))["routes"]
        self.assertEqual(routes["infrastructure"], ["100.96.128.0/24"])
        self.assertEqual(routes["networks"], ["10.20.0.0/16"])

    async def test_a_failing_hook_reuses_the_last_declaration(self):
        agent = self.build()
        answers: list = [(ipaddress.ip_network("100.96.128.0/24"),)]

        def hook():
            if not answers:
                raise RuntimeError("status unavailable")
            return answers.pop()

        self.plugin.infrastructure_networks = hook  # type: ignore[method-assign]
        await self.connect(agent)
        self.now = 10.0
        agent._refresh_offered_routes()
        self.now = 11.0
        agent._refresh_offered_routes()
        self.assertTrue(agent.observation().healthy)
        self.assertEqual(agent.observation().offered_routes.state.value, "ready")
        routes = (await agent._handle_control({"command": "routes"}))["routes"]
        # The infrastructure never becomes an offer because the hook failed.
        self.assertEqual(routes["networks"], ["10.20.0.0/16"])
        self.assertEqual(routes["covered"], ["10.20.5.0/24"])
        self.assertEqual(routes["infrastructure"], ["100.96.128.0/24"])
        self.assertEqual(sum("infrastructure" in line for line in self.logs), 1)

    async def test_a_hook_that_never_answered_keeps_the_offer_settling(self):
        agent = self.build()

        def broken():
            raise RuntimeError("status unavailable")

        self.plugin.infrastructure_networks = broken  # type: ignore[method-assign]
        await self.connect(agent)
        self.now = 10.0
        agent._refresh_offered_routes()
        self.assertTrue(agent.observation().healthy)
        self.assertEqual(agent.observation().offered_routes.state.value, "settling")
        routes = (await agent._handle_control({"command": "routes"}))["routes"]
        self.assertEqual(routes["networks"], [])

    async def test_matching_uses_the_whole_declaration(self):
        agent = self.build()
        filler = tuple(
            ipaddress.ip_network(f"172.16.{n}.0/24")
            for n in range(MAX_INFRASTRUCTURE_NETWORKS + 10)
        )
        self.plugin.infrastructure_networks = lambda: (  # type: ignore[method-assign]
            *filler,
            ipaddress.ip_network("100.96.128.0/24"),
        )
        await self.connect(agent)
        self.now = 10.0
        agent._refresh_offered_routes()
        routes = (await agent._handle_control({"command": "routes"}))["routes"]
        self.assertEqual(routes["infrastructure"], ["100.96.128.0/24"])
        self.assertEqual(routes["networks"], ["10.20.0.0/16"])

    async def test_an_unexpected_read_failure_withdraws_the_offer_only(self):
        agent = self.build()
        await self.connect(agent)
        self.now = 10.0
        agent._refresh_offered_routes()
        self.assertEqual(agent.observation().offered_routes.state.value, "ready")

        def broken(_interface):
            raise ValueError("10.20.0.0/16 is unreadable")

        self.monitor._read_routes = broken
        agent._refresh_offered_routes()
        agent._refresh_offered_routes()
        observation = agent.observation()
        self.assertTrue(observation.healthy)
        self.assertEqual(observation.state, TunnelState.CONNECTED)
        self.assertEqual(observation.offered_routes.state.value, "unavailable")
        self.assertEqual(
            [line for line in self.logs if "offered networks" in line],
            ["[fake-vpn] the offered networks could not be read"],
        )
        self.assertFalse([line for line in self.logs if "10.20" in line])

    async def test_losing_the_tunnel_or_stopping_withdraws_the_offer(self):
        agent = self.build()
        await self.connect(agent)
        self.now = 10.0
        agent._refresh_offered_routes()
        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()
        agent._refresh_offered_routes()
        self.assertEqual(agent.observation().offered_routes.state.value, "settling")
        await agent._shutdown()
        self.assertEqual(agent.observation().offered_routes.state.value, "unavailable")


class RoutesCommandTest(unittest.TestCase):
    def test_the_command_prints_the_validated_document(self):
        document = {
            "contract_version": "1",
            "state": "unavailable",
            "sha256": None,
            "full_tunnel": False,
            "truncated": False,
            "count": 0,
            "networks": [],
            "covered": [],
            "pool": [],
            "infrastructure": [],
        }
        output = io.StringIO()
        with (
            patch(
                "tunnelboard_tunnel_agent.cli.request",
                return_value={"ok": True, "routes": document},
            ) as sent,
            patch("sys.stdout", output),
        ):
            self.assertEqual(cli_main(["routes", "--json"]), 0)
        self.assertEqual(sent.call_args.args[0], {"command": "routes"})
        self.assertEqual(json.loads(output.getvalue()), document)

    def test_an_invalid_document_is_never_printed(self):
        output = io.StringIO()
        with (
            patch(
                "tunnelboard_tunnel_agent.cli.request",
                return_value={"ok": True, "routes": {"state": "ready"}},
            ),
            patch("sys.stdout", output),
            patch("sys.stderr", io.StringIO()),
        ):
            self.assertEqual(command_routes("/nonexistent"), 1)
        self.assertEqual(output.getvalue(), "")


class FailureLoggingTest(unittest.IsolatedAsyncioTestCase):
    async def test_a_failure_says_why_in_the_log(self):
        # The observation carrying the reason dies with the process, and the container
        # is restarted underneath whoever was looking, so the log has to carry it.
        lines: list[str] = []
        agent = DriverAgent(
            driver_config(),
            FakePlugin,
            firewall=RecordingFirewall(),
            proxy=FakeProxy(),  # type: ignore[arg-type]
            control=FakeControl(),  # type: ignore[arg-type]
            log_sink=lines.append,
        )
        agent._fail(ErrorCode.TUNNEL_SETUP_FAILED, "the gateway never answered")
        output = "\n".join(lines)
        self.assertIn("tunnel_setup_failed", output)
        self.assertIn("the gateway never answered", output)


class ChallengeLifecycleTest(unittest.IsolatedAsyncioTestCase):
    def build(self) -> DriverAgent:
        agent = DriverAgent(
            driver_config(authentication=AuthMethod.SAML),
            FakePlugin,
            firewall=RecordingFirewall(),
            proxy=FakeProxy(),  # type: ignore[arg-type]
            control=FakeControl(),  # type: ignore[arg-type]
            log_sink=lambda _line: None,
        )
        self.plugin: FakePlugin = agent.plugin  # type: ignore[assignment]
        return agent

    async def raise_challenge(self, agent: DriverAgent) -> Challenge:
        challenge = Challenge(
            new_challenge_id(),
            AuthMethod.SAML,
            prompt_code="driver.auth.browser_required",
            expires_in=300,
            callback_port=8020,
        )
        self.plugin.next_state = VendorState(
            TunnelState.AUTH_REQUIRED, challenge=challenge
        )
        await agent._startup()
        await agent._cycle()
        return challenge

    async def test_a_pending_challenge_reaches_the_observation(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.AUTH_REQUIRED)
        self.assertEqual(observation.challenge and observation.challenge.id, challenge.id)
        self.assertEqual(observation.challenge and observation.challenge.callback_port, 8020)

    async def test_a_browser_challenge_clears_when_the_plugin_stops_reporting_it(self):
        agent = self.build()
        await self.raise_challenge(agent)

        # Browser flows complete through their callback, not through auth-submit.
        self.plugin.next_state = VendorState(TunnelState.CONNECTING)
        await agent._cycle()

        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.CONNECTING)
        self.assertIsNone(observation.challenge)

    async def test_the_observation_carries_the_time_the_request_has_left(self):
        # The window a plugin declares is the initial one. What a poller can act on is
        # what is left, and only this process knows the deadline.
        agent = self.build()
        await self.raise_challenge(agent)
        agent._challenge.deadline = agent._clock().time() + 42  # type: ignore[union-attr]
        remaining = agent.observation().challenge.expires_in
        # Not the 300 the plugin declared, and not more than the deadline allows. The
        # test clock ticks once per reading, so the deadline is one second closer than
        # it was when it was set.
        self.assertIn(remaining, (41, 42))

    async def test_a_request_past_its_deadline_is_not_reported_as_pending(self):
        agent = self.build()
        await self.raise_challenge(agent)
        agent._challenge.deadline = -1  # type: ignore[union-attr]
        self.assertIsNone(agent.observation().challenge)

    async def test_an_expired_challenge_reaches_the_host_as_auth_timeout(self):
        # The vendor still reports its question in the same cycle. That report must
        # not replace the failure the agent just recorded.
        agent = self.build()
        await self.raise_challenge(agent)
        agent._challenge.deadline = -1  # type: ignore[union-attr]

        await agent._cycle()

        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.FAILED)
        self.assertIs(observation.error_code, ErrorCode.AUTH_TIMEOUT)

    async def test_a_rejected_answer_is_not_overwritten_by_the_next_cycle(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        self.plugin.reject = True
        await agent._submit_auth(
            {"response": {"challenge_id": challenge.id, "fields": {"password": "x"}}}
        )

        await agent._cycle()

        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.FAILED)
        self.assertIs(observation.error_code, ErrorCode.CREDENTIALS_REJECTED)

    async def test_a_failure_can_still_move_to_stopping(self):
        agent = self.build()
        agent._fail(ErrorCode.AUTH_TIMEOUT)
        agent._enter(TunnelState.CONNECTING)
        self.assertIs(agent.observation().state, TunnelState.FAILED)
        agent.request_stop()
        self.assertIs(agent.observation().state, TunnelState.STOPPING)

    async def test_a_response_for_another_challenge_is_refused(self):
        agent = self.build()
        await self.raise_challenge(agent)
        answer = await agent._handle_control(
            {
                "command": "auth-submit",
                "response": {
                    "challenge_id": new_challenge_id(),
                    "fields": {"password": "x"},
                },
            }
        )
        self.assertFalse(answer["ok"])
        self.assertEqual(self.plugin.answers, [])

    async def test_a_challenge_is_single_use(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        payload = {
            "command": "auth-submit",
            "response": {"challenge_id": challenge.id, "fields": {"password": "x"}},
        }
        self.assertTrue((await agent._handle_control(payload))["ok"])
        replayed = await agent._handle_control(payload)
        self.assertFalse(replayed["ok"])
        self.assertEqual(len(self.plugin.answers), 1)

    async def test_an_expired_challenge_is_refused(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        agent._challenge.deadline = -1  # type: ignore[union-attr]
        answer = await agent._handle_control(
            {
                "command": "auth-submit",
                "response": {"challenge_id": challenge.id, "fields": {"password": "x"}},
            }
        )
        self.assertFalse(answer["ok"])

    async def test_a_rejection_disables_automatic_retry(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        self.plugin.reject = True
        first = await agent._handle_control(
            {
                "command": "auth-submit",
                "response": {"challenge_id": challenge.id, "fields": {"password": "x"}},
            }
        )
        self.assertFalse(first["ok"])
        self.assertIs(agent.observation().error_code, ErrorCode.CREDENTIALS_REJECTED)

        retried = await agent._handle_control(
            {
                "command": "auth-submit",
                "response": {"challenge_id": challenge.id, "fields": {"password": "y"}},
            }
        )
        self.assertEqual(retried["code"], "control.auth.retry_required")
        self.assertEqual(retried["arguments"], {})

    async def test_a_malformed_answer_can_be_corrected_within_the_window(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)

        async def malformed(_response):
            raise InvalidResponse("the gateway requires a valid username")

        self.plugin.submit_auth = malformed  # type: ignore[method-assign]
        payload = {"response": {"challenge_id": challenge.id, "fields": {"username": " "}}}
        result = await agent._submit_auth(payload)

        self.assertEqual(result["code"], "control.auth.invalid_response")
        self.assertIsNot(agent.observation().state, TunnelState.FAILED)
        self.assertFalse(agent._auth_rejected)
        del self.plugin.submit_auth
        self.assertTrue((await agent._submit_auth(payload))["ok"])

    async def test_an_unexpected_delivery_failure_fails_closed(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)

        async def broken(_response):
            raise OSError("the management interface is gone")

        self.plugin.submit_auth = broken  # type: ignore[method-assign]
        result = await agent._submit_auth(
            {"response": {"challenge_id": challenge.id, "fields": {"otp": "1"}}}
        )

        self.assertFalse(result["ok"])
        observation = agent.observation()
        self.assertIs(observation.state, TunnelState.FAILED)
        self.assertIs(observation.error_code, ErrorCode.VENDOR_PROCESS_FAILED)

    async def test_a_late_answer_does_not_restart_the_challenge_window(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        agent._challenge.deadline = -1  # type: ignore[union-attr]
        result = await agent._submit_auth(
            {"response": {"challenge_id": challenge.id, "fields": {"password": "x"}}}
        )
        self.assertEqual(result["code"], "control.auth.expired")

        await agent._cycle()

        self.assertIs(agent.observation().error_code, ErrorCode.AUTH_TIMEOUT)

    async def test_cancelling_stops_the_attempt(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        answer = await agent._handle_control(
            {"command": "auth-cancel", "challenge_id": challenge.id}
        )
        self.assertTrue(answer["ok"])
        # The control response is acknowledged without waiting on a vendor process
        # or browser callback. The normal ordered shutdown owns the actual stop.
        self.assertFalse(self.plugin.stopped)
        self.assertIs(agent.observation().state, TunnelState.STOPPING)
        self.assertIs(agent.observation().error_code, ErrorCode.AUTH_CANCELLED)
        self.assertTrue(agent._stopping.is_set())
        await agent._shutdown()
        self.assertTrue(self.plugin.stopped)

    async def test_cancelling_does_not_wait_for_a_blocked_plugin_stop(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        release = asyncio.Event()

        async def blocked_stop() -> None:
            await release.wait()

        self.plugin.stop = blocked_stop  # type: ignore[method-assign]
        answer = await asyncio.wait_for(
            agent._handle_control(
                {"command": "auth-cancel", "challenge_id": challenge.id}
            ),
            timeout=0.1,
        )
        self.assertTrue(answer["ok"])
        self.assertTrue(agent._stopping.is_set())
        release.set()

    async def test_the_submitted_answer_is_never_echoed_back(self):
        agent = self.build()
        challenge = await self.raise_challenge(agent)
        answer = await agent._handle_control(
            {
                "command": "auth-submit",
                "response": {
                    "challenge_id": challenge.id,
                    "fields": {"password": "hunter2"},
                },
            }
        )
        self.assertNotIn("hunter2", json.dumps(answer))
        self.assertNotIn("hunter2", json.dumps(agent.observation().to_dict()))


class ControlSocketTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.path = str(Path(self.directory.name) / "control.sock")
        self.received: list[dict] = []

        async def handler(payload: dict) -> dict:
            self.received.append(payload)
            if payload.get("command") == "boom":
                raise RuntimeError("handler failure with password=hunter2")
            if payload.get("command") == "stop-server":
                await self.server.stop()
            return {"ok": True, "echo": payload.get("command")}

        self.server = ControlServer(handler, path=self.path)
        await self.server.start()

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.directory.cleanup()

    async def _request(self, payload: dict) -> dict:
        return await asyncio.get_running_loop().run_in_executor(
            None, lambda: request(payload, path=self.path)
        )

    async def test_the_socket_is_owner_only(self):
        self.assertEqual(Path(self.path).stat().st_mode & 0o777, 0o600)

    async def test_a_request_is_answered(self):
        self.assertEqual(
            (await self._request({"command": "status"}))["echo"], "status"
        )

    async def test_invalid_json_does_not_take_the_agent_down(self):
        def send_garbage() -> bytes:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                stream.settimeout(5)
                stream.connect(self.path)
                stream.sendall(b"not json\n")
                return stream.recv(4096)

        raw = await asyncio.get_running_loop().run_in_executor(None, send_garbage)
        self.assertFalse(json.loads(raw)["ok"])
        self.assertTrue((await self._request({"command": "status"}))["ok"])

    async def test_a_handler_failure_is_reported_without_its_secret(self):
        answer = await self._request({"command": "boom"})
        self.assertFalse(answer["ok"])
        self.assertNotIn("hunter2", json.dumps(answer))

    async def test_a_request_can_stop_its_own_server_without_deadlocking(self):
        answer = await asyncio.wait_for(
            self._request({"command": "stop-server"}), 1
        )
        self.assertTrue(answer["ok"])
        self.assertFalse(Path(self.path).exists())


class AuthResponseInputTest(unittest.TestCase):
    def read(self, raw: str) -> dict[str, str]:
        original, sys.stdin = sys.stdin, _FakeStdin(raw)
        try:
            return read_response_fields()
        finally:
            sys.stdin = original

    def test_a_json_object_is_accepted(self):
        self.assertEqual(self.read('{"password": "x"}'), {"password": "x"})

    def test_an_empty_response_is_refused(self):
        for raw in ("", "   ", "{}", "[]", "null"):
            with self.subTest(raw=raw), self.assertRaises(ContractError):
                self.read(raw)

    def test_non_string_values_are_refused(self):
        with self.assertRaises(ContractError):
            self.read('{"password": 1}')

    def test_an_oversized_response_is_refused(self):
        with self.assertRaises(ContractError):
            self.read('{"password": "' + "x" * 40000 + '"}')


class _FakeStdin:
    def __init__(self, value: str) -> None:
        self.value = value

    def read(self, size: int = -1) -> str:
        return self.value[:size] if size >= 0 else self.value


class ServeEntrypointTest(unittest.IsolatedAsyncioTestCase):
    async def test_the_container_entrypoint_resets_to_the_detected_resolver(self):
        from tunnelboard_tunnel_agent import cli
        from tunnelboard_tunnel_agent.dns_hook import reset_resolver as real_reset

        agent = Mock()

        async def run() -> int:
            return 0

        agent.run = run
        with (
            patch.object(cli, "load_config", return_value=driver_config()),
            patch.object(cli, "resolve", return_value=FakePlugin),
            patch.object(cli, "runtime_resolver", return_value="192.0.2.1"),
            patch.object(cli, "DriverAgent", return_value=agent) as constructor,
        ):
            self.assertEqual(await cli.serve(Path("driver.json")), 0)
        arguments = constructor.call_args.kwargs
        self.assertIs(arguments["resolver_reset"].func, real_reset)
        self.assertEqual(arguments["resolver_reset"].keywords, {"server": "192.0.2.1"})
        self.assertEqual(arguments["runtime_resolver"], "192.0.2.1")


class HealthCommandTest(unittest.TestCase):
    def test_an_unreachable_driver_is_unhealthy_not_docker_reserved(self):
        # Docker reserves health check exit status 2.
        from tunnelboard_tunnel_agent import cli
        from tunnelboard_tunnel_agent.control import ControlError

        with patch.object(cli, "request", side_effect=ControlError("no socket")):
            self.assertEqual(cli.command_health("/run/none.sock"), 1)


class PluginValidationTest(unittest.TestCase):
    def test_a_configuration_for_another_driver_is_refused(self):
        with self.assertRaises(ValueError):
            FakePlugin.validate(driver_config(kind="other-vpn"))

    def test_a_method_outside_the_declaration_is_refused(self):
        with self.assertRaises(ValueError) as raised:
            FakePlugin.validate(driver_config(authentication=AuthMethod.CERTIFICATE))
        self.assertIn("password", str(raised.exception))

    def test_challenge_identifiers_are_unpredictable(self):
        identifiers = {new_challenge_id() for _ in range(50)}
        self.assertEqual(len(identifiers), 50)
        self.assertTrue(all(len(value) >= 16 for value in identifiers))


if __name__ == "__main__":
    unittest.main()
