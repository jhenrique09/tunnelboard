# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The Azure plugin, without a gateway, a browser or a Microsoft tenant.

What is covered is everything the driver decides on its own: the three profile
options that are fatal in silence when wrong, the PKCE exchange, the token
lifecycle that decides whether a tunnel survives unattended, and the management
protocol that carries a renewed credential into a running client.
"""

from __future__ import annotations

import asyncio
import base64
import io
import os
import shutil
import ssl
import tempfile
import time
import json
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import AsyncMock, patch

import tunnelboard  # noqa: F401  installs the contract source path in a bare checkout

for _source in ("drivers/agent/src", "drivers/plugins/azure/src"):
    _path = str(Path(__file__).resolve().parent.parent / _source)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tunnelboard_tunnel_agent.plugin import PluginContext  # noqa: E402
from tunnelboard_tunnel_agent.callback import SUCCESS_CALLBACK_BODY  # noqa: E402
from tunnelboard_tunnel_azure import entra, profile as profiles  # noqa: E402
from tunnelboard_tunnel_azure.driver import SIGN_IN_EXPIRY, AzurePlugin  # noqa: E402
from tunnelboard_tunnel_agent.management import (  # noqa: E402
    MULTILINE_PASSWORD_VERSION,
    ManagementClient,
    quote,
)
from tunnelboard_tunnel_contract import (  # noqa: E402
    ENDPOINT_ROLE_IDENTITY,
    AuthMethod,
    ChallengeResponse,
    DriverConfig,
    Endpoint,
)


SECRET = "ab" * 256
FQDN = "azuregateway-11111111-2222-3333-4444-555555555555-abcd.vpn.azure.com"
TENANT = "https://login.microsoftonline.com/00000000-1111-2222-3333-444444444444"
AUDIENCE = "41b23e61-6c1e-4545-b367-cd054e0ed4b4"


def azure_xml(**overrides) -> str:
    fields = {
        "fqdn": FQDN,
        "serversecret": SECRET,
        "tenant": TENANT,
        "audience": AUDIENCE,
        "transportprotocol": "TCP",
    }
    fields.update(overrides)
    dnsservers = fields.pop("dnsservers", None)
    raw = "<AzVpnProfile>" + "".join(
        f"<{name}>{value}</{name}>" for name, value in fields.items() if value is not None
    )
    if dnsservers is not None:
        raw += "<dnsservers>" + "".join(
            f"<dnsserver>{value}</dnsserver>" for value in dnsservers
        ) + "</dnsservers>"
    return raw + "</AzVpnProfile>"


def token_for(**claims) -> str:
    payload = {"aud": AUDIENCE, **claims}
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
    return "header." + encoded.decode() + ".signature"


def config(**overrides) -> DriverConfig:
    values = {
        "kind": "azure",
        "client": "customer-a",
        "authentication": AuthMethod.OIDC,
        "options": {"profile": "azurevpnconfig.xml"},
    }
    values.update(overrides)
    return DriverConfig(**values)


def plugin(**overrides) -> AzurePlugin:
    return AzurePlugin(PluginContext(config=config(**overrides), log=lambda _line: None))


async def _done() -> None:
    """An already-satisfied awaitable, for a stubbed coroutine method."""


def request_reader(request_line: str) -> asyncio.StreamReader:
    """A reader holding one HTTP request line, which is all the listener reads."""
    reader = asyncio.StreamReader()
    reader.feed_data(f"{request_line}\r\n".encode("latin-1"))
    reader.feed_eof()
    return reader


class RecordingWriter:
    """Just enough of a StreamWriter to capture what the listener answered."""

    def __init__(self) -> None:
        self.written = b""

    def write(self, data: bytes) -> None:
        self.written += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None

    async def wait_closed(self) -> None:
        return None


class ProfileParsingTest(unittest.TestCase):
    def test_a_complete_profile_is_read(self):
        parsed = profiles.parse(azure_xml(dnsservers=("10.20.0.10", "2001:db8::53")))
        self.assertEqual(parsed.fqdn, FQDN)
        self.assertEqual(parsed.protocol, "tcp")
        self.assertEqual(parsed.scope, f"{AUDIENCE}/.default")
        self.assertEqual(parsed.dns_servers, ("10.20.0.10", "2001:db8::53"))

    def test_dns_servers_are_validated_and_deduplicated(self):
        parsed = profiles.parse(
            azure_xml(dnsservers=("10.20.0.10", "10.20.0.10"))
        )
        self.assertEqual(parsed.dns_servers, ("10.20.0.10",))

        with self.assertRaises(profiles.ProfileError) as raised:
            profiles.parse(azure_xml(dnsservers=("not-an-address",)))
        self.assertIn("dnsserver", str(raised.exception))

    def test_the_certificate_name_is_the_guid_not_the_connection_fqdn(self):
        # The gateway answers on azuregateway-<guid>-<suffix> but presents a
        # certificate issued to <guid>. Pinning the FQDN would fail every time.
        self.assertEqual(
            profiles.parse(azure_xml()).certificate_name,
            "11111111-2222-3333-4444-555555555555.vpn.azure.com",
        )

    def test_a_name_that_yields_no_guid_disables_the_check_rather_than_guessing(self):
        parsed = profiles.parse(azure_xml(fqdn="gateway.example.com"))
        self.assertIsNone(parsed.certificate_name)
        rendered = profiles.render_openvpn(
            parsed,
            management_socket="/run/tunnelboard/management.sock",
            tmp_dir="/run/tunnelboard/tmp",
        )
        self.assertNotIn("verify-x509-name", rendered)

    def test_each_missing_field_is_named(self):
        for field in ("fqdn", "serversecret", "tenant", "audience"):
            with self.subTest(field=field):
                with self.assertRaises(profiles.ProfileError) as raised:
                    profiles.parse(azure_xml(**{field: None}))
                self.assertIn(field, str(raised.exception))

    def test_a_server_secret_of_the_wrong_length_is_refused(self):
        # 512 hex characters is exactly a 2048-bit OpenVPN static key; anything else
        # produces a tls-auth key the gateway will not validate.
        with self.assertRaises(profiles.ProfileError) as raised:
            profiles.parse(azure_xml(serversecret="ab" * 100))
        self.assertIn("512", str(raised.exception))

    def test_a_non_hexadecimal_server_secret_is_refused(self):
        with self.assertRaises(profiles.ProfileError):
            profiles.parse(azure_xml(serversecret="z" * 512))

    def test_a_tenant_that_is_not_an_https_url_is_refused(self):
        # This value becomes a URL the driver posts a credential to.
        for tenant in ("http://login.microsoftonline.com/t", "javascript:alert(1)"):
            with self.subTest(tenant=tenant), self.assertRaises(profiles.ProfileError):
                profiles.parse(azure_xml(tenant=tenant))


class RenderedProfileTest(unittest.TestCase):
    def rendered(self, **overrides) -> str:
        return profiles.render_openvpn(
            profiles.parse(azure_xml(**overrides)),
            management_socket="/run/tunnelboard/management.sock",
            tmp_dir="/run/tunnelboard/tmp",
        )

    def test_the_client_uses_the_private_runtime_tmpfs(self):
        rendered = self.rendered()
        self.assertIn("tmp-dir /run/tunnelboard/tmp", rendered)
        self.assertNotIn("persist-key", rendered)

    def test_the_control_channel_options_the_gateway_requires_are_present(self):
        # Either one wrong and the gateway resets before answering, which reads as
        # an authentication failure and is not one.
        rendered = self.rendered()
        self.assertIn("auth SHA256", rendered)
        self.assertIn("key-direction 1", rendered)

    def test_the_cipher_is_pinned(self):
        # Unpinned, the gateway resets immediately after the credential.
        rendered = self.rendered()
        self.assertIn("cipher AES-256-GCM", rendered)
        self.assertIn("data-ciphers AES-256-GCM", rendered)

    def test_the_static_key_is_derived_from_the_server_secret(self):
        rendered = self.rendered()
        self.assertIn("BEGIN OpenVPN Static key V1", rendered)
        self.assertIn("<tls-auth>", rendered)

    def test_the_credential_never_names_a_file(self):
        # A file answers the first prompt and then replays an expired token on every
        # renegotiation; the management interface answers with a fresh one.
        rendered = self.rendered()
        self.assertIn("\nauth-user-pass\n", rendered)
        self.assertIn("management-query-passwords", rendered)
        self.assertIn("auth-nocache", rendered)

    def test_the_client_starts_held_so_nothing_races_the_sign_in(self):
        self.assertIn("management-hold", self.rendered())

    def test_routes_are_left_for_the_gateway_to_push(self):
        # They are installed inside this container's namespace, which is how the
        # proxy reaches anything at all.
        self.assertNotIn("route-noexec", self.rendered())

    def test_pushed_dns_is_applied_by_the_driver_owned_hook(self):
        rendered = self.rendered()
        self.assertIn("script-security 2", rendered)
        self.assertIn("up /usr/local/bin/tunnelboard-dns-hook", rendered)
        self.assertIn("down /usr/local/bin/tunnelboard-dns-hook", rendered)

    def test_profile_dns_is_exposed_to_the_driver_owned_hook(self):
        rendered = self.rendered(dnsservers=("10.20.0.10", "10.20.0.11"))
        self.assertIn("dhcp-option DNS 10.20.0.10", rendered)
        self.assertIn("dhcp-option DNS 10.20.0.11", rendered)

    def test_a_udp_profile_renders_a_udp_remote(self):
        self.assertIn(f"remote {FQDN} 443 udp", self.rendered(transportprotocol="UDP"))

    def test_the_default_transport_is_tcp(self):
        self.assertIn("tcp-client", self.rendered(transportprotocol=None))


class PkceTest(unittest.TestCase):
    def test_the_authorize_url_carries_the_challenge_and_not_the_verifier(self):
        exchange = entra.PkceExchange()
        url = exchange.authorize_url(f"{TENANT}/oauth2/v2.0/authorize", "scope/.default")
        query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        self.assertEqual(query["code_challenge"], [exchange.challenge])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertNotIn(exchange.verifier, url)

    def test_offline_access_is_requested_so_the_tunnel_can_outlive_one_token(self):
        url = entra.PkceExchange().authorize_url(f"{TENANT}/x", "scope/.default")
        query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        self.assertIn("offline_access", query["scope"][0])

    def test_the_redirect_is_the_one_the_registered_application_fixes(self):
        url = entra.PkceExchange().authorize_url(f"{TENANT}/x", "s")
        self.assertIn(urllib.parse.quote(entra.REDIRECT_URI, safe=""), url)

    def test_state_is_compared_rather_than_trusted(self):
        exchange = entra.PkceExchange()
        self.assertTrue(exchange.matches(exchange.state))
        self.assertFalse(exchange.matches("something-else"))

    def test_the_verifier_never_appears_in_a_repr(self):
        exchange = entra.PkceExchange()
        self.assertNotIn(exchange.verifier, repr(exchange))


class UsernameTest(unittest.TestCase):
    def test_the_upn_is_preferred(self):
        token = token_for(upn="ana@example.com", preferred_username="other@example.com")
        self.assertEqual(entra.username_from(token), "ana@example.com")

    def test_alternatives_are_tried_in_order(self):
        self.assertEqual(
            entra.username_from(token_for(preferred_username="ana@example.com")),
            "ana@example.com",
        )

    def test_a_token_without_a_user_name_is_refused_rather_than_guessed(self):
        with self.assertRaises(entra.EntraError):
            entra.username_from(token_for())

    def test_an_unreadable_token_does_not_crash_the_driver(self):
        self.assertEqual(entra.claims("not-a-jwt"), {})


class FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._payload = json.dumps(payload).encode()

    def read(self, _limit=None) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        return None


class TokenLifecycleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.requests: list[dict[str, str]] = []
        self.now = 1000.0
        self.payload = {
            "access_token": token_for(upn="ana@example.com"),
            "refresh_token": "refresh-1",
            "expires_in": 3600,
        }

    def opener(self, request, timeout=None):
        self.requests.append(
            {k: v[0] for k, v in urllib.parse.parse_qs(request.data.decode()).items()}
        )
        return FakeResponse(self.payload)

    def client(self) -> entra.EntraClient:
        return entra.EntraClient(
            f"{TENANT}/oauth2/v2.0/token",
            f"{AUDIENCE}/.default",
            opener=self.opener,
            clock=lambda: self.now,
        )

    def test_redeeming_sends_the_verifier_and_returns_the_upn(self):
        exchange = entra.PkceExchange()
        tokens = self.client().redeem(exchange, "the-code")
        self.assertEqual(self.requests[0]["code_verifier"], exchange.verifier)
        self.assertEqual(self.requests[0]["grant_type"], "authorization_code")
        self.assertEqual(tokens.username, "ana@example.com")

    def test_the_token_expiry_follows_its_own_exp_claim(self):
        # A monotonic clock stops while some VMs sleep with their host; the
        # token's own wall-clock expiry does not.
        self.payload["access_token"] = token_for(upn="ana@example.com", exp=int(self.now) + 600)
        tokens = self.client().redeem(entra.PkceExchange(), "code")
        self.assertEqual(tokens.expires_at, self.now + 600)

    def test_the_driver_measures_token_life_on_the_wall_clock(self):
        import time

        self.assertIs(plugin()._clock, time.time)
        self.assertIs(
            entra.EntraClient.__init__.__kwdefaults__["clock"], time.time
        )

    def test_a_token_is_renewed_before_it_expires_not_after(self):
        # A renegotiation answered with an expired token drops the tunnel, and looks
        # from the gateway exactly like a wrong one.
        tokens = self.client().redeem(entra.PkceExchange(), "code")
        self.assertFalse(tokens.expiring(self.now))
        self.assertTrue(tokens.expiring(self.now + 3600 - 60))

    def test_refreshing_needs_no_browser_and_rotates_the_refresh_token(self):
        client = self.client()
        tokens = client.redeem(entra.PkceExchange(), "code")
        self.payload["refresh_token"] = "refresh-2"
        renewed = client.refresh(tokens)
        self.assertEqual(self.requests[-1]["grant_type"], "refresh_token")
        self.assertEqual(self.requests[-1]["refresh_token"], "refresh-1")
        self.assertEqual(renewed.refresh_token, "refresh-2")

    def test_a_renewal_without_a_new_refresh_token_keeps_the_old_one(self):
        client = self.client()
        tokens = client.redeem(entra.PkceExchange(), "code")
        del self.payload["refresh_token"]
        self.assertEqual(client.refresh(tokens).refresh_token, "refresh-1")

    def test_renewing_without_a_refresh_token_says_the_operator_is_needed(self):
        tokens = entra.Tokens("access", None, self.now + 60, "ana@example.com")
        with self.assertRaises(entra.EntraAuthError):
            self.client().refresh(tokens)

    def test_a_refusal_keeps_the_identifier_and_drops_the_rest(self):
        def refusing(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url,
                400,
                "Bad Request",
                {},
                _Body(
                    {
                        "error": "invalid_grant",
                        "error_description": (
                            "AADSTS70008: The refresh token has expired. "
                            "Trace ID: abc Correlation ID: def user: ana@example.com"
                        ),
                    }
                ),
            )

        client = entra.EntraClient("https://x/token", "s", opener=refusing)
        with self.assertRaises(entra.EntraAuthError) as raised:
            client.redeem(entra.PkceExchange(), "code")
        message = str(raised.exception)
        self.assertIn("AADSTS70008", message)
        self.assertNotIn("ana@example.com", message)
        self.assertNotIn("Correlation", message)

    def test_a_network_failure_is_not_reported_as_a_rejected_credential(self):
        def unreachable(request, timeout=None):
            raise urllib.error.URLError("name resolution failed")

        client = entra.EntraClient("https://x/token", "s", opener=unreachable)
        with self.assertRaises(entra.EntraError) as raised:
            client.redeem(entra.PkceExchange(), "code")
        self.assertNotIsInstance(raised.exception, entra.EntraAuthError)

    def test_tokens_never_appear_in_a_repr(self):
        tokens = self.client().redeem(entra.PkceExchange(), "code")
        self.assertNotIn(tokens.access_token, repr(tokens))
        self.assertNotIn("refresh-1", repr(tokens))


class _Body:
    """Stands in for HTTPError's file object, which it closes on teardown."""

    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode()

    def read(self, _limit=None) -> bytes:
        return self._raw

    def close(self) -> None:
        return None


class ManagementProtocolTest(unittest.IsolatedAsyncioTestCase):
    """The shared protocol client: what it parses, and what it hands the plugin."""

    def client(self) -> ManagementClient:
        self.sent: list[str] = []
        self.notices: list[str] = []

        async def on_password(notice: str) -> None:
            self.notices.append(notice)
            await management.answer(
                "Auth", "ana@example.com", f"token-{len(self.notices)}"
            )

        management = ManagementClient(
            "/run/tunnelboard/management.sock", on_password=on_password
        )

        async def record(command: str) -> None:
            self.sent.append(command)

        management.send = record  # type: ignore[method-assign]
        return management

    def test_a_value_cannot_escape_its_quoted_string(self):
        self.assertEqual(quote('a"b\\c'), '"a\\"b\\\\c"')

    async def test_invalid_credential_fields_are_rejected_before_any_write(self):
        for field in ("realm", "username", "password"):
            for separator in ("\r", "\n", "\x00"):
                with self.subTest(field=field, separator=repr(separator)):
                    management = self.client()
                    values = dict(realm="Auth", username="operator", password="value")
                    values[field] = f"value{separator}SECURITY_TEST_SENTINEL"
                    with self.assertRaises(ValueError) as caught:
                        await management.answer(**values)
                    self.assertEqual(self.sent, [])
                    self.assertNotIn("SECURITY_TEST_SENTINEL", str(caught.exception))

    async def test_valid_credential_special_characters_are_preserved(self):
        management = self.client()
        await management.answer("Auth", 'operator "name"', 'päss\\word with spaces')
        self.assertEqual(self.sent, [
            'username "Auth" "operator \\"name\\""',
            'password "Auth" "päss\\\\word with spaces"',
        ])

    async def test_state_notifications_set_the_state(self):
        management = self.client()
        await management._handle(">STATE:1699999999,CONNECTED,SUCCESS,10.0.0.2,,,,")
        self.assertTrue(management.connected)

    async def test_initial_hold_is_kept_until_authorized_then_disabled_for_restarts(self):
        management = self.client()
        await management._handle(">HOLD:Waiting for hold release:0")
        self.assertEqual(self.sent, [])
        await management.release_hold()
        self.assertEqual(self.sent, ["hold off", "hold release"])
        self.assertTrue(management.released)
        await management._handle(">STATE:1789500869,RECONNECTING,ping-restart,,,,,")
        self.assertFalse(management.connected)
        await management._handle(">STATE:1789500870,CONNECTED,SUCCESS,,,,,")
        self.assertTrue(management.connected)

    async def test_a_credential_prompt_is_answered_with_both_parts(self):
        management = self.client()
        await management._handle(">PASSWORD:Need 'Auth' username/password")
        self.assertEqual(len(self.sent), 2)
        self.assertTrue(self.sent[0].startswith("username "))
        self.assertTrue(self.sent[1].startswith("password "))

    async def test_every_prompt_reaches_the_plugin(self):
        # This is the whole reason the credential is not a file: an hour in, the
        # token acquired at start has expired, so each prompt is answered anew.
        management = self.client()
        await management._handle(">PASSWORD:Need 'Auth' username/password")
        await management._handle(">PASSWORD:Need 'Auth' username/password")
        self.assertEqual(len(self.notices), 2)
        self.assertIn("token-2", self.sent[-1])

    async def test_a_rejected_credential_is_recorded_rather_than_answered_again(self):
        management = self.client()
        await management._handle(">PASSWORD:Verification Failed: 'Auth'")
        self.assertTrue(management.auth_failed)
        self.assertEqual(self.sent, [])
        # Kept verbatim: a driver reads its next challenge out of this notice.
        self.assertEqual(management.auth_failure, "Verification Failed: 'Auth'")

    async def test_a_fatal_message_is_kept_sanitized(self):
        management = self.client()
        await management._handle(">FATAL:Cannot resolve host address password=hunter2")
        self.assertIsNotNone(management.fatal)
        self.assertNotIn("hunter2", management.fatal)


TOKEN_URL = f"{TENANT}/oauth2/v2.0/token"
IDENTITY_HOST = "login.microsoftonline.com"


class FakeTlsSocket:
    """A connected TLS socket that answers one HTTP request from memory."""

    def __init__(self, response: bytes) -> None:
        self.sent = b""
        self._response = response
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def makefile(self, _mode: str, *_args, **_kwargs):
        return io.BytesIO(self._response)

    def settimeout(self, _timeout) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class FakeRawSocket:
    def __init__(self) -> None:
        self.timeouts: list[float] = []
        self.closed = False

    def settimeout(self, timeout) -> None:
        self.timeouts.append(timeout)

    def close(self) -> None:
        self.closed = True


class FakeTlsContext:
    """Records the name TLS was asked to verify; answers like a real handshake."""

    verify_mode = ssl.CERT_REQUIRED
    check_hostname = True

    def __init__(self, response: bytes, failure: Exception | None = None) -> None:
        self.server_hostnames: list[str | None] = []
        self.sockets: list[FakeTlsSocket] = []
        self._response = response
        self._failure = failure

    def wrap_socket(self, raw, server_hostname=None):
        self.server_hostnames.append(server_hostname)
        if self._failure is not None:
            raise self._failure
        wrapped = FakeTlsSocket(self._response)
        self.sockets.append(wrapped)
        return wrapped


def http_response(payload: dict, status: str = "200 OK") -> bytes:
    body = json.dumps(payload).encode()
    return (
        f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode() + body


class PinnedEntraTest(unittest.TestCase):
    """Entra is reached at host-approved addresses, never at a fresh lookup."""

    def setUp(self) -> None:
        self.dialled: list[tuple[tuple[str, int], float]] = []
        self.refuse: set[str] = set()
        self.tls = FakeTlsContext(
            http_response(
                {
                    "access_token": token_for(upn="ana@example.com"),
                    "refresh_token": "refresh-2",
                    "expires_in": 3600,
                }
            )
        )

    def connector(self, address, timeout):
        self.dialled.append((address, timeout))
        if address[0] in self.refuse:
            raise ConnectionRefusedError("refused")
        return FakeRawSocket()

    def client(self, addresses=("203.0.113.8", "203.0.113.9"), **options):
        return entra.EntraClient(
            TOKEN_URL,
            f"{AUDIENCE}/.default",
            opener=entra.pinned_opener(
                TOKEN_URL,
                addresses,
                connector=self.connector,
                tls=self.tls,
                **options,
            ),
        )

    def tokens(self) -> entra.Tokens:
        return entra.Tokens("old", "refresh-1", 0.0, "ana@example.com")

    def test_the_approved_address_is_dialled_with_the_real_name_for_tls_and_host(self):
        renewed = self.client().refresh(self.tokens())

        self.assertEqual(renewed.refresh_token, "refresh-2")
        self.assertEqual([address for address, _ in self.dialled], [("203.0.113.8", 443)])
        # SNI and certificate verification use the name, not the address.
        self.assertEqual(self.tls.server_hostnames, [IDENTITY_HOST])
        request = self.tls.sockets[0].sent.decode("latin-1")
        self.assertTrue(
            request.startswith("POST /00000000-1111-2222-3333-444444444444/oauth2/v2.0/token ")
        )
        self.assertIn(f"\r\nHost: {IDENTITY_HOST}\r\n", request)

    def test_each_approved_address_is_tried_in_turn(self):
        self.refuse = {"203.0.113.8"}
        self.client().refresh(self.tokens())
        self.assertEqual(
            [address for address, _ in self.dialled],
            [("203.0.113.8", 443), ("203.0.113.9", 443)],
        )

    def test_no_answering_address_is_a_transient_failure(self):
        self.refuse = {"203.0.113.8", "203.0.113.9"}
        with self.assertRaises(entra.EntraError) as raised:
            self.client().refresh(self.tokens())
        self.assertNotIsInstance(raised.exception, entra.EntraAuthError)
        self.assertNotIsInstance(raised.exception, entra.EntraCertificateError)
        self.assertEqual(len(self.dialled), 2)

    def test_one_attempt_never_outlasts_the_shared_budget(self):
        def slow(address, timeout):
            self.dialled.append((address, timeout))
            time.sleep(0.08)
            raise TimeoutError("timed out")

        client = entra.EntraClient(
            TOKEN_URL,
            f"{AUDIENCE}/.default",
            opener=entra.pinned_opener(
                TOKEN_URL, ("203.0.113.8", "203.0.113.9", "203.0.113.10"),
                connector=slow, tls=self.tls, budget=0.05,
            ),
        )
        started = time.monotonic()
        with self.assertRaises(entra.EntraError):
            client.refresh(self.tokens())
        # The budget covers every address together, not each one.
        self.assertEqual(len(self.dialled), 1)
        self.assertLessEqual(self.dialled[0][1], 0.05)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_a_certificate_that_fails_for_the_name_is_not_retried_elsewhere(self):
        self.tls = FakeTlsContext(
            b"", failure=ssl.SSLCertVerificationError("hostname mismatch")
        )
        with self.assertRaises(entra.EntraCertificateError):
            self.client().refresh(self.tokens())
        self.assertEqual(len(self.dialled), 1)

    def test_a_refusal_is_still_read_as_a_rejected_credential(self):
        self.tls = FakeTlsContext(
            http_response(
                {"error": "invalid_grant", "error_description": "AADSTS70008: expired"},
                "400 Bad Request",
            )
        )
        with self.assertRaises(entra.EntraAuthError) as raised:
            self.client().refresh(self.tokens())
        self.assertIn("AADSTS70008", str(raised.exception))

    def test_another_host_is_refused_without_dialling(self):
        opener = entra.pinned_opener(
            TOKEN_URL, ("203.0.113.8",), connector=self.connector, tls=self.tls
        )
        request = urllib.request.Request(
            "https://login.example.com/token", data=b"x", method="POST"
        )
        with self.assertRaises(urllib.error.URLError):
            opener(request, timeout=1)
        self.assertEqual(self.dialled, [])

    def test_a_proxy_from_the_environment_is_ignored(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://192.0.2.1:3128"}):
            self.client().refresh(self.tokens())
        self.assertEqual([address for address, _ in self.dialled], [("203.0.113.8", 443)])

    def test_verification_cannot_be_turned_off(self):
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        with self.assertRaises(ValueError):
            entra.pinned_opener(TOKEN_URL, ("203.0.113.8",), tls=unverified)
        default = ssl.create_default_context()
        self.assertEqual(default.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(default.check_hostname)

    def test_addresses_must_be_literal(self):
        with self.assertRaises(ValueError):
            entra.pinned_opener(TOKEN_URL, ("login.example.com",))
        with self.assertRaises(ValueError):
            entra.pinned_opener(TOKEN_URL, ())


class DriverIdentityEndpointTest(unittest.IsolatedAsyncioTestCase):
    """The driver uses the identity addresses the host approved, when it has them."""

    async def prepared(self, endpoints, connector=None) -> AzurePlugin:
        driver = plugin(endpoints=endpoints)
        if connector is not None:
            driver._connector = connector
        with patch.object(AzurePlugin, "_read_profile", return_value=azure_xml()):
            await driver.prepare()
        return driver

    async def test_the_gateway_name_may_be_resolved_before_the_tunnel(self):
        driver = plugin()
        driver.context.runtime_resolver = "192.0.2.1"
        with patch.object(AzurePlugin, "_read_profile", return_value=azure_xml()):
            await driver.prepare()

        self.assertEqual(driver.context.pre_tunnel_dns, ["192.0.2.1"])

    async def test_renewal_dials_only_identity_addresses_on_the_token_port(self):
        dialled: list[tuple[str, int]] = []

        def refuse(address, _timeout):
            dialled.append(address)
            raise ConnectionRefusedError("refused")

        driver = await self.prepared(
            (
                Endpoint("203.0.113.7", 443),
                Endpoint("203.0.113.8", 443, "tcp", ENDPOINT_ROLE_IDENTITY),
                Endpoint("203.0.113.9", 443, "tcp", ENDPOINT_ROLE_IDENTITY),
                Endpoint("203.0.113.10", 8443, "tcp", ENDPOINT_ROLE_IDENTITY),
            ),
            connector=refuse,
        )
        assert driver._entra is not None
        with self.assertRaises(entra.EntraError):
            await asyncio.to_thread(
                driver._entra.refresh,
                entra.Tokens("old", "refresh-1", 0.0, "ana@example.com"),
            )
        self.assertEqual(dialled, [("203.0.113.8", 443), ("203.0.113.9", 443)])

    async def test_a_host_without_the_role_keeps_name_resolution(self):
        # An older host marks nothing as identity: renewal resolves the name, as
        # before the role existed, rather than failing.
        driver = await self.prepared(
            (Endpoint("203.0.113.7", 443), Endpoint("203.0.113.8", 443))
        )
        assert driver._entra is not None
        self.assertIs(driver._entra._opener, urllib.request.urlopen)


class DriverTest(unittest.IsolatedAsyncioTestCase):
    def test_the_browser_sign_in_window_is_three_minutes(self):
        self.assertEqual(SIGN_IN_EXPIRY, 180)

    async def test_the_browser_challenge_leaves_presentation_copy_to_the_ui(self):
        driver = plugin()
        driver._profile = profiles.AzureProfile(
            fqdn="gateway.example",
            server_secret="unused",
            tenant="https://login.example",
            audience="api://vpn",
        )
        with patch.object(driver, "_open_redirect", new=AsyncMock()):
            await driver.start()

        self.assertEqual(driver._challenge.prompt_code, "driver.auth.browser_required")

    def test_only_the_browser_method_is_claimed(self):
        self.assertEqual(AzurePlugin.auth_methods, (AuthMethod.OIDC,))

    def test_a_profile_name_may_not_traverse_the_mount(self):
        for name in ("../escape.xml", "sub/dir.xml", ".hidden"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                AzurePlugin.validate(config(options={"profile": name}))

    def test_a_method_the_driver_cannot_perform_is_refused(self):
        with self.assertRaises(ValueError):
            AzurePlugin.validate(config(authentication=AuthMethod.PASSWORD))

    async def test_a_missing_profile_is_a_configuration_error(self):
        with self.assertRaises(ValueError) as raised:
            await plugin(options={"profile": "absent.xml"}).prepare()
        self.assertIn("absent.xml", str(raised.exception))

    async def test_a_sign_in_cannot_be_answered_by_submitting_a_value(self):
        driver = plugin()
        driver._challenge = __import__(
            "tunnelboard_tunnel_contract", fromlist=["Challenge"]
        ).Challenge(
            "a" * 22,
            AuthMethod.OIDC,
            prompt_code="driver.auth.browser_required",
            expires_in=600,
            callback_port=2023,
        )
        with self.assertRaises(ValueError) as raised:
            await driver.submit_auth(ChallengeResponse("a" * 22, {"code": "x"}))
        self.assertIn("browser", str(raised.exception))

    async def test_a_redirect_from_an_earlier_attempt_is_refused_and_says_so(self):
        # The state changes every time the driver starts, so a link from a previous
        # attempt lands here. It must not be mistaken for a missing code, and it must
        # not disturb the sign-in the operator is in the middle of.
        driver = plugin()
        writer = RecordingWriter()
        await driver._on_redirect(
            request_reader("GET /?code=abc&state=not-the-one HTTP/1.1"), writer
        )
        self.assertIn(b"new link", writer.written)
        self.assertIsNone(driver._code)
        self.assertIsNone(driver._failure)

    async def test_a_request_with_no_code_is_ignored_silently(self):
        # Browsers commonly request /favicon.ico after rendering the callback page.
        driver = plugin()
        logged: list[str] = []
        driver.context.log = logged.append  # type: ignore[method-assign]
        await driver._on_redirect(
            request_reader("GET /favicon.ico HTTP/1.1"), RecordingWriter()
        )
        self.assertFalse(driver._stale_redirect)
        self.assertEqual(logged, [])

    async def test_a_matching_redirect_takes_the_code(self):
        driver = plugin()
        writer = RecordingWriter()
        await driver._on_redirect(
            request_reader(
                f"GET /?code=abc&state={driver._exchange.state} HTTP/1.1"
            ),
            writer,
        )
        self.assertIn(SUCCESS_CALLBACK_BODY, writer.written)
        self.assertIn(b"You can close this tab", writer.written)
        self.assertNotIn(b"window.close", writer.written)
        self.assertEqual(driver._code, "abc")

    async def test_the_code_exchange_runs_off_the_control_event_loop(self):
        driver = plugin()
        driver._profile = profiles.parse(azure_xml())
        driver._code = "the-code"
        driver._entra = entra.EntraClient(driver._profile.token_endpoint, "scope")
        tokens = entra.Tokens(
            access_token="access",
            refresh_token="refresh",
            expires_at=driver._clock() + 3600,
            username="ana@example.com",
        )
        driver._close_redirect = _done  # type: ignore[method-assign]
        driver._launch = _done  # type: ignore[method-assign]

        worker = AsyncMock(return_value=tokens)
        with patch("tunnelboard_tunnel_azure.driver.asyncio.to_thread", worker):
            await driver._redeem()

        worker.assert_awaited_once()
        self.assertIs(driver._tokens, tokens)

    async def test_a_refused_consent_is_reported_as_a_rejection(self):
        driver = plugin()
        await driver._on_redirect(
            request_reader(
                f"GET /?error=access_denied&state={driver._exchange.state} HTTP/1.1"
            ), RecordingWriter()
        )
        self.assertIsNotNone(driver._failure)
        self.assertIn("refused", driver._failure[1])

    async def test_unmatched_error_callbacks_cannot_cancel_pending_sign_in(self):
        for state in ("", "&state=previous-attempt", "&state=%C3%A9"):
            with self.subTest(state=state):
                driver = plugin()
                writer = RecordingWriter()
                await driver._on_redirect(
                    request_reader(f"GET /?error=access_denied{state} HTTP/1.1"), writer
                )
                self.assertIsNone(driver._failure)
                self.assertIsNone(driver._code)
                self.assertIn(b"new link", writer.written)
                await driver._on_redirect(
                    request_reader(
                        f"GET /?code=valid-code&state={driver._exchange.state} HTTP/1.1"
                    ), RecordingWriter()
                )
                self.assertEqual(driver._code, "valid-code")

    async def test_non_ascii_state_is_rejected_without_interrupting_sign_in(self):
        driver = plugin()
        await driver._on_redirect(
            request_reader("GET /?code=unused&state=%C3%A9 HTTP/1.1"), RecordingWriter()
        )
        self.assertIsNone(driver._failure)
        self.assertIsNone(driver._code)

    async def test_only_the_credential_realm_is_answered(self):
        # The profile configures no private key passphrase and no proxy, so a prompt
        # for either is not this driver's to answer.
        driver = plugin()
        sent: list[str] = []
        driver._tokens = entra.Tokens(
            access_token="token",
            refresh_token="refresh",
            expires_at=driver._clock() + 3600.0,
            username="ana@example.com",
        )
        driver._management = ManagementClient(
            "/run/tunnelboard/management.sock", on_password=driver._answer_password
        )
        driver._management.send = lambda command: sent.append(command) or _done()

        await driver._answer_password("Need 'Private Key' password")
        self.assertEqual(sent, [])
        await driver._answer_password("Need 'Auth' username/password")
        self.assertEqual(
            sent,
            [
                'username "Auth" "ana@example.com"',
                'password "Auth"',
                base64.b64encode(b"token").decode("ascii"),
                "END",
            ],
        )

    async def test_management_declares_the_multi_line_version_first(self):
        # OpenVPN accepts the multi-line password only from a version 5 client.
        directory = tempfile.mkdtemp(prefix="tbm-", dir="/tmp")
        socket_path = f"{directory}/m.sock"
        received: list[str] = []
        both = asyncio.Event()

        async def handle(reader, writer):
            for _ in range(2):
                received.append((await reader.readline()).decode("utf-8").strip())
            both.set()
            writer.close()

        server = await asyncio.start_unix_server(handle, socket_path)
        try:
            client = ManagementClient(socket_path, on_password=lambda _notice: _done())
            await client.start(client_version=MULTILINE_PASSWORD_VERSION)
            await asyncio.wait_for(both.wait(), 5)
            await client.stop()
        finally:
            server.close()
            await server.wait_closed()
            shutil.rmtree(directory, ignore_errors=True)

        self.assertEqual(received, ["version 5", "state on"])

    async def test_a_long_token_travels_as_multi_line_base64(self):
        # A real access token is several kilobytes, far past the 256 bytes one
        # management parameter may hold. It must arrive whole, in lines OpenVPN
        # accepts, and never inside a quoted parameter.
        driver = plugin()
        sent: list[str] = []
        token = "eyJ" + "a" * 6000
        driver._tokens = entra.Tokens(
            access_token=token,
            refresh_token="refresh",
            expires_at=driver._clock() + 3600.0,
            username="ana@example.com",
        )
        driver._management = ManagementClient(
            "/run/tunnelboard/management.sock", on_password=driver._answer_password
        )
        driver._management.send = lambda command: sent.append(command) or _done()

        await driver._answer_password("Need 'Auth' username/password")

        self.assertEqual(sent[1], 'password "Auth"')
        self.assertEqual(sent[-1], "END")
        lines = sent[2:-1]
        self.assertTrue(all(0 < len(line) <= 768 for line in lines))
        self.assertEqual(base64.b64decode("".join(lines)).decode("utf-8"), token)
        self.assertFalse(any(token in command for command in sent))

    async def test_a_token_openvpn_would_truncate_is_refused(self):
        driver = plugin()
        sent: list[str] = []
        driver._tokens = entra.Tokens(
            access_token="a" * 8192,
            refresh_token="refresh",
            expires_at=driver._clock() + 3600.0,
            username="ana@example.com",
        )
        driver._management = ManagementClient(
            "/run/tunnelboard/management.sock", on_password=driver._answer_password
        )
        driver._management.send = lambda command: sent.append(command) or _done()

        await driver._answer_password("Need 'Auth' username/password")

        self.assertEqual(sent, [])
        self.assertIsNotNone(driver._failure)
        self.assertIn("8191 bytes", driver._failure[1])

    async def test_an_answer_for_another_challenge_is_refused(self):
        driver = plugin()
        with self.assertRaises(ValueError):
            await driver.submit_auth(ChallengeResponse("z" * 22, {"code": "x"}))


if __name__ == "__main__":
    unittest.main()
