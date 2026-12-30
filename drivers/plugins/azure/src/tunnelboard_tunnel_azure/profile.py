# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Turn an Azure VPN client profile into an OpenVPN profile that connects.

Every value here was established against a live Entra-authenticated Azure P2S
gateway rather than inferred from documentation, and three of them are the reason
this file exists at all. Each is annotated where it is emitted, because a wrong one
does not produce a readable error: the gateway resets the TCP connection, and that
looks exactly like a rejected credential.
"""

from __future__ import annotations

import ipaddress
import re
import textwrap
from dataclasses import dataclass

from tunnelboard_tunnel_contract import MAX_OFFERED_DOMAINS, normalize_offered_domain


# DigiCert Global Root G2, the root of the gateway's chain:
# DigiCert Global Root G2 -> Microsoft TLS RSA Root G2 -> Microsoft TLS G2 RSA CA
# -> <guid>.vpn.azure.com. Verified live against the gateway.
DIGICERT_GLOBAL_ROOT_G2 = """-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----"""

GUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
FQDN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
HTTPS_RE = re.compile(r"^https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{1,500}$")
STATIC_KEY_HEX_LENGTH = 512  # 256 bytes: exactly a 2048-bit OpenVPN static key


class ProfileError(ValueError):
    """The Azure profile is missing something the tunnel cannot be built without."""


@dataclass(frozen=True)
class AzureProfile:
    """The connection and resolver fields from an `azurevpnconfig.xml`."""

    fqdn: str
    server_secret: str
    tenant: str
    audience: str
    protocol: str = "tcp"
    dns_servers: tuple[str, ...] = ()
    dns_suffixes: tuple[str, ...] = ()

    @property
    def certificate_name(self) -> str | None:
        """The gateway's certificate CN, derived from its DNS name.

        `azuregateway-<guid>-<suffix>.vpn.azure.com` is served by a certificate
        issued to `<guid>.vpn.azure.com`. Returning None means it could not be
        derived, and the caller leaves name checking off rather than pinning a name
        that is certainly wrong.
        """
        match = GUID_RE.search(self.fqdn)
        return f"{match.group(0)}.vpn.azure.com" if match else None

    @property
    def scope(self) -> str:
        return f"{self.audience}/.default"

    @property
    def token_endpoint(self) -> str:
        return f"{self.tenant.rstrip('/')}/oauth2/v2.0/token"

    @property
    def authorize_endpoint(self) -> str:
        return f"{self.tenant.rstrip('/')}/oauth2/v2.0/authorize"


def _field(raw: str, tag: str) -> str | None:
    match = re.search(rf"<{tag}>(.*?)</{tag}>", raw, re.S)
    return match.group(1).strip() if match else None


def _fields(raw: str, tag: str) -> tuple[str, ...]:
    return tuple(
        value.strip()
        for value in re.findall(rf"<{tag}>(.*?)</{tag}>", raw, re.S)
        if value.strip()
    )


def parse(raw: str) -> AzureProfile:
    """Read an `azurevpnconfig.xml`, rejecting anything that cannot connect."""
    fqdn = _field(raw, "fqdn")
    secret = _field(raw, "serversecret")
    tenant = _field(raw, "tenant")
    audience = _field(raw, "audience")
    missing = [
        name
        for name, value in (
            ("fqdn", fqdn),
            ("serversecret", secret),
            ("tenant", tenant),
            ("audience", audience),
        )
        if not value
    ]
    if missing:
        raise ProfileError(
            "the Azure profile is missing " + ", ".join(f"<{name}>" for name in missing)
        )
    assert fqdn and secret and tenant and audience

    if not FQDN_RE.fullmatch(fqdn):
        raise ProfileError(f"<fqdn> is not a valid host name: {fqdn!r}")
    if not HEX_RE.fullmatch(secret):
        raise ProfileError("<serversecret> must be hexadecimal")
    if len(secret) != STATIC_KEY_HEX_LENGTH:
        raise ProfileError(
            f"<serversecret> is {len(secret)} characters; a 2048-bit OpenVPN static "
            f"key is exactly {STATIC_KEY_HEX_LENGTH}"
        )
    # The tenant becomes a URL this driver posts a credential to, so it is checked
    # here rather than trusted because it arrived in a file the operator supplied.
    if not HTTPS_RE.fullmatch(tenant):
        raise ProfileError(f"<tenant> must be an HTTPS authority URL: {tenant!r}")
    dns_servers: list[str] = []
    for value in _fields(raw, "dnsserver"):
        try:
            server = str(ipaddress.ip_address(value))
        except ValueError as error:
            raise ProfileError(f"<dnsserver> is not a valid IP address: {value!r}") from error
        if server not in dns_servers:
            dns_servers.append(server)
    # The gateway does not push its suffixes either. An unusable one is dropped rather
    # than refused: the tunnel works without it.
    dns_suffixes = sorted(
        {
            suffix
            for value in _fields(raw, "dnssuffix")
            if (suffix := normalize_offered_domain(value)) is not None
        }
    )
    protocol = (_field(raw, "transportprotocol") or "tcp").lower()
    return AzureProfile(
        fqdn=fqdn,
        server_secret=secret,
        tenant=tenant,
        audience=audience,
        protocol="tcp" if protocol.startswith("tcp") else "udp",
        dns_servers=tuple(dns_servers),
        dns_suffixes=tuple(dns_suffixes[:MAX_OFFERED_DOMAINS]),
    )


def static_key(server_secret: str) -> str:
    return "\n".join(
        (
            "-----BEGIN OpenVPN Static key V1-----",
            *textwrap.wrap(server_secret, 32),
            "-----END OpenVPN Static key V1-----",
        )
    )


def render_openvpn(
    profile: AzureProfile,
    *,
    management_socket: str,
    tmp_dir: str,
) -> str:
    """Emit a complete OpenVPN profile. Nothing needs appending by hand."""
    certificate_name = profile.certificate_name
    verify = (
        f"verify-x509-name {certificate_name} name"
        if certificate_name
        else "# the certificate CN could not be derived from the FQDN; name check off"
    )
    remote_protocol = "tcp-client" if profile.protocol == "tcp" else "udp"
    profile_dns = "\n".join(
        [
            *(f"dhcp-option DNS {server}" for server in profile.dns_servers),
            *(f"dhcp-option DOMAIN {suffix}" for suffix in profile.dns_suffixes),
        ]
    )
    if profile_dns:
        profile_dns = (
            "# Azure publishes these resolvers in the downloaded profile rather than "
            "pushing them during the OpenVPN handshake.\n" + profile_dns
        )
    else:
        profile_dns = "# No DNS servers were present in the downloaded Azure profile."
    return f"""# Generated from an Azure VPN client profile by the TunnelBoard azure driver.
# Requires the patched client in this image: a stock OpenVPN 2.x cannot carry the
# ~1790-character Entra access token in its Key Method 2 payload.
client
dev tun
remote {profile.fqdn} 443 {remote_protocol}
resolv-retry infinite
nobind
# The container root is read-only. Runtime state belongs to its private tmpfs.
tmp-dir {tmp_dir}
persist-tun

# Server identity. The certificate is issued to the gateway's guid, not to the
# connection FQDN, so the name is derived rather than taken from the remote.
remote-cert-tls server
{verify}

# Control channel. Both are required. With the default SHA1, or key-direction 0,
# the gateway resets the connection before it answers the initial packet.
auth SHA256
key-direction 1

# Data channel, pinned. Left unpinned, OpenVPN advertises IV_CIPHERS and negotiates,
# and the gateway resets immediately after the credential -- which is indistinguishable
# from a rejected token and is not one. This is the cipher it pushes anyway.
cipher AES-256-GCM
data-ciphers AES-256-GCM

# The username is the UPN and the password is the Entra access token, which expires
# in about an hour. `auth-user-pass` deliberately names no file: with
# `management-query-passwords` the client asks the management interface instead, so
# the token is never written to disk and a renegotiation gets a freshly minted one
# rather than a replay of an expired credential. That is what lets the tunnel
# survive unattended. The interface is a socket in this container's private runtime
# directory rather than a TCP port, which would be reachable through the SOCKS5
# endpoint the same container publishes.
auth-user-pass
auth-retry interact
auth-nocache
management {management_socket} unix
management-hold
management-query-passwords

# Routes and DNS are the gateway's to push and stay inside this container's own
# namespace. The only allowed hook belongs to the image; it accepts DNS IPs only.
script-security 2
up /usr/local/bin/tunnelboard-dns-hook
down /usr/local/bin/tunnelboard-dns-hook
up-restart
down-pre
{profile_dns}
verb 3

<ca>
{DIGICERT_GLOBAL_ROOT_G2}
</ca>

<tls-auth>
{static_key(profile.server_secret)}
</tls-auth>
"""
