# `azure` driver image

Azure point-to-site with Microsoft Entra ID authentication, on released OpenVPN
source with three patches. **No Microsoft code is involved**, and that is the point.

## Why not Microsoft's own client

The spike containerised it and it worked — tunnel up, seventeen routes, internal
services answering. It is not used anyway:

- **Microsoft retires the Azure VPN Client for Linux on 31 August 2026.** It never
  left public preview and the package is being withdrawn.
- Microsoft's migration guide states that the supported replacements, OpenVPN and
  strongSwan, do not support Entra ID against a P2S gateway — so there is no vendor
  path forward, only this one or a change on the Azure side.

The same spike established that nothing about the connection is proprietary: the
gateway speaks stock OpenVPN with the Entra access token as the password. So this
image builds that client instead, and can be rebuilt and audited by anyone.

If Entra ID is not a hard requirement, the better answer is upstream of any driver:
switch the gateway to **certificate authentication with the OpenVPN tunnel type**,
and it becomes an ordinary `.ovpn` profile that the `openvpn` driver already
runs, with no patched client and no token lifecycle at all.

## The patches, and why the build checks them

| Patch | What it changes |
| --- | --- |
| `0001-tls-channel-buf-size.patch` | `TLS_CHANNEL_BUF_SIZE` 2048 → 8192 |
| `0002-user-pass-len.patch` | `USER_PASS_LEN` 4096 unconditionally, instead of only when the build enables PKCS#11 |
| `0003-management-command-len.patch` | Management parameter 256 → 4096 and command line 1024 → 8192 |

The Entra access token is about 1790 characters and rides in OpenVPN's Key Method 2
payload, which is serialised into a `TLS_CHANNEL_BUF_SIZE` buffer. At 2048 it
overflows. Measured against the live gateway with only the password length varying:
1536 characters pass, 1790 fail. The gateway accepts the larger payload happily —
Microsoft's own client sends exactly that.

The management interface has two limits before that payload is built. It parses a
credential with the regular 256-byte option parameter buffer, then receives the
whole command through a 1024-byte accumulator. A long token is first rejected as a
parameter and, after the accumulator wraps, its tail can be mistaken for a second
command. The third patch makes the parameter match `USER_PASS_LEN` and gives the
complete quoted command an 8192-byte line. The management endpoint remains a private
Unix socket under `/run/tunnelboard`; no TCP management port is opened.

The build fails if a patch stops applying, and then greps for the constant. That is
not belt and braces: a silently skipped patch produces a binary that fails at connect
time as either a local management error or a **gateway TCP reset with no local
error**, which is also what a wrong cipher and a rejected token look like. Explicit
checks in the Dockerfile keep every required constant tied to the reviewed patches.

`release/2.7` upstream still carries `TLS_CHANNEL_BUF_SIZE 2048`, so the fix is not
upstream in the newest series either. It is worth proposing: any token-based
authentication meets the same 2 KB ceiling.

## What it needs from the container runtime

- `NET_ADMIN`, with every other capability dropped, `no-new-privileges` on and a
  read-only root filesystem. Troubleshooting tools are not in this image; `ping`,
  `traceroute`, `curl` and the terminal run in the separate diagnostics container
  (`../diagnostics/`), which holds `NET_RAW` instead.
- `/dev/net/tun`.
- Published ports: `127.0.0.1:<assigned>:1080/tcp` for the endpoint, and
  `127.0.0.1:2023:2023/tcp` for the Entra sign-in redirect.

No `--privileged`, and none of the PPP device-cgroup work the Fortinet driver needs.
The generated OpenVPN profile points temporary files at `/run/tunnelboard/tmp`, a private
directory on the container's ephemeral `/run` tmpfs, because the root filesystem
remains read-only. Its only OpenVPN hook is the image-owned `tunnelboard-dns-hook`, which
applies validated DNS addresses from the downloaded Azure profile or pushed by the
gateway inside the container, and restores Docker's resolver when the tunnel goes
down. The generated Compose project mounts only its `resolv.conf` file as writable;
it remains protected by the private `generated/` tree on the host, and the image
root remains read-only.

This is the same runtime envelope as the generic `openvpn` image, because both build
FROM the shared base (`../base/`): Ubuntu 26.04, `python3`, `tini`, `nftables`,
`iproute2`, `ca-certificates`, `tzdata`, the contract and the agent. This image adds an
offline-built plugin wheel, a Unix management socket under `/run/tunnelboard`, the
agent-owned healthcheck, and no compiler, package cache, HTTP framework or database in
the final stage. Its builder stage also starts FROM the base, so the patched client
is compiled against exactly the OpenSSL the runtime stage loads. The intentional
differences are the locally compiled OpenVPN binary, its two reviewed patches, and
the Azure plugin that owns Entra authentication.

## Building

```sh
python3 tunnelboard.py drivers build azure
```

As with the generic image, the build works without overrides and records the image
it produced locally. The OpenVPN source goes through the same verified fetch as the
generic image: the Dockerfile pins the SHA-256 of the release tarball and the build
requires a good signature from the OpenVPN security key before any patch is applied.
`digests.lock` can override the source version, and then must override the checksum
with it.

## The sign-in, and the port that is not ours to choose

The redirect URI is `http://localhost:2023`, fixed by the Microsoft-registered
application, so two Azure sign-ins cannot run at the same time. The host serialises
interactive sign-ins for exactly this reason; it is a property of the application
registration, not of this design.

Device code flow would have removed the browser bridge entirely, and was tried: the
code is issued and the sign-in completes, but redeeming it fails with `AADSTS7000218`
because the Microsoft-registered app is not enabled for that grant. Authorization
code with PKCE is the only public-client path available.

The driver generates the PKCE verifier, so it is the driver that builds the authorize
URL and hands it up for the operator's browser. The verifier never leaves the
container, which is what makes carrying that URL safe. Before the container starts,
the host resolves both the VPN gateway and the profile's Entra tenant; the kill switch
allows the token service on TCP 443 so the driver can exchange the authorization code
before a tunnel interface exists.

A successful redirect uses the agent's shared callback page, also used after a
Fortinet SAML callback. It tells the operator that the tab can be closed and that
TunnelBoard will continue establishing the connection. Browsers do not let this page close a
tab opened externally by the operating system. Failure and stale-link pages remain
visible so their explanation is not lost.

## The token lifecycle, which is the interesting part

The tunnel is ordinary; the credential is not. An access token lasts about an hour,
OpenVPN renegotiates on its own schedule, and a renegotiation answered with an expired
token drops the tunnel — indistinguishably, from the gateway's side, from a wrong one.

So the client is started with `management-query-passwords` and **no credential file**.
It asks the management interface every time it needs a password, and the driver
answers with a token minted then, renewing from the refresh token in the background
when one is close to expiring. Entra rotates the refresh token on every use, so the
new one replaces the old.

When the refresh token itself expires, the operator has to sign in again. There is no
way around that and the driver reports it as a credential rejection rather than
retrying into a lockout.
