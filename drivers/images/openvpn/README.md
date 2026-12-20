# `openvpn` driver image

OpenVPN 2, driven by the TunnelBoard agent over the client's own management interface.
It replaced an image built on OpenVPN 3 Linux, for an architectural reason worth
recording: OpenVPN 3 Linux is a desktop client. Its privilege-separated backend
services expect a D-Bus system bus, an activatable `org.freedesktop.hostname1`, a
registered resolver and a setuid launch helper — so running it here meant granting
back `SETPCAP`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `DAC_READ_SEARCH` and
`SYS_PTRACE`, and turning `no-new-privileges` off. That is most of what the security
template exists to prevent, `SYS_PTRACE` would let a compromised vendor process read
the agent's memory while a credential is in it, and the tunnel still did not come up.

OpenVPN 2 is one binary that opens `/dev/net/tun` and configures an interface. The
tunnel needs `NET_ADMIN` and nothing else.

## What it contains

| Component | Why it is here |
| --- | --- |
| `openvpn` 2.7.10 | The client, built from the upstream release with a verified checksum and signature; only the stripped executable ships |
| `libssl3t64`, `liblzo2-2`, `liblz4-1`, `libcap-ng0` | The libraries it links, from the base suite |
| plugin wheel | Built offline in the builder stage |
| shared base | Ubuntu 26.04, `python3`, `tini` (reaps whatever the client leaves behind), `nftables` for the default-deny policy, `iproute2`, `ca-certificates` for profiles that verify the gateway against public roots, `tzdata`, the contract and the agent; see `../base/` |

There is no D-Bus, no compiler, no package cache, no HTTP framework and no database.
The web application never ships inside a container that holds `NET_ADMIN`.

## What it needs from the container runtime

- `NET_ADMIN`, with every other capability dropped, `no-new-privileges` on and a
  read-only root filesystem. Troubleshooting tools are not in this image; `ping`,
  `traceroute`, `curl` and the terminal run in the separate diagnostics container
  (`../diagnostics/`), which holds `NET_RAW` instead.
- `/dev/net/tun`.
- One published port: `127.0.0.1:<assigned>:1080/tcp`. Nothing else is exposed, and
  the client's management interface is a Unix socket on the container's own tmpfs
  rather than a port — an unauthenticated management port here would be reachable
  through the SOCKS5 endpoint this same container publishes, which will dial its own
  loopback if asked.

## Building

```sh
python3 tunnelboard.py drivers build openvpn
```

That works as-is; nothing has to be filled in first. The build passes only the
overrides `digests.lock` actually sets, and records what it produced so the host can
tell a driver that was never built from one that is ready.

OpenVPN is compiled from the release tarball by the shared recipe in
`../base/openvpn-source/`. The build requires both the tarball's SHA-256 and a good
signature from the OpenVPN security key committed beside the recipe; either failure
stops the build. Overriding `OPENVPN_VERSION` in `digests.lock` requires overriding
`OPENVPN_SHA256` with it. The primary key expires on 2027-02-07 and has to be
refreshed from `https://swupdate.openvpn.net/community/keys/security.key.asc` before
then.

The configure step keeps LZO and LZ4, so compressed traffic a gateway still sends can
be decoded, and turns off data channel offload, plugins, PAM, and the default
`dns-updown` script. Without offload the tunnel is always the `/dev/net/tun` interface
the kill switch and the endpoint are validated against, even on a kernel that has the
`ovpn` module.

Pinning the distribution image in `../base/digests.lock` is available but not
required. For a published image it would be worth the cost; for one built on the
machine that runs it, freezing the base means deliberately building on an Ubuntu that
no longer carries this week's security fixes.

## Profiles that change on OpenVPN 2.7

Reviewed on 2026-12-20 against 2.7.10. The driver accepted the same profiles on the
2.6 package before this upgrade; these behave differently now:

- `secret` (static key mode) is refused unless the profile also sets
  `allow-deprecated-insecure-static-crypto`. The driver does not add it.
- `no-replay` is a fatal error.
- Compression is decoded but never applied on send, and `allow-compression yes` now
  means `asym`.
- Only the first eligible pushed `dns server` group reaches the DNS hook. Servers that
  use DNS over TLS or HTTPS, `dnssec` other than `no`, or a port other than 53 are
  skipped, so a gateway that pushes only such servers leaves the container resolver
  unchanged.
- `static-challenge` gained the `concat` format, which the driver now answers.
- Certificates with a NUL byte in a name or a serial number longer than 40 bytes are
  rejected.
- PKCS#11 is not built in. It could not work before either, because the profile
  filter drops `pkcs11-providers`.

## What the driver changes about an imported profile

The profile is not run as imported, and the derived one under `/run/tunnelboard` says so
line by line: what is dropped stays in the file as a comment.

- `user`, `group`, `chroot`: this process holds no privileges to drop, so `setuid`
  fails and OpenVPN treats that as fatal. The container is the sandbox.
- `daemon`, `log`, `status`, every `management-*`: the driver supervises the process
  and owns the control channel.
- `up`, `down`, `tls-verify`, `client-connect`, `script-security`, OpenVPN 2.7's
  `dns-updown`, and the rest of the imported script hooks: a profile that arrives
  from outside must not be able to run a program. The derived profile enables only the image-owned `tunnelboard-dns-hook`,
  which validates DNS addresses exposed by OpenVPN and changes only the isolated
  container resolver. Compose mounts that file from the private generated tree as
  the sole writable path outside the runtime `tmpfs`; the image root remains
  read-only.
- `config`, `plugin`, `pkcs11-providers`, `providers`, `engine`, `iproute` and
  `tls-crypt-v2-verify`: imports cannot include unreviewed configuration, load
  libraries, or select executable helpers. These restrictions also apply to the
  optional `--` prefix and `setenv opt` form. Profiles must keep their configuration
  in the primary file and use the libraries and helpers supplied by the image.
- `setenv` is restricted to `UV_` and `IV_` peer metadata. Other environment
  variables could change the interpreter or library loading of the image-owned
  DNS hook. `setenv-safe` retains OpenVPN's prefixed environment namespace.

## Profiles it will refuse

TAP and bridged profiles. The container is given `/dev/net/tun` and the kill switch
and proxy both key on a routed tunnel interface, so this is rejected before the
container starts rather than failing obscurely later.

## Authentication

Password, one-time code and certificate, all answered over the management interface
rather than from a file — which is what lets a renegotiation an hour in be answered
without the operator, and a gateway's own challenge be answered at all. A profile's
`static-challenge` and a gateway-issued `CRV1` challenge are both supported, including
the `concat` format of OpenVPN 2.7, which appends the code to the password instead
of encoding both as `SCRV1`.
