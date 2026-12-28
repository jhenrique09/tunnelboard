# Tunnel drivers

Implementation of the seam described in the tunnel driver architecture record,
which is kept in the maintainer's private documentation repository. TunnelBoard
routes to a local SOCKS5 endpoint owned by a tunnel driver; it does not depend on the
vendor process used to create that endpoint.

## Layout and dependency direction

```text
contract/    types only, standard library only, no vendor knowledge
agent/       the in-container supervisor; depends on contract
plugins/     one vendor implementation each, installed alone in one image
images/      one directory per image, Dockerfile and pinned digests beside it
```

The direction is one-way and it is the point of the split:

- The host application (`../tunnelboard/`) depends on `contract` **only**. It must never
  import `agent` or a plugin; it talks to them through the versioned command and JSON
  contract, invoked as argument arrays through the container runtime adapter.
- `agent` and the plugins are never installed in the host environment. The host wheel
  in `../pyproject.toml` packages `tunnelboard_tunnel_contract` and nothing else from here,
  and `tests/test_driver_contract.py` asserts that.
- A change in `contract` is a breaking change for every image. Keep it small for that
  reason, not for elegance.

## Images

Every driver image builds FROM one local image, `tunnelboard/base`
(`images/base/`). It carries the distribution, `python3`, `tini`, `tzdata`,
`ca-certificates`, `nftables`, `iproute2`, the contract and the agent; a driver image
adds only its vendor client and its plugin. Both stages of every driver Dockerfile
build FROM that base, so a client compiled in the builder links against exactly the
libraries the runtime stage loads. The host builds the base first, records its content
ID, refuses to build a driver unless exactly that base is present, and trusts a
driver only while it was built on the base it currently trusts. See
`images/base/README.md`.

### Why Ubuntu 24.04

Before the base existed, `openvpn` and `azure` ran on Ubuntu 24.04 and `fortinet` and
`pangolin` on Debian 12 slim. The candidates for the one distribution were Ubuntu
24.04 and the current Debian stable slim (13). Measured on 2026-12-20 for
`linux/arm64`, from the distributions' own suites:

| Evidence | Ubuntu 24.04 | Debian 13 slim |
| --- | --- | --- |
| OpenVPN 2.6 package (`openvpn` driver) | 2.6.19, the version already in use | 2.6.14 |
| `ppp` for `openfortivpn` 1.23.1 | 2.4.9, the series it was validated with | 2.5.2, a new major series |
| Pangolin CLI 0.15.1 C library needs | none: a statically linked Go binary | none |
| Azure patched OpenVPN 2.7.6 build | builds and links against `libssl3t64` 3.0.13 | builds; OpenSSL 3.5 |
| Python for the agent (needs 3.11 or newer) | 3.12.3 | 3.13.5 |
| glibc | 2.39 | 2.41 |
| Built base image, compressed export | 44.7 MB | 46.5 MB |
| Built base image, reported size | 209.8 MB | 211.6 MB |

Ubuntu 24.04 keeps both live-validated OpenVPN images on the exact suite they were
validated on, keeps `pppd` on the 2.4 series `openfortivpn` was validated with, and is
marginally smaller. Debian 13 would have moved `pppd` to 2.5 and downgraded the
OpenVPN package, with no measured benefit to offset an unvalidated Fortinet path.
`fortinet` and `pangolin` move from Python 3.11 to 3.12, which the agent supports.

### Moved to Ubuntu 26.04

On 2026-12-20 the base moved to Ubuntu 26.04, the current LTS, as part of the
dependency upgrade. Measured for `linux/arm64`:

| Evidence | Ubuntu 24.04 | Ubuntu 26.04 |
| --- | --- | --- |
| OpenVPN package | 2.6.19 | 2.7.0 |
| `ppp` | 2.4.9 | 2.5.2, a new major series for `openfortivpn` |
| OpenSSL (`libssl3t64`) | 3.0.13 | 3.5.5 |
| Python for the agent (needs 3.11 or newer) | 3.12.3 | 3.14.4 |
| glibc | 2.39 | 2.43 |
| Built base image, compressed export | 44.7 MB | 61.8 MB |
| Built base image, reported size | 209.8 MB | 266.7 MB |

The `fortinet` path on `pppd` 2.5 has not been validated against a live gateway yet;
that is part of the owner's acceptance for this move.

The `openvpn` driver no longer installs that package: it builds the latest upstream
release from verified source, as described in `images/openvpn/`.

| Driver | Client | Auth methods | Image |
| --- | --- | --- | --- |
| `openvpn` | OpenVPN 2.7.10 built from source, over the client's own management interface | password, certificate, otp | `images/openvpn/` |
| `fortinet` | `openfortivpn` 1.24.2 built from source, with `pppd` | password, otp, saml | `images/fortinet/` |
| `pangolin` | Official Pangolin CLI 0.24.3, release assets verified by SHA-256 | device | `images/pangolin/` |
| `azure` | Released OpenVPN 2.7.8 with OpenP2S's Entra credential patches | oidc | `images/azure/` |

Every image carries the agent's own SOCKS5 server and kill switch, so there is one
container per connection and no proxy sidecar. Two predecessors were removed rather
than kept working: the Gluetun driver with its `go-socks5-proxy` sidecar, and the
`openvpn3` driver built on OpenVPN 3 Linux — a desktop client whose D-Bus services
need most of what the container template withholds. Neither name resolves to
anything, because a configuration that names a client this build does not run should
say so rather than start a different one.

Pangolin is the scoped exception to generic WireGuard being future work. The
official CLI owns the WireGuard transport inside the same container boundary. Its
device session stays on tmpfs, `up` always runs attached so credentials never enter
a child argument list, and peer endpoints discovered through the private Olm Unix
socket are atomically synchronized into the default-deny policy. The CLI's default
hole punching remains enabled so deployments without a usable relay can connect.
After authorization, the plugin performs Olm's authenticated token exchange first,
resolves only the returned exit nodes, and asks the agent to approve those UDP
transports before Olm starts. Peer endpoints reported after registration then keep
that policy current.

None of these images is published. They are built locally with `python3 tunnelboard.py drivers build
<kind>`, which works with no preparation: `digests.lock` records what the build
produced, so the host can report an image that was never built rather than failing at
start time, and its `build_args` are optional overrides for when a build has to be
reproduced exactly. The same command builds the shared base first and the
diagnostics image after the driver; an unchanged base is a cache hit with the same
layers, while a changed one makes every image built on the previous base stale until
it is rebuilt. See each image's README for what it
contains and what it needs from the container runtime.

A packaged desktop release carries every driver image and the diagnostics image in
one multi-image archive (`docker image save` of all references, or Podman's
`--multi-image-archive` with `docker-archive`), so the base layers are stored once.
Its embedded catalogue (schema version 2) lists each image's reference, platform and
expected content ID and one shared archive record with its size and SHA-256. The
archive is imported only by the explicit start or creation action that needs a
driver image, it imports all images at once, and every image ID is verified after
the load before any of them is recorded as trusted.

### Diagnostics image

`tunnelboard/diagnostics` (`images/diagnostics/`) is the third kind of local image:
built FROM the same base, together with the driver images and trusted the same way,
but never a tunnel. It holds the operator's network tools (`curl`, `dig`, `ping`,
`traceroute`, `nc`, `wget`, `bash`) and no VPN client, plugin or entry point. The
host runs it per tool as a throwaway container in the driver's network namespace, with
only `NET_RAW`, a read-only root and no access to the driver's files, so it reaches
exactly what the tunnel reaches, through the same kill switch. See
`images/diagnostics/README.md`.

After an interactive challenge has been presented, any later failure exits cleanly
instead of activating Compose's restart policy. The authorized material exists only
in the process or tmpfs, so replaying the container would discard it and open a new
sign-in while the host is still waiting on the original attempt. A new Start action
is the explicit retry.

After an established tunnel disappears, the agent keeps the endpoint closed, gives
the vendor's native reconnect loop a short grace period, and then requests one
in-process recovery. OpenVPN disables future management holds when its initial
connection is released, allowing native ping-restarts to proceed with their own
backoff and retained credentials. An explicit `SIGUSR1` is sent only if management
still reports connected; a restart already in progress is left to OpenVPN. A password-based
Fortinet connection restarts only `openfortivpn` with its in-memory credentials;
interactive sign-ins are never replayed automatically.

The generated `resolv.conf` is a writable bind mount that outlives the container,
while the DNS hook's backup of it lives on the `/run` tmpfs and does not. After an
unclean stop the file can therefore still name the previous tunnel's nameservers,
which are unreachable before the tunnel exists. The agent writes the container
runtime's resolver before the vendor client starts, and a plugin does the same before
it relaunches a client that died. That resolver is Docker's embedded `127.0.0.11`, or
the network gateway when nothing listens there, as on Podman. A restore that cannot
write the file keeps its backup.

The kill switch always allows loopback, so Docker's resolver is reachable before the
tunnel exists, while Podman's is not. A plugin whose vendor client dials its gateway by
name therefore calls `request_gateway_lookup` in `prepare`. That allows port 53 on the
runtime's resolver only, and only while no tunnel interface is allowed. Fortinet and
Azure need it; an OpenVPN profile already carries the address the host resolved.

## What every driver owes the host

Stated at the level of the seam, because it is what makes carrying several vendors cheap:

> The SOCKS5 endpoint must not carry traffic while the tunnel is not established.

Two mechanisms satisfy that and the agent uses both, because they fail differently: a
default-deny firewall installed *before* the proxy ever starts, which holds even when
the driver process itself is wedged, and proxy shutdown the moment tunnel state changes,
which is faster than any reconciliation loop and also drops connections that were
already established. A driver that implements only the second is not compliant.
