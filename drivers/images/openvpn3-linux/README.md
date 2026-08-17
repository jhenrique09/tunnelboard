# `openvpn3-linux` driver image

The official OpenVPN 3 Linux client, driven through its D-Bus services by the VPN
Hub agent. It replaced the Gluetun container and its separate `go-socks5-proxy`
sidecar, which have since been removed: the agent inside this image owns both the
kill switch and the SOCKS5 endpoint, in one container.

## What it contains

| Component | Why it is here |
| --- | --- |
| `openvpn3` | The vendor client and its privilege-separated backend services |
| `python3-dbus`, `python3-gi` | The supported way to reach those services |
| `dbus` | The system bus the backend services activate on; started by the plugin with `--nofork` |
| `nftables` | The transactional default-deny policy |
| `iproute2` | Interface and route inspection |
| `tini` | Reaps whatever the backend services leave behind |
| agent + contract + plugin wheels | Built offline in the builder stage |

There is no compiler, no package cache, no HTTP framework and no database. The web
application never ships inside a container that holds `NET_ADMIN`.

## What it needs from the container runtime

- `NET_ADMIN`, with every other capability dropped.
- `/dev/net/tun`.
- One published port: `127.0.0.1:<assigned>:1080/tcp`. Nothing else is exposed, and
  the D-Bus socket in particular never leaves the container.

## Building

```sh
python3 vpn.py drivers build openvpn3-linux
```

That works as-is; nothing has to be filled in first. The build passes only the
overrides `digests.lock` actually sets, and records what it produced so the host can
tell a driver that was never built from one that is ready.

Pinning the base image digest and the exact package version is available there but
deliberately not required. For a published image it would be worth the cost; for one
built on the machine that runs it, freezing the base means deliberately building on
an Ubuntu that no longer carries this week's security fixes. Set the overrides when a
build has to be reproduced exactly, not as a matter of course.

The image is not published. OpenVPN 3 Linux is AGPL-3.0-only, so publishing one
carries license notice and corresponding-source obligations that need a legal
review this project has not done. Building locally, on the machine that runs it, is
a different posture and is the supported path.

## Profiles it will refuse

TAP and bridged profiles. OpenVPN 3 Linux supports routed TUN profiles only, and
the plugin rejects the rest before the container starts, so the failure is a
configuration error rather than an obscure backend message.

## DCO

Off by default. It can be enabled only after the deep runtime probe has confirmed a
compatible kernel module in the Docker, OrbStack or Podman Linux environment;
asking for it without that check produces a validation warning and a start without
it, never a silent half-configured tunnel.
