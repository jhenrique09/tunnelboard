# `openvpn3-linux` driver image

The official OpenVPN 3 Linux client, driven through its D-Bus services by the VPN
Hub agent. This image replaces the Gluetun container and the separate
`go-socks5-proxy` sidecar: the agent inside it owns both the kill switch and the
SOCKS5 endpoint.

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

The build reads `digests.lock` and passes each pin as a build argument. It refuses
to run while a pin is empty, because an unpinned build silently follows whatever
the upstream repository happens to contain that day. Record the values you have
verified, then build; the resulting local image digest is written back to the lock
file and is what the host registry checks for.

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
