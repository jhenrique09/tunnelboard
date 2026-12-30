# Pangolin driver image

This image runs the official Pangolin CLI inside the common TunnelBoard tunnel agent.
It uses browser device authorization, starts the client in attached mode, and
publishes only the agent-owned SOCKS5 endpoint.

The Dockerfile pins Pangolin CLI 0.24.3 and verifies the upstream SHA-256 digest
for both `linux/amd64` and `linux/arm64`. The CLI is statically linked, so it needs
nothing from the C library. Both stages build FROM the shared base (`../base/`), which
supplies Ubuntu 26.04, `python3`, `tini`, `nftables`, `tzdata`, `ca-certificates`,
the contract, the agent and `iproute2`. Neither the CLI nor the agent runs `ip` in
this image: the CLI configures the WireGuard interface over netlink, and the agent
reads `/sys/class/net`. `iproute2` is present only because the shared base carries it.

The container requires `NET_ADMIN` and `/dev/net/tun`, but it is not privileged. It
carries no troubleshooting tools and no `NET_RAW`: `ping`, `traceroute`, `curl` and the
terminal run in the separate diagnostics container (`../diagnostics/`).
The host assigns the same stable hostname as the container, such as
`tunnelboard-customer-a`. Pangolin session data is written below `/tunnelboard/state`, mounted
from the root-owned named volume `tunnelboard-pangolin-3-state`; its directory is kept
mode `0700`. Container restarts and recreation reuse a complete account only when
its recorded origin matches the configured server. The token exchange still accepts a
session that an organization's session-length policy has expired; only Olm's
registration refuses it. A saved session refused there during an explicit start is
replaced through one new device login, and a second refusal ends the attempt. Removing
the VPN registration also removes the volume. The tunnel process is always attached so
its generated client secret is neither copied into an argument list nor left in an
unsupervised background process. Pangolin's default hole punching remains enabled; peer
transport endpoints reported by Olm are synchronized into the agent-owned default-deny
policy. Before Olm starts, the plugin performs its authenticated token exchange,
resolves only the exit nodes returned by the server, and adds their UDP transports to
that policy. Those coordination endpoints remain approved while peer endpoints rotate;
replacing them would strand Olm after its first status response. Health additionally
requires at least one reported peer to be connected when peers exist. This avoids
assuming that the dashboard and transport endpoints share an address or that an empty
WireGuard interface is a working tunnel.

The CLI's host-wide DNS override is disabled inside this image. Its Linux
implementation writes a backup beside `/etc/resolv.conf`, which is incompatible
with the read-only container root. A Pangolin organization can enforce that
override from the server, which takes precedence over `--override-dns=false`; Olm
then fails before it registers, and the plugin reports an invalid configuration
instead of retrying. A server push that changes the setting while connected and
fails leaves the tunnel up, because the agent already points the resolver at Olm's
proxy. Olm still creates its tunnel DNS proxy; the
plugin accepts only the literal proxy address from the pinned client's lifecycle
output and installs it through the agent's protected DNS hook. That hook backs up
the container resolver below `/run/tunnelboard` and restores it during shutdown.
For bootstrap, the plugin pins Olm to the container runtime's own resolver and
requests only DNS access to that literal address: Docker's embedded `127.0.0.11`,
or the network gateway on Podman, which has no embedded resolver. For Docker the
firewall matches the original port-53 conntrack tuple, because Docker redirects the
resolver to an ephemeral port before the filter hook. The DNS hole is closed while
the Pangolin interface is allowed and reopened when the tunnel is lost, so a
reconnect can resolve names again.

Build it through the host command so the resulting content ID is recorded locally:

```console
python3 tunnelboard.py drivers build pangolin
```

## CLI audit: 0.15.1 to 0.24.3

Recorded 20 December 2026 from the release notes of every release from 0.16.0 to
0.24.3 and the source diff between tags `0.15.1` and `0.24.3` of `fosrl/cli`, with
the embedded Olm (1.8.2 to 1.11.2) and Newt (1.15.0 to 1.22.2) modules. No binary
was executed for the audit.

Release assets, compared with the `digest` GitHub records for each asset:

| Asset | Bytes | SHA-256 |
| --- | --- | --- |
| `pangolin-cli_linux_amd64` | 72,544,418 | `7b048b3fb0d39a9b942ab5529a872820680a98c31374371c88972e0248b7f383` |
| `pangolin-cli_linux_arm64` | 67,698,850 | `1a84d14e9d55c28f00e7338ba856affe7e79a5fb3766875ce60287b04d379c6e` |

Both are static, stripped Go binaries. Their embedded build information records
`vcs.revision` `9de8903d37026bb8de39319fc54f678f837651eb`, the commit tagged `0.24.3`,
with `vcs.modified=true`, Olm `v1.11.2` and Newt `v1.22.2`. The release publishes no
checksum file, signature, or build-provenance attestation for the binaries; only the
container images are signed. The binaries are about four times larger than 0.15.1
(16,711,864 and 15,663,288 bytes), mainly from the site-mode Kubernetes blueprint and
telemetry dependencies, which `up client` does not start.

Unchanged and still relied on: `login <origin>`, its line
`First copy your one-time code: <code>`, and the `/auth/login/device?code=` page; the
`up` flags `--attach`, `--interface-name`, `--override-dns`, `--netstack-dns`, and
the `--holepunch` default; the Olm socket `/var/run/olm.sock` and the `/status` fields
`connected`, `registered`, `peers.*.endpoint`, `peers.*.connected`, and `error`;
`DNS proxy started on <address>:53`; the `get-token` request and its `exitNodes`
response; and `PANGOLIN_CLI_DISABLE_UPDATE_CHECK`. Status gained only optional fields.

Changes that affect this driver:

- Saved state: `~/.config/pangolin/accounts.json` keeps its location and fields. It
  gained one optional per-account map, `orgSettings`, holding a selected exit node and
  the last settings fetched from the server. The CLI performs no migration and needs
  none: older files decode unchanged, and `up` adds the map on its next connection.
  Existing state volumes are reused without a new sign-in.
- Server-managed client settings (0.21.0): `up` fetches the organization's settings
  before connecting and lets them override its flags, including the DNS override,
  upstream DNS, MTU, and a locked exit node. The plugin fails closed on an enforced
  DNS override that the read-only root cannot apply.
- Environment fallbacks (0.17.0): `up` reads Olm's variable names, such as
  `INTERFACE`, `HTTP_ADDR`, and `DISABLE_HOLEPUNCH`, and `PANGOLIN_CLIENT_*`, for any
  flag it was not given. The plugin passes the CLI a fixed environment.
- Linux companion mode (0.21.0): the CLI uses a desktop client's read-only session
  when `/run/pangolin-client/manager.sock` or `pangolin-client` exists. The image has
  neither, and `PANGOLIN_CLI_DISABLE_COMPANION_MODE=true` keeps the account store
  authoritative regardless.
- `login` asks whether to reuse the active account only when no origin is given; the
  plugin always passes one. It now validates a saved organization against the server
  and reads its Enter-to-open prompt through an epoll-based reader, which works on the
  supervisor's stdin pipe.
- Saved device credentials are discarded only when the server reports them missing
  (0.20.0); other verification failures stop `up` instead of registering a new device.
- Olm restarts or disconnects on a server command (0.24.0), applies DNS blocklists
  sent by the server, and reports DNS queries to the server when the organization
  enables query logging. The block-page certificate authority cannot be installed on the read-only root,
  so blocked HTTPS sites fail to load instead of showing the page.
- Olm pins its WireGuard socket to the physical default-route interface (0.24.2). It
  needs no capability beyond `NET_ADMIN`.
- Every command prints a one-time notice about the Linux desktop client and records
  it in `notices.json` beside the account store. The plugin's line parser ignores it,
  and the image build reads the version with a throwaway home.
