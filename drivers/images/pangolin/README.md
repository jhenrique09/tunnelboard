# Pangolin driver image

This image runs the official Pangolin CLI inside the common TunnelBoard tunnel agent.
It uses browser device authorization, starts the client in attached mode, and
publishes only the agent-owned SOCKS5 endpoint.

The Dockerfile pins Pangolin CLI 0.15.1 and verifies the upstream SHA-256 digest
for both `linux/amd64` and `linux/arm64`. The CLI is statically linked, so it needs
nothing from the C library. Both stages build FROM the shared base (`../base/`), which
supplies Ubuntu 24.04, `python3`, `tini`, `nftables`, `tzdata`, `ca-certificates`,
the contract, the agent and `iproute2`; a minimal Ubuntu image does not provide the
`ip` command used while inspecting or configuring the WireGuard interface.

The container requires `NET_ADMIN` and `/dev/net/tun`, but it is not privileged. It
carries no troubleshooting tools and no `NET_RAW`: `ping`, `traceroute`, `curl` and the
terminal run in the separate diagnostics container (`../diagnostics/`).
The host assigns the same stable hostname as the container, such as
`tunnelboard-customer-a`. Pangolin session data is written below `/tunnelboard/state`, mounted
from the root-owned named volume `tunnelboard-pangolin-3-state`; its directory is kept
mode `0700`. Container restarts and recreation reuse a complete account only when
its recorded origin matches the configured server. Removing the VPN registration
also removes the volume. The tunnel process is always attached so its generated
client secret is neither copied into an argument list nor left in an unsupervised
background process. Pangolin's default hole punching remains enabled; peer transport
endpoints reported by Olm are synchronized into the agent-owned default-deny policy.
Before Olm starts, the plugin performs its authenticated token exchange, resolves
only the exit nodes returned by the server, and adds their UDP transports to that
policy. Those coordination endpoints remain approved while peer endpoints rotate;
replacing them would strand Olm after its first status response. Health additionally
requires at least one reported peer to be connected when peers exist. This avoids
assuming that the dashboard and transport endpoints share an address or that an
empty WireGuard interface is a working tunnel.

The CLI's host-wide DNS override is disabled inside this image. Its Linux
implementation writes a backup beside `/etc/resolv.conf`, which is incompatible
with the read-only container root. Olm still creates its tunnel DNS proxy; the
plugin accepts only the literal proxy address from the pinned client's lifecycle
output and installs it through the agent's protected DNS hook. That hook backs up
the container resolver below `/run/tunnelboard` and restores it during shutdown.
For bootstrap, the plugin pins Olm to Docker's embedded resolver and requests only
DNS access to that literal address. The firewall matches the original port-53
conntrack tuple because Docker redirects the resolver to an ephemeral port before
the filter hook. The DNS hole is removed as soon as the Pangolin interface is up.

Build it through the host command so the resulting content ID is recorded locally:

```console
python3 tunnelboard.py drivers build pangolin
```
