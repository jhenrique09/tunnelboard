# Architecture

How TunnelBoard isolates each VPN, decides which connection owns a destination, and
what it does when a tunnel is down. [Configuration](CONFIGURATION.md) describes the
settings named here.

- [Overview](#overview)
- [Security model](#security-model)
- [Routing](#routing)
- [Reconnection](#reconnection)
- [Routing service](#routing-service)
- [Unavailable destination page](#unavailable-destination-page)

## Overview

Each connection runs in its own isolated Compose project and container. The driver
agent inside that container owns the VPN process, mandatory kill switch, and SOCKS5
endpoint. Only that endpoint is published, on host loopback. A pinned sing-box process
runs natively in TUN mode and directs selected destinations to the correct connection.
Generated Compose configuration passes the detected host timezone to every driver,
and every driver image includes the timezone database. Process timestamps therefore
use the host timezone. The leading RFC 3339 timestamp shown by `docker compose logs
--timestamps` is added by Docker itself and remains in UTC with a `Z` suffix in raw
terminal output. TunnelBoard converts that prefix to the host timezone in its log
dialog.

```text
host application
      │
      ▼
sing-box 1.14.10 (native TUN, auto_route)
      │
      ├── domain/IP/CIDR for connection A ─► SOCKS5 127.0.0.1:1081
      │                                          │
      │                                          ▼
      │                              driver agent + VPN client A
      │
      ├── domain/IP/CIDR for connection B ─► SOCKS5 127.0.0.1:1082
      │                                          │
      │                                          ▼
      │                              driver agent + VPN client B
      │
      └── all other destinations ───────────► direct connection
```

The host depends only on `tunnelboard_tunnel_contract`. Driver images carry
`tunnelboard_tunnel_agent` and one vendor plugin; they never carry FastAPI, Uvicorn,
or the local database.

## Security model

- One container and one isolated Compose network per connection.
- SOCKS5 ports are published only on `127.0.0.1`.
- Every driver must establish the tunnel, load its kill switch, and accept the
  endpoint before it can report healthy.
- Credentials, one-time codes, tokens, and session material travel on stdin or a
  protected descriptor, never in arguments, environment dumps, or logs.
- Passwords are stored only in the current user's native credential vault. There is
  no plaintext or file-backed fallback.
- The application menu can export selected connections as a portable JSON archive
  containing their routes, organization metadata, saved services, remaining settings,
  and managed profile bundle. Credentials are optional: usernames remain readable,
  while passwords are encrypted independently with AES-256-GCM under a random 256-bit
  key that is shown once after export and is never written by TunnelBoard.
- Import validates the complete archive before showing its connections. The operator
  selects which entries to restore and is warned about name conflicts. A conflicting
  connection and its isolated container are removed before replacement. An invalid
  archive key can never produce guessed credentials; the operator may explicitly
  continue without restoring passwords.
- VPN profiles, certificates, private keys, local configuration, generated runtime
  artifacts, and databases stay outside Git.
- Driver images are built locally or embedded in a verified desktop artifact. They are
  never pulled as a startup fallback or published by this project. A desktop artifact
  carries every driver image and the diagnostics image in one multi-image archive;
  the explicit start or creation action that needs an image imports the whole
  archive at once and verifies every image ID it contains before trusting any of
  them.
- The local web application listens on loopback only. The pywebview desktop process
  imports no HTTP application framework and exposes no API listener.
- Privileged TUN operations go through TunnelBoard Routing Service v1: launchd on
  macOS, systemd on Ubuntu, and the Windows Service Control Manager on Windows. The
  application never receives administrator credentials.

TunnelBoard recognizes only its current `tunnelboard*` runtime resources and
`app.tunnelboard` platform identities. It does not import, adopt, mutate, or delete
state created by pre-rebrand development builds.

## Routing

Domain rules are evaluated before CIDRs, and direct/private fallback rules stay
last. One exception keeps port checks honest: sniffing reads the first bytes of a
connection, so the TUN has to accept every TCP handshake before it can route, and
`nc -z` reported any routed address as open, even with its VPN stopped. TCP to a
client's private networks is therefore routed before sniffing, where sing-box
decides before the handshake: a stopped VPN or a closed remote port is refused.
DNS over TCP on port 53 is still sniffed and hijacked first, UDP is unchanged, and
no early rule is emitted while another client routes domains through its internal
DNS, because such a domain may resolve into the network and must keep precedence.
Apply the regenerated routes once for the change to take effect.

### UDP over the SOCKS5 endpoint

TCP connections and UDP datagrams use the same loopback SOCKS5 endpoint.
Generated SOCKS outbounds enable `"udp_over_tcp": {"enabled": true, "version": 2}`;
the agent decodes SagerNet UoT v2 inside the isolated container. It publishes no UDP
relay port, accepts replies only from requested peers, bounds each session to 64
destinations, and closes all TCP and UDP sessions on tunnel loss. Rebuild driver
images and regenerate/apply routing configuration together when upgrading from a
TCP-only agent. Routing Service version 15 or newer is required to accept the UoT
configuration; update the service explicitly through the application before
applying the new routes. `block_quic` still controls the explicit UDP/443 drop policy.

### Connection selectors

Every rule routes through a per-connection `selector` tagged `vpn-<name>` whose two
members are the connection's SOCKS5 outbound, `socks-<name>`, and the routing
service's unavailable-destination page, `tunnelboard-unavailable`. The selector
defaults to the connection and interrupts existing connections whenever it
switches, so the routing service can park a connection that is not healthy without
reloading sing-box. The page listens on `sing_box.unavailable_page`, a loopback
`127.0.0.1:<port>` address that must not share the `clash_api` port, a
connection's SOCKS5 port or a sign-in callback port. When the key is absent it
defaults to `127.0.0.1:9091`, or the next port that is none of those. A port
already in use is a prerequisite warning, checked only while the page is on in
Settings, and never blocks a connection. Routing Service version 22 or newer
is required to accept the selectors; update the service and apply the regenerated
routes once. The generated configuration protects the local `clash_api`
controller with a secret, created once under `data/runtime/sing-box/` and readable
only by the operator; the Routing Service and the destination diagnostic send it
as a bearer token.

### TUN address

The template's `sing_box.tun_address` is `172.16.255.253/30`, outside Docker's
default address pools (`172.17.0.0/16` to `172.31.0.0/16`, and `192.168.0.0/16`):
every connection is its own Compose project with its own bridge network, and on
Linux the second one used to take `172.19.0.1`, the previous default. A
configuration that already exists keeps its address; change it only if it
overlaps a local network. The prerequisite check compares it with the host's
networks; on Windows it compares IPv4 networks only.

### DNS

Internal DNS is sent over TCP through the same client SOCKS5 outbound. The agent answers
DNS over TCP for the reserved address `192.0.2.53:53` itself, using only the resolvers of
its tunnel, never the container runtime's. With `sing_box.vpn_name_lookup`, the generated
DNS rules ask public DNS first and only then these resolvers, and accept an address only
inside the networks of the single connection that answered. See
[Names only a VPN knows](CONFIGURATION.md#names-only-a-vpn-knows). Public
gateway and authentication endpoints receive exact direct bootstrap rules so a
wildcard route cannot capture the connection that must establish the tunnel.

The native routing service connects tunnel-only namespaces to the sing-box DNS
endpoint: `/etc/resolver` on macOS, `systemd-resolved` on Linux, and the Windows DNS
client plus locally owned NRPT rules on Windows. Windows domain policy can override
local NRPT rules. TunnelBoard reports that condition in the UI and refuses to
activate domain-based routes; IP and CIDR routes remain available in configurations
that do not require those rules.

## Reconnection

Pangolin reuses its protected saved authorization after server restarts. Temporary
server or transport failures retry inside the existing container after 5, 10, 20,
40, and then 60 seconds until recovery or an explicit Stop. The SOCKS5
endpoint stays closed during recovery and the kill switch remains mandatory.
Rejected sessions, certificate errors, and explicit access denials require operator
action instead of automatic retries. When an explicit start finds that the saved
session expired, including under an organization's session-length policy, the driver
opens one new device sign-in in the same attempt.

After an established connection drops, OpenVPN, Fortinet, and Azure also keep
native reconnection active without the former 90-second cutoff. When a process
exits and authorization can be reused, process recovery uses delays from 5 to 60
seconds. Credentials remain in memory; new OTP requests and explicit authentication
or certificate rejections still require operator action. Azure waits for token
renewal during an Entra outage instead of sending an expired access token.

Fortinet SAML can reconnect only while openfortivpn retains its authenticated
session; losing that process requires a new sign-in. A Fortinet `persistent_interval`
of `0` preserves the existing bounded behavior. Stop cancels recovery for every
driver, and SOCKS remains closed with the kill switch checked throughout recovery.

## Routing service

TunnelBoard never silently installs the container runtime or its native routing
service. Each desktop artifact carries exactly one native service v1 executable and
one matching official precompiled sing-box executable. Explicit setup verifies and
installs both together; runtime download, compilation, `PATH` discovery, and adoption
of a host sing-box installation are forbidden.

A driver that needs device access cannot start on rootless Podman. In a Podman
machine the application changes the machine's mode. On a Linux host there is no
machine, so the packaged routing-service executable, run once through `pkexec` after
the operator confirms, writes two systemd units of its own: a socket at
`/run/tunnelboard-podman/podman.sock` that only that operator's account can open, and
the `podman system service` that answers on it as root. The application then points
Podman and Compose at that socket through `CONTAINER_HOST` and `DOCKER_HOST`, unless
the operator already selected another engine with one of those or with
`CONTAINER_CONNECTION`; the switch is not offered then. A `DOCKER_HOST` naming the
account's own rootless socket, which `podman-docker` exports at every login, is not
such a selection. Access to the socket is equivalent to administrator access, which the confirmation states. The
system's own `podman.socket` and the operator's rootless containers are not changed,
and package removal deletes both units.

Routing Service 17 or newer rejects startup when an existing TUN or controller
belongs to an unsupervised process. It also reports an unexpected sing-box exit as
a routing failure. Update the service explicitly through the application after
upgrading. If a previous sing-box remains orphaned, an administrator must stop
that verified process before routing can start; TunnelBoard does not terminate
unrelated host processes automatically.

Routing Service 18 adds operating-system ownership of child cleanup: sing-box stays
in the launchd job's process group on macOS, systemd explicitly cleans the entire
service cgroup on Linux, and Windows creates the child inside a non-inherited
kill-on-close Job Object. Service updates must stop the previous supervisor before
replacing its executables. An unexpected child exit disables routing and clears
managed resolver state without an automatic restart loop. Install this service
update explicitly through the application; existing orphaned processes still need
the administrator recovery described above.

Routing Service 20 starts with routing stopped. It never restores the routing it
had before the machine or the service restarted, and clears resolver state left
from before; sing-box runs again only when TunnelBoard applies routing, which the
desktop application does when it starts. Routes therefore never outlive the
application that shows them. Install this update explicitly through the
application.

While an installed routing service is stopped, failed or outdated, the application
refuses to start or restart a connection: the tunnel would read as connected although
none of its destinations opens on the host. The Connections tab says so and offers to
start, repair or update the service. Without an installed service, connections still
start and serve their local SOCKS5 endpoints.

## Unavailable destination page

When routing is active and a website routed through a connection is opened while
that connection is not healthy, the browser shows a TunnelBoard page that names the
connection, explains why it is unavailable (stopped, starting, waiting for sign-in,
a one-time code, a certificate confirmation, an image update, and so on), and says
what to do next, instead of a connection error. The page follows the application
language and the computer's light or dark appearance, and it reloads by itself once the
connection is back.

- The routing service serves the page from its own process on the loopback
  `sing_box.unavailable_page` address. It answers only TCP port 80 and, when its
  certificate is trusted, port 443. Every other port, UDP, and every destination
  outside the parked connection's routes is refused, so a terminal tool sees the
  same refusal it saw before. A port scan of a parked network reports 80 and 443 as
  open.
- The application publishes a short-lived lease from connection monitoring that
  lists which connections are parked and why. The lease expires after 30 seconds
  without renewal; on expiry, on service stop, and on routing deactivation every
  selector returns to its connection. The page therefore never holds traffic
  away from a healthy connection when the application is gone.
- Responses are `503` with `Cache-Control: no-store`, `Connection: close`, a
  per-response content security policy, and no HSTS, so nothing about the page
  survives the connection coming back. Clients that ask for JSON or plain text get
  a matching body.
- HTTPS uses a per-installation ECDSA certificate authority whose private key is
  readable only by the routing service. Leaf certificates last 24 hours and are
  issued only for names and addresses routed through a parked connection.
- The application trusts that authority, for websites only and in the current user's
  own store, right after it installs or updates the routing service and whenever it finds
  the service up without that trust. A refusal is remembered until the routing
  service is removed and installed again. Removing the service or preparing an
  uninstall removes the trust. Without it, HTTPS websites keep showing a connection
  error.
- On macOS the authority goes into the login keychain, and on Windows into the
  current user's root store. Each system shows its own confirmation, which no
  administrator approval can skip. Uninstalling the Windows package without
  preparing the uninstall first leaves the authority in that store, but its private
  key is deleted with the service.
- On Linux there is no such confirmation. The routing service installer also adds the
  authority to the system's certificate store, so it is trusted by every user and by
  every program that reads that store, including command-line tools. On Fedora that
  covers the browsers too. On Debian and Ubuntu, Chrome and Firefox do not read it, so
  they are covered only for users who run TunnelBoard.
- For those browsers the application adds the authority to the current user's shared
  NSS database, which Chrome, Chromium, Edge, and Brave read, and to each profile of
  Firefox, LibreWolf, Waterfox, Zen, and Floorp, including one created while
  TunnelBoard is running. This needs `certutil`, which the native packages install.
  Reopen a browser that was already open. On Debian and Ubuntu, a Firefox profile with
  a primary password refuses the change and keeps showing a certificate warning.
- Removing the service or the package removes the trust from both places.
- Websites whose names resolve only through a connection's internal DNS cannot reach
  the page while that connection is down, because the name never resolves; the
  browser shows its usual name-resolution error.

Routing Service version 22 or newer serves the page, and version 24 or newer adds the
certificate to the system on Linux; update the service and apply the regenerated
routes once.
