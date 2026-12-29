# TunnelBoard

**Your multi-VPN hub.**

TunnelBoard is a cross-platform desktop control center for multiple isolated VPN
tunnels and selective domain, IP, and CIDR routing. It keeps several corporate VPNs
connected at the same time without installing vendor clients or profiles directly on
the host and without allowing one tunnel to overwrite another tunnel's routes or DNS.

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

TunnelBoard currently supports four versioned drivers:

| Driver | Transport | Authentication | Input |
| --- | --- | --- | --- |
| `openvpn` | OpenVPN 2 | password, certificate, OTP | imported `.ovpn` bundle |
| `fortinet` | openfortivpn | password, OTP, SAML | gateway fields |
| `azure` | patched OpenVPN 2 | Entra OIDC | imported `azurevpnconfig.xml` |
| `pangolin` | official Pangolin CLI | device authorization | HTTPS server origin |

Pangolin reuses its protected saved authorization after server restarts. Temporary
server or transport failures retry inside the existing container after 5, 10, 20,
40, and then 60 seconds until recovery or an explicit Stop. The SOCKS5
endpoint stays closed during recovery and the kill switch remains mandatory.
Rejected sessions, certificate errors, and explicit access denials require operator
action instead of automatic retries.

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

## Status

Releases are published on the
[releases page](https://github.com/jhenrique09/tunnelboard/releases) and at
[tunnelboard.app](https://tunnelboard.app). The application is used daily by its
maintainer, and the driver contract and routing model are settled. **Check for
updates** in the application menu compares the installed version with the newest
stable release; it runs only when you open it and never installs anything itself.

The detailed architecture records, the implementation plan, and the retired proofs
of concept are kept in a private companion repository. Outside contributors cannot
read them; [CONTRIBUTING.md](CONTRIBUTING.md) explains how to work around that.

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

## Architecture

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

Domain rules are evaluated before CIDRs, and direct/private fallback rules stay
last. One exception keeps port checks honest: sniffing reads the first bytes of a
connection, so the TUN has to accept every TCP handshake before it can route, and
`nc -z` reported any routed address as open, even with its VPN stopped. TCP to a
client's private networks is therefore routed before sniffing, where sing-box
decides before the handshake: a stopped VPN or a closed remote port is refused.
DNS over TCP on port 53 is still sniffed and hijacked first, UDP is unchanged, and
no early rule is emitted while another client routes domains through its internal
DNS, because such a domain may resolve into the network and must keep precedence.
Apply the regenerated routes once for the change to take effect. TCP connections and UDP datagrams use the same loopback SOCKS5 endpoint.
Generated SOCKS outbounds enable `"udp_over_tcp": {"enabled": true, "version": 2}`;
the agent decodes SagerNet UoT v2 inside the isolated container. It publishes no UDP
relay port, accepts replies only from requested peers, bounds each session to 64
destinations, and closes all TCP and UDP sessions on tunnel loss. Rebuild driver
images and regenerate/apply routing configuration together when upgrading from a
TCP-only agent. Routing Service version 15 or newer is required to accept the UoT
configuration; update the service explicitly through the application before
applying the new routes. `block_quic` still controls the explicit UDP/443 drop policy.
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
The template's `sing_box.tun_address` is `172.16.255.253/30`, outside Docker's
default address pools (`172.17.0.0/16` to `172.31.0.0/16`, and `192.168.0.0/16`):
every connection is its own Compose project with its own bridge network, and on
Linux the second one used to take `172.19.0.1`, the previous default. A
configuration that already exists keeps its address; change it only if it
overlaps a local network. The prerequisite check compares it with the host's
networks; on Windows it compares IPv4 networks only.
Internal DNS is sent over TCP through the same client SOCKS5 outbound. Public
gateway and authentication endpoints receive exact direct bootstrap rules so a
wildcard route cannot capture the connection that must establish the tunnel.

The native routing service connects tunnel-only namespaces to the sing-box DNS
endpoint: `/etc/resolver` on macOS, `systemd-resolved` on Linux, and the Windows DNS
client plus locally owned NRPT rules on Windows. Windows domain policy can override
local NRPT rules. TunnelBoard reports that condition in the UI and refuses to
activate domain-based routes; IP and CIDR routes remain available in configurations
that do not require those rules.

### Unavailable destination page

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

The host depends only on `tunnelboard_tunnel_contract`. Driver images carry
`tunnelboard_tunnel_agent` and one vendor plugin; they never carry FastAPI, Uvicorn,
or the local database.

## Requirements

- Python 3.11 or newer, for the standard-library CLI and for the `browser`,
  `desktop`, and `credentials` extras;
- Docker Compose v2, Docker-compatible OrbStack, or a validated Podman setup. On an
  SELinux host the generated Compose project labels its mounts and runs a driver that
  uses `/dev/net/tun` as `container_engine_t`, which needs no change to the policy;
- Node.js 26 LTS and npm for frontend development (22.17 or a later 22.x release,
  and 24, also satisfy SvelteKit 3 and Vitest 5);
- the pinned sing-box `1.14.10` release embedded in packaged desktop artifacts;
- macOS 26 or newer for either supported macOS architecture, matching the minimum
  declared by the tested official sing-box release;
- a native credential backend: Keychain on macOS, Credential Manager on Windows, or
  Secret Service in the Linux graphical session;
- Go 1.27 only when building native desktop artifacts from source.

TunnelBoard never silently installs the container runtime or its native routing
service. Each desktop artifact carries exactly one native service v1 executable and
one matching official precompiled sing-box executable. Explicit setup verifies and
installs both together; runtime download, compilation, `PATH` discovery, and adoption
of a host sing-box installation are forbidden.

## Install

There is no published release yet, so there is nothing to download. Until the first
tag exists, run TunnelBoard from a source checkout:

```bash
git clone https://github.com/jhenrique09/tunnelboard.git
cd tunnelboard
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser,desktop,dev]'
npm --prefix web ci
```

Continue with [Quick start](#quick-start) below, or with
[QUICK_START.md](QUICK_START.md) for the full platform walkthrough including driver
image builds and the routing service.

Installing TunnelBoard never installs or starts TunnelBoard Routing Service. That
privileged service is always an explicit action you take from the application, and
your operating system asks for authorization first.

Releases are published as GitHub Release assets: Windows Setup and MSI, macOS DMG,
Fedora RPM, Ubuntu DEB, and portable archives, for the platforms listed under
[Desktop artifacts](#desktop-artifacts). They are not signed yet, so Windows and macOS
warn before the first launch. Every file has a SHA-256 checksum, and the Linux packages
carry a build provenance attestation.

## Repository layout

```text
tunnelboard/             host application package
drivers/
  contract/              dependency-free versioned wire contract
  agent/                 in-container supervisor, kill switch, and SOCKS5 server
  plugins/               OpenVPN, Fortinet, Azure, and Pangolin plugins
  images/                local-only driver image definitions
web/                     SvelteKit static SPA
site/                    static product website for tunnelboard.app
routing-service/         portable Go service and native platform adapters
templates/               generated Compose and sing-box templates
packaging/               desktop metadata, icons, notices, and PyInstaller spec
scripts/                 browser, desktop, build, and verification entry points
tests/                   backend, driver, security, and packaging tests
clients.example.json     versioned empty configuration template
tunnelboard.py           standard-library-compatible source CLI
```

## Data locations

Mutable data belongs in the platform AppData root in packaged releases:

- macOS: `~/Library/Application Support/TunnelBoard`;
- Windows: `%LOCALAPPDATA%\TunnelBoard`;
- Linux: `$XDG_DATA_HOME/tunnelboard` or `~/.local/share/tunnelboard`.

In a source checkout, `clients.json`, `clients/`, `generated/`, and `data/` are local,
ignored runtime inputs. The local database is `data/tunnelboard.sqlite3`.

## Quick start

Read [QUICK_START.md](QUICK_START.md) for complete platform prerequisites, host
routing setup, desktop development, and packaging instructions.

This assumes the checkout and virtual environment from [Install](#install). Add the
`packaging` group as well if you intend to build desktop artifacts:

```bash
.venv/bin/python -m pip install -e '.[browser,desktop,dev,packaging]'
```

Initialize the local configuration and validate generated artifacts without probing
or changing host networking:

```bash
python3 tunnelboard.py gen --skip-host-checks
```

Build the required driver images locally:

```bash
python3 tunnelboard.py drivers list
python3 tunnelboard.py drivers build openvpn
python3 tunnelboard.py drivers build fortinet
python3 tunnelboard.py drivers build azure
python3 tunnelboard.py drivers build pangolin
```

Every driver image builds FROM the local shared base `tunnelboard/base` (Ubuntu 26.04
with the agent), which each `drivers build` builds or reuses first. A driver is
trusted only while it was built on the base this machine currently trusts, and no
build lets the container runtime fetch the base from a registry. Each `drivers build`
also builds the diagnostics image `tunnelboard/diagnostics` on the same base; a
start or creation builds it too when it is missing, never the diagnostics dialog.

Build the SPA and run the loopback web application:

```bash
npm --prefix web run build
.venv/bin/tunnelboard-web --port 8844
```

Run the desktop shell, which reuses the same SPA without starting FastAPI or Uvicorn:

```bash
.venv/bin/python scripts/run-desktop.py
```

For HMR with checkout-local data, use the standard development launchers:

```bash
.venv/bin/python scripts/run-browser-dev.py
.venv/bin/python scripts/run-desktop-dev.py
```

Development operation failures include the operation ID, kind, last execution step and
a redacted traceback in the launching terminal. The routing-service log dialog
contains service output; failures in the application before the service accepts a
configuration appear in the application diagnostics instead. The generated sing-box
configuration logs at `warn` level, so the log records failures rather than every
destination the host opens, and the Routing Service keeps each log to 8 MiB plus
one previous generation.

The connection diagnostics dialog includes a guided TCP check. Enter a domain or
IP address and a port, or use **Use Oracle port (1521)** for an Oracle listener,
then select **Check TCP port**. Results distinguish access through the VPN SOCKS5
endpoint from access through host routing and report observed outbound evidence
when available. A successful TCP connection does not validate database credentials,
an Oracle service name, or subsequent SCAN redirects; redirected listener IPs must
also have VPN routes. Advanced ping, traceroute, curl and the terminal run in a
short-lived diagnostics container that shares only the VPN container's network, so
they reach what the tunnel reaches, through its kill switch; they do not test host
ICMP through SOCKS5. See `drivers/images/diagnostics/README.md`, which also lists
the manual checks for this path.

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

Quitting the desktop application stops every running connection and then host
routing, however it quits: the tray's only exit item, Stop all connections and quit;
the application menu or the Dock; or closing the window while the tray is off.
Closing the window while the tray is on only hides it. A failure to stop is shown
in a notification when quitting from the tray, and written to the log otherwise;
the application still exits.

Every source-checkout launcher first runs the shared native-resource preparation
step. It compiles Routing Service v1 with Go and stages the checksum-verified pinned
sing-box under the ignored `native/routing-service/` directory. The step is skipped
when the service source digest, commit, sing-box version, catalogue, sizes, and hashes
already match. Packaged applications never contain or invoke this development build
step; they only verify their immutable bundled resources.

The dedicated AppData launchers keep code and frontend assets in the checkout while
using the platform `clients.json`, profiles, generated artifacts, logs, preferences,
and database:

```bash
.venv/bin/python scripts/run-browser-dev-app-data.py
.venv/bin/python scripts/run-desktop-dev-app-data.py
```

The desktop development launcher prints its source directory, Python interpreter,
frontend URL and data mode at startup. Quit any existing application through its
application or tray menu first; closing its window can leave it running. Desktop
development refuses to reuse that existing instance, so a packaged or older window
cannot silently replace the checkout session.

Desktop development also prints frontend readiness flags and records them in
`data/runtime/desktop-frontend.json` under the selected data root. The probe uses
native JavaScript execution so it can report a missing bridge; it records no
session token or page content. This helps distinguish an unavailable bridge from
a loaded frontend whose application handshake has not completed.

These opt-in launchers never create or copy the platform configuration and fail if
its `clients.json` is absent. Close the installed TunnelBoard application before
using them so two application processes do not share mutable AppData concurrently.

## Configuration

`clients.json` is created atomically from the versioned, empty
[`clients.example.json`](clients.example.json) template. Existing local configuration
is never overwritten during initialization.

The sing-box release is pinned by the application, not by `clients.json`, so a
configuration keeps working across application releases. A `sing_box.version` key
written by an earlier release is ignored, whatever it names.

The top-level configuration selects the sing-box TUN settings and the container
runtime. Each client has a stable name and index, a registered driver, a supported
authentication method, driver-specific non-secret configuration, and an ordered
`routes` list. The optional `favorite` boolean and `group` string organize the local
dashboard and connection archive without changing routing or tunnel behavior. Group
names are normalized, limited to 64 characters, and compared without case. A
favorite is listed in Favorites and also in its own group, and a group's count and
its start, stop, and restart actions always target the same connections, whatever filter is
applied. In the dashboard, `/` or Command+F (Control+F outside Apple platforms)
focuses the connection search, Command+K (Control+K) opens the command palette, the
arrow, Home, and End keys move between rows, and Shift+F10 or the context menu key
opens a row's actions. Route entries persist an explicit type:

```json
{"type": "domain", "value": "internal.customer-a.example"}
```

```json
{"type": "ip", "value": "10.20.30.40", "alias": "database.customer-a.example"}
```

```json
{"type": "network", "value": "10.20.0.0/16"}
```

A network route may also carry `"origin": "vpn"`, which marks it as a network the
connection's own VPN offered and the operator accepted in review:

```json
{"type": "network", "value": "10.20.0.0/16", "origin": "vpn"}
```

`origin` is accepted only on `network` routes and only with the value `vpn`; a route
without it was added by the operator. It never reaches the generated sing-box
configuration, so a change that only affects `origin` needs no route activation.
Editing a route in the route dialog makes it a route added by you. Every other route
change, routing-history restore, export, and import keeps `origin` unchanged.
`clients.example.json` stays an empty template, so it has no route example.

Use only neutral example identifiers in tracked artifacts. Real profiles and every
referenced certificate or key must remain below `clients/<client>/` and must never be
forced into Git.

### Networks offered by the VPN

Every registered driver reports which networks its gateway installed on the tunnel
interface inside the connection's own container. The agent reads them from the
kernel routing table (`/proc/net/route` and `/proc/net/ipv6_route`), drops default,
loopback, link-local, multicast, and endpoint routes, reports the tunnel's own
address pool separately, and lets a driver mark its own control-plane addresses as
infrastructure. The offer is `settling` until two reads at least 10 seconds apart
agree, and it is bounded to 512 networks. The status observation carries only a
count, flags, and a fingerprint; the host fetches the list with
`tunnelboard-driver routes --json` once per new fingerprint, from a verified
container only, and validates and re-filters every value itself.

TunnelBoard then compares the offer with the connection's saved routes and shows
route updates for review. Accepted networks are saved as routes with
`"origin": "vpn"` ("From VPN"); every other route is "Added by you" and route
synchronization never adds, edits, removes, or reorders one. Saves go through the
same revision-aware path as every route change, so routing history and restore cover
them, and nothing is activated until the operator applies routes. By default a
connection notifies once per changed offer (`notify`); `off` disables route updates
and `sync_automatically` saves conflict-free additions at once and removes networks
the VPN stopped offering after the offer has been stable for 5 minutes, still
without activating them. Notifications, operation records, and route-update events
contain counts only, never network values. A connection whose image predates this
feature reports route updates as unavailable until its image is rebuilt.

Reviewed import of what a gateway already installs is not dynamic route discovery:
DNS-assisted discovery and importing pushed DNS search domains remain out of scope.

### Experimental transport endpoint exclusion

The optional `sing_box.transport_endpoint_exclusion` boolean lists VPN gateways'
public transport addresses in the TUN inbound's `route_exclude_address`, so the
operating system routes that traffic outside the TUN. Omit it to follow the
per-platform default in `tunnelboard/transport_exclusion.py`, which is currently
`false` on macOS, Linux, and Windows; `clients.example.json` deliberately leaves it
unset.

Only single public unicast hosts are emitted, as `/32` or `/128` prefixes, at most 32
per configuration. Private, shared (CGNAT), loopback, link-local, multicast,
reserved, FakeIP (`198.18.0.0/15` and `fc00::/18`) addresses, and any address inside
a client's routed IP, CIDR, or alias, are reported as not excludable and keep using
the TUN. Offline generation uses only endpoints configured as IP literals and never
resolves names; route activation resolves gateway names with a bounded timeout.
Routing Service version 19 or newer is required to accept `route_exclude_address`;
update the service explicitly through the application before enabling the setting.

When the setting is enabled, route activation keeps a running connection up only if
every address its container was started with is excludable and already excluded by
the active routes, and its driver inputs are unchanged since it started. Each
container start records those addresses, with a fingerprint of the driver document,
the Compose file and the client's input files (not its routes), beside its runtime
directory, and regeneration moves a kept connection's runtime directory unchanged. A
connection whose profile or driver settings changed is reported as
`configuration_changed` and restarted, so it never keeps running stale settings.
Progress messages name the connections that stay up and those that restart. Every
other running connection, including Pangolin, whose WireGuard peer is learned only
at runtime, is stopped and restarted as before, as is the first activation after
the setting is enabled. After activation each kept connection must report an
established tunnel, a loaded kill switch, and an accepting endpoint continuously for
10 seconds within 60 seconds; otherwise it is restarted the same way and the
fallback is recorded in the routing activation outcome.
`python3 tunnelboard.py transport-exclusion [--resolve]` reports per-connection
coverage without changing any state; `--resolve` looks gateway names up with a
bounded timeout.

## CLI

The source CLI uses Python 3.11 or newer and the standard library only. The main commands are:

```text
python3 tunnelboard.py gen [--skip-host-checks]
python3 tunnelboard.py up [CLIENT ...]
python3 tunnelboard.py down [CLIENT ...]
python3 tunnelboard.py status
python3 tunnelboard.py test CLIENT
python3 tunnelboard.py shell CLIENT
python3 tunnelboard.py drivers list
python3 tunnelboard.py drivers capabilities DRIVER
python3 tunnelboard.py drivers build DRIVER
python3 tunnelboard.py auth submit CLIENT CHALLENGE_ID
python3 tunnelboard.py auth cancel CLIENT CHALLENGE_ID
python3 tunnelboard.py host-tun
python3 tunnelboard.py transport-exclusion [--resolve]
python3 tunnelboard.py routes list CLIENT
python3 tunnelboard.py routes offered CLIENT [--check]
python3 tunnelboard.py routes sync CLIENT [--add CIDR ...] [--remove CIDR ...]
python3 tunnelboard.py routes keep CLIENT CIDR | routes keep --all
python3 tunnelboard.py routes manage CLIENT CIDR
python3 tunnelboard.py install
python3 tunnelboard.py reload
python3 tunnelboard.py deactivate
python3 tunnelboard.py install-routing-service
python3 tunnelboard.py uninstall-routing-service
```

Interactive answers are JSON read from stdin. Do not place them in the argument list:

```bash
echo '{"otp":"123456"}' | python3 tunnelboard.py auth submit customer-a <challenge-id>
```

## Development validation

Backend and cross-cutting validation:

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile tunnelboard.py
python3 tunnelboard.py gen --skip-host-checks
```

The route-sync network-namespace scenarios in `tests/test_route_sync_netns.py` run
with the suite on Linux, inside an unprivileged user and network namespace with
`dummy` links and no TUN device. On macOS and other hosts, run them in a throwaway
container of the locally built `tunnelboard/base` image, which never pulls or
builds:

```bash
python3 scripts/run-netns-tests.py
```

CI sets `TUNNELBOARD_REQUIRE_NETNS_TESTS=1`, which turns their skip into a failure.

Frontend validation:

```bash
cd web
npm run check
npm test
npm run build
```

Desktop packaging changes also require the focused bundle tests and, on a supported
native host, an unsigned build through `scripts/build-desktop.py`. Automated
validation must never start a VPN container, install system files, alter routes, or
create a TUN interface.

The default command is `python scripts/build-desktop.py --unsigned`. It reads the
development version (`dev`) from `web/package.json` and writes artifacts to `out/`
at the repository root. Repeated local unsigned builds replace matching artifacts
from the previous run. Release automation passes the numbered release explicitly
through `--version`; use that option or `--output-dir` to override the local defaults.

Desktop artifacts are built only from the hash-locked environment in
`packaging/requirements/desktop-build.lock`, which pins every distribution of the
`desktop` and `packaging` extras, including transitive ones and the build backends,
by version and SHA-256 for every desktop target. Install it with
`python scripts/install-locked-build-environment.py` in the interpreter that builds;
`build-desktop.py` refuses to run when the environment differs, including when it
holds a package the lock does not name. Use a fresh virtual environment: a hosted
interpreter can ship packages of its own (the macOS one on GitHub runners carries
`certifi`), and the release workflows build in one for that reason. pywebview, whose
pinned git commit cannot carry a hash, and the project itself are installed without
dependencies and without build isolation. Development installs and validation jobs
keep `pip install -e`. After changing a pin in those extras, regenerate the lock
with `python scripts/lock-desktop-build.py`, which needs
[uv](https://docs.astral.sh/uv/).

## Continuous integration

GitHub Actions and GitLab CI are independent, additive CI providers. GitHub keeps
the native Windows, macOS, Linux, and release workflows under
`.github/workflows/`. GitLab.com uses `.gitlab-ci.yml` and `scripts/ci/` without
calling, replacing, or generating those GitHub workflows.

Branch, pull-request, merge-request, and manually started CI pipelines validate the
Python application, Svelte SPA, and Go routing service without building driver images
or uploading artifacts. The frontend production build remains a validation check.
For internal testing, the manual Desktop Build workflow creates unsigned artifacts
for one selected platform without creating a tag or release. Desktop Release builds
the complete native release matrix and publishes it on GitHub.
Both providers cancel interruptible CI work from older commits on the same branch
or merge request. GitHub manual CI runs and automatic pushes use separate
cancellation groups. Release workflows remain non-interruptible.

## Desktop artifacts

The desktop dependency pins pywebview to upstream commit
`3b5606715bb35467d96a3d831de37b920af4e993` on `master`, including the macOS
multi-monitor drag correction from [PR #1828](https://github.com/r0x0r/pywebview/pull/1828),
which no release carries yet, and the asset server's `Host` check and its fallback
when its fixed port is taken.
The application retains its frameless window on all desktop platforms.

Native packages use the TunnelBoard identity throughout:

- application bundle: `TunnelBoard.app` on macOS;
- bundle identifier: `app.tunnelboard.desktop`;
- executable and onedir bundle: `TunnelBoard`;
- release artifacts: `tunnelboard-<version>-<target>`;
- application and tray assets: `packaging/icons/`.

The native release matrix is macOS 26 arm64 and x86_64, Ubuntu x86_64 and arm64,
Fedora Workstation 44 x86_64 and aarch64, and Windows 11 x86_64 and arm64; the MSI
refuses to install on Windows 10. Normal
Windows users install the WiX Burn Setup executable; managed environments may deploy its
MSI directly. Setup follows the Windows display language, in English or
Brazilian Portuguese; `/lang 1033` or `/lang 1046` chooses one, and the MSI's own
messages are in English. Ubuntu uses DEB and Fedora uses RPM packages, all with
native launcher, icon, dependency, upgrade, and uninstall integration. ZIP and
TAR.GZ remain unmanaged portable alternatives for advanced users; each Linux
TAR.GZ includes `uninstall-tunnelboard`.

Installing the desktop application never installs or starts TunnelBoard Routing
Service. That privileged service remains an explicit UI setup action. Native package
removal and the portable Linux uninstaller stop and remove configured TunnelBoard
container names and registered driver image references, then remove the independently
installed routing service and its protected sing-box copy. The cleanup preserves
AppData, imported profiles, credentials, and the database. On macOS, use **Prepare uninstall** in Settings before
quitting the app and moving it to the Trash because Finder provides no application
uninstall hook.

Container cleanup during package removal is best effort on every platform: a stopped
container runtime or an invalid `clients.json` is reported, and removal continues.
The routing service's own directories (its executables, state and logs) are removed
once empty. Installing another Windows build over an existing one, including a build
of the same version, replaces it without this cleanup. Two limits apply to the per-user cleanup:

- Linux package removal looks for each user's configuration only under
  `~/.local/share/tunnelboard`. A configuration kept under a custom
  `XDG_DATA_HOME` is not cleaned; stop its connections, or run the installed
  `TunnelBoard` executable with `--uninstall-cleanup-runtime --config <path>` as
  that user, before removing the package.
- On Windows, the MSI cleans the containers and images of the user who runs the
  uninstall only, from that user's AppData. Other users of the same machine should
  stop their connections before an administrator removes TunnelBoard.

Pushes, pull requests, and manual Desktop CI runs perform validation only.
For internal testing on another machine, open **Actions > Desktop Build > Run
workflow**, choose a branch and one platform: `windows-x86_64` (the default),
`windows-arm64`, `macos-arm64`, `macos-x86_64`, `linux-x86_64`, or `linux-arm64`.
Only the selected platform and its required driver architecture are built. Windows
includes ZIP, MSI, and Setup; Linux includes TAR.GZ, DEB, and RPM; macOS includes DMG.
These builds are unsigned and require no release signing secrets. Download the
`desktop-<platform>` artifact from the completed run's **Artifacts** section; Linux
RPMs are in `desktop-rpm-<platform>`. Every Linux package is also installed,
diagnosed, and removed in pristine containers: the RPM on Fedora 44 and 45, the DEB on
Debian 12 and 13 and Ubuntu 22.04 and 24.04. Artifacts are retained for one day. No
tag or GitHub Release is created. For example:

```sh
gh workflow run desktop-build.yml --ref main -f platform=windows-x86_64
```

To publish a release, start **Actions > Desktop Release > Run workflow** from `main`
with a release version. For example:

```sh
gh workflow run desktop-release.yml --ref main -f version=1.2.3
```

The `platforms` input defaults to `all`. Choose `macos` to publish only the unsigned
`macos-arm64` and `macos-x86_64` artifacts: the Linux, Windows, and RPM jobs are
skipped, both driver-image architectures are still built because the two macOS
targets consume them, and the release notes state that Linux and Windows packages
are not included. Every check that applies to the macOS artifacts still runs. A
published release is immutable, so the other platforms then need a later version:

```sh
gh workflow run desktop-release.yml --ref main -f version=1.2.3 -f platforms=macos
```

The manually started release workflow verifies the
embedded multi-image driver archive by size and SHA-256, and every image in it by
platform, reference, and loaded image ID, attests
Linux TAR.GZ, DEB, and RPM artifacts, and publishes the verified matrix as durable
GitHub Release assets. No package is signed, and the release notes say so. The build
scripts can still sign Windows and RPM packages when `--unsigned` is omitted and a
certificate or key is available.
Normal releases are started manually from `main` with a strict SemVer input; after
all gates pass, the workflow creates the annotated `v<version>` tag and an immutable
published release automatically. Existing published assets are never overwritten.

**About TunnelBoard** shows `dev` for a source checkout, `0.0.0-ci.<run_number>` for
internal Desktop Build artifacts, or the SemVer release version,
together with the development or release channel, short source commit, and native
target. The same release identity is embedded in package metadata, including Windows
executable properties, but is never written to mutable application configuration.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first:
it covers the development setup, the architecture invariants a change must preserve,
the validation commands, and the rule that no real customer identifier, profile,
certificate, or credential may ever enter a tracked file.

Architecture changes, new drivers, driver-contract changes, routing-model changes,
and packaging changes need an issue and a confirmed approach before code, because the
normative design records are not public.

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

TunnelBoard handles VPN credentials and installs a privileged routing service. Report
vulnerabilities privately through GitHub, never in a public issue. See
[SECURITY.md](SECURITY.md) for the process, the scope, and the invariants a report
should measure the application against.

## License

TunnelBoard is free software licensed under the GNU General Public License, version 3
or later. See [LICENSE](LICENSE).

Third-party components keep their own licenses. Notices shipped with desktop
artifacts are listed in
[packaging/licenses/THIRD_PARTY_NOTICES.txt](packaging/licenses/THIRD_PARTY_NOTICES.txt),
and each artifact carries a build manifest and SBOM with exact component versions.
sing-box is distributed unmodified under GPL-3.0-or-later; OpenVPN, openfortivpn, and
the other vendor clients stay inside their driver images under their own licenses.

The TunnelBoard name, wordmark, and icon are project artwork covered by the same
license for copying and modification, but the license grants no trademark rights: a
fork must not present itself as the official product. See
[packaging/icons/BRAND_ASSETS.md](packaging/icons/BRAND_ASSETS.md).

## Project identity

The canonical product origin is [tunnelboard.app](https://tunnelboard.app). Current
documentation, downloads, and status services use subdomains of that origin only
when those services actually exist. Repository and DNS renames are owner-operated
external actions and are not performed by build or validation scripts.
