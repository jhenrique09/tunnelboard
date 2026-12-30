# Configuration

The application writes this file for you. Read this page to edit it by hand, to
understand an exported archive, or to use the [command line](CLI.md).

- [Data locations](#data-locations)
- [`clients.json`](#clientsjson)
- [Networks offered by the VPN](#networks-offered-by-the-vpn)
- [Experimental transport endpoint exclusion](#experimental-transport-endpoint-exclusion)

## Data locations

Mutable data belongs in the platform AppData root in packaged releases:

- macOS: `~/Library/Application Support/TunnelBoard`;
- Windows: `%LOCALAPPDATA%\TunnelBoard`;
- Linux: `$XDG_DATA_HOME/tunnelboard` or `~/.local/share/tunnelboard`.

In a source checkout, `clients.json`, `clients/`, `generated/`, and `data/` are local,
ignored runtime inputs. The local database is `data/tunnelboard.sqlite3`.

## `clients.json`

`clients.json` is created atomically from the versioned, empty
[`clients.example.json`](../clients.example.json) template. Existing local configuration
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

The same marks a domain the VPN announced, which is always a wildcard:

```json
{"type": "domain", "value": "*.corp.customer-a.example", "origin": "vpn"}
```

`origin` is accepted only on `network` routes and on wildcard `domain` routes, and only
with the value `vpn`; a route without it was added by the operator. It never reaches the generated sing-box
configuration, so a change that only affects `origin` needs no route activation.
Editing a route in the route dialog makes it a route added by you. Every other route
change, routing-history restore, export, and import keeps `origin` unchanged.
`clients.example.json` stays an empty template, so it has no route example.

Use only neutral example identifiers in tracked artifacts. Real profiles and every
referenced certificate or key must remain below `clients/<client>/` and must never be
forced into Git.

## Networks offered by the VPN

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

## Experimental transport endpoint exclusion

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
