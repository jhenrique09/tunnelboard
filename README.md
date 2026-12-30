<p align="center">
  <img src="docs/images/banner.svg" width="100%" alt="TunnelBoard: every corporate VPN connected at the same time. One container per VPN, only the routes you choose, on macOS, Windows, and Linux.">
</p>

<p align="center">
  <a href="https://github.com/jhenrique09/tunnelboard/actions/workflows/desktop-ci.yml"><img alt="Desktop CI" src="https://github.com/jhenrique09/tunnelboard/actions/workflows/desktop-ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/jhenrique09/tunnelboard/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/jhenrique09/tunnelboard?label=release&color=2ea44f"></a>
  <a href="LICENSE"><img alt="License: GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue"></a>
  <img alt="Platforms: macOS, Windows, and Linux" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-0B1220">
  <a href="https://tunnelboard.app"><img alt="Website: tunnelboard.app" src="https://img.shields.io/badge/website-tunnelboard.app-0ea5e9"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#first-connection">First connection</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SUPPORT.md">Help</a>
</p>

# TunnelBoard

A desktop app that keeps **several corporate VPNs connected at the same time**. Each VPN
runs in its own isolated container, and only the domains, IP addresses, and networks you
choose go through it. No vendor client on your machine, and no tunnel overwriting another
tunnel's routes or DNS.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/public/assets/screenshots/en/workspace-dark.png">
    <img src="site/public/assets/screenshots/en/workspace-light.png" width="100%" alt="The connections workspace: five connections in groups. Three are connected, one is waiting for a browser sign-in, and one is stopped.">
  </picture>
</p>

VPN clients assume they are the only one: each takes the default route, rewrites the
resolver, and installs its own services. Connect to a second customer and the first one
stops resolving. TunnelBoard takes the clients off the host, and your computer only
decides which destination belongs to which connection.

## What it does

- **Routes by destination.** Domains, wildcard domains, IP addresses, and CIDR networks.
  Everything else keeps using your normal connection.
- **Signs in inside the app.** Passwords, certificates, one-time codes, SAML, Microsoft
  Entra ID, and device authorization. Passwords stay in the system credential vault.
- **Reconnects on its own.** The endpoint stays closed and the kill switch stays loaded
  until the tunnel is back.
- **Shows where a connection stops.** A guided check follows a destination from the saved
  route to the remote port.
- **Keeps you in control of routes.** You review a change before it is applied, and you
  can restore an earlier revision.
- **Stays organized.** Groups, favorites, search, a command palette, a tray menu, and
  export and import with optional encrypted passwords. In English and Brazilian Portuguese.

| Driver | Built on | Sign-in | You provide |
| --- | --- | --- | --- |
| `openvpn` | OpenVPN 2 | Password, certificate, one-time code | An `.ovpn` profile |
| `fortinet` | openfortivpn | Password, one-time code, SAML | The gateway address |
| `azure` | OpenVPN 2, patched build | Microsoft Entra ID | An `azurevpnconfig.xml` profile |
| `pangolin` | Official Pangolin CLI | Device authorization | The server URL |

**What it does not do:** it is not a VPN provider, generic WireGuard profiles are not
supported yet, and there is no remote administration.

## Install

You need a running container engine: **Docker** with Compose v2, **OrbStack**, or
**Podman**. Then download the package for your system from the
[latest release](https://github.com/jhenrique09/tunnelboard/releases/latest) or from
[tunnelboard.app](https://tunnelboard.app/#download):

| System | Architectures | Package |
| --- | --- | --- |
| macOS 26 or later | Apple silicon, Intel | `.dmg` |
| Windows 11 | x64, ARM64 | `-setup.exe`, or portable `.zip` |
| Ubuntu | x86-64, ARM64 | `.deb`, or portable `.tar.gz` |
| Fedora Workstation 44 | x86-64, ARM64 | `.rpm`, or portable `.tar.gz` |

> [!NOTE]
> **Packages are not signed yet**, so Windows and macOS warn before the first launch.
> The [user guide](docs/USER_GUIDE.md#install) shows how to allow it and how to verify a
> download: every file has a SHA-256 checksum, and Linux packages also carry a build
> provenance attestation.

## First connection

1. Open TunnelBoard and choose **New connection**. Pick the type, fill in the access
   details, and review.
2. Choose **Install routing service** when the app offers it. This is the one step that
   needs administrator approval, and your system asks for it.
3. Open **Routes** on the connection and add the destinations that belong to it.
4. Choose **Apply changes**, review, and confirm. Those destinations now open from any
   application on your computer.

The [user guide](docs/USER_GUIDE.md) covers each step, updates, removal, and what to do
when something goes wrong.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/public/assets/screenshots/en/diagnostics-dark.png">
    <img src="site/public/assets/screenshots/en/diagnostics-light.png" width="71%" alt="The guided check of a database host on TCP port 1521: reachable through host routing, with the stages that were verified.">
  </picture>
  &nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/public/assets/screenshots/en/routes-dark.png">
    <img src="site/public/assets/screenshots/en/routes-light.png" width="25%" alt="The details of a connected VPN: health, local address, uptime, and its five routes.">
  </picture>
</p>

<p align="center"><sub>The guided check of a destination, and one connection with its routes.</sub></p>

## How it works

<p align="center">
  <img src="docs/images/how-it-works.svg" width="100%" alt="Applications send traffic to one sing-box router on the host. It forwards each selected destination to the SOCKS5 endpoint of the connection that owns it. Each connection is a container with the endpoint, a kill switch, and the VPN client. Everything else goes out directly.">
</p>

1. **Each connection gets a container.** An agent inside it runs the VPN client, loads the
   kill switch, and opens a SOCKS5 endpoint, published only on `127.0.0.1`.
2. **One router decides on the host.** A pinned sing-box 1.14.10 runs natively in TUN mode
   and forwards each selected destination to its connection. Domains are matched before
   networks, and an ambiguous overlap between connections is rejected.
3. **Internal names resolve inside the tunnel.** Their DNS queries travel over TCP through
   the same connection. A name that only one VPN knows is found without a route of its own.

[Architecture](docs/ARCHITECTURE.md) has the full design.

## Rules that do not bend

- **Healthy means working.** The tunnel is established, the kill switch is loaded, and the
  endpoint accepts connections. A running process is not enough.
- **Loopback only.** SOCKS5 endpoints and the local interface listen on `127.0.0.1`. There
  is no remote administration.
- **Secrets stay out of sight.** Credentials, one-time codes, and tokens never appear in
  arguments, environment dumps, or logs.
- **No silent privilege.** The app runs unprivileged and never sees administrator
  credentials. The routing service is installed only when you ask for it.
- **Images you can account for.** Driver images are built on your machine or shipped in the
  package and verified. Nothing is pulled at startup.

## Build from source

You need Python 3.11 or newer, Node.js 26 LTS, Go 1.27, and a container engine.

```bash
git clone https://github.com/jhenrique09/tunnelboard.git
cd tunnelboard
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser,desktop,dev]'
npm --prefix web ci
.venv/bin/python tunnelboard.py drivers build openvpn
.venv/bin/python scripts/run-desktop.py
```

[QUICK_START.md](QUICK_START.md) is the walkthrough for each platform,
[Development](docs/DEVELOPMENT.md) covers hot reload and validation, and the
[command line](docs/CLI.md) works without the app.

## Repository

| Path | Contents |
| --- | --- |
| [`tunnelboard/`](tunnelboard) | Host application: configuration, routing, API, and desktop shell |
| [`drivers/`](drivers) | Versioned driver contract, in-container agent, VPN plugins, and image definitions |
| [`routing-service/`](routing-service) | Native Go service that runs sing-box with privilege |
| [`web/`](web) | SvelteKit interface shared by the desktop app and the browser |
| [`site/`](site) | The website, [tunnelboard.app](https://tunnelboard.app) |
| [`templates/`](templates) | Compose and sing-box templates |
| [`packaging/`](packaging), [`scripts/`](scripts) | Installers, icons, notices, launchers, and builds |
| [`tests/`](tests) | Backend, driver, security, and packaging tests |

## Documentation

| If you want to | Read |
| --- | --- |
| Install, connect, update, or remove it | [User guide](docs/USER_GUIDE.md) |
| Understand how it works | [Architecture](docs/ARCHITECTURE.md) |
| Edit the configuration by hand | [Configuration](docs/CONFIGURATION.md) |
| Work on the code | [Development](docs/DEVELOPMENT.md) and [CONTRIBUTING.md](CONTRIBUTING.md) |
| Build packages or publish a release | [Packaging and releases](docs/PACKAGING.md) |

## Community

- Questions and ideas go to [Discussions](https://github.com/jhenrique09/tunnelboard/discussions),
  and bugs to [Issues](https://github.com/jhenrique09/tunnelboard/issues/new/choose).
  [SUPPORT.md](SUPPORT.md) says what goes where.
- Pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: a new driver or
  a change to the architecture, routing, or packaging starts with an issue.
- Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes. Never in a
  public issue.
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

If TunnelBoard saves you from switching VPNs all day, a star helps other people find it.

## License

[GPL-3.0-or-later](LICENSE). Third-party components keep their own licenses, listed in the
[third-party notices](packaging/licenses/THIRD_PARTY_NOTICES.txt); sing-box is distributed
unmodified. The license grants no rights to the TunnelBoard name and icon as trademarks: a
fork must not present itself as the official product
([brand assets](packaging/icons/BRAND_ASSETS.md)).

Product names mentioned here are trademarks of their owners. TunnelBoard is not affiliated
with or endorsed by them.
