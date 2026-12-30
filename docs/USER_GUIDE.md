# User guide

Installing TunnelBoard, connecting your first VPN, and what to do when a destination does
not open.

- [Install](#install)
- [Set up the first connection](#set-up-the-first-connection)
- [Choose what goes through the VPN](#choose-what-goes-through-the-vpn)
- [Check a destination](#check-a-destination)
- [Organize connections](#organize-connections)
- [Move connections to another computer](#move-connections-to-another-computer)
- [Close and quit](#close-and-quit)
- [Update](#update)
- [Uninstall](#uninstall)
- [If something goes wrong](#if-something-goes-wrong)

## Install

### Before you start

- **A running container engine:** Docker with Compose v2, OrbStack, or Podman. On Windows,
  Podman also needs a Compose provider: `winget install -e --id Docker.DockerCompose`.
  When Podman uses Docker Compose on Linux, enable its API socket once with
  `systemctl --user enable --now podman.socket`.
- **The system credential store:** Keychain on macOS, Credential Manager on Windows, or
  Secret Service on Linux. Desktop systems normally have it ready.
- **What your VPN administrator gave you:** a profile file, or a gateway address and how you
  sign in.

Fortinet connections need a container engine that runs as root. On Windows and macOS,
TunnelBoard offers to switch the Podman machine to rootful mode, after you confirm it.
On Linux, it offers to set up a Podman service that runs as root and that only your
account can use, after you confirm it and enter an administrator password. From then
on, any program running under your account can use that service to act as
administrator on the computer. Uninstalling TunnelBoard removes it.

### macOS

macOS 26 or later. Download the `.dmg` for `macos-arm64` (Apple silicon) or `macos-x86_64`
(Intel), open it, and drag TunnelBoard onto **Applications**.

The app is not notarized yet, so macOS blocks the first launch. Open **System Settings >
Privacy & Security**, find the message about TunnelBoard, and allow it.

### Windows

Windows 11. Download the `-setup.exe` for `windows-x86_64` or `windows-arm64` and run it.
The installer is not signed yet, so SmartScreen warns the first time: choose **More info**,
then **Run anyway**. The `.zip` runs without installing.

### Linux

Download the package for your architecture and install it with your package manager, so it
also brings the dependencies:

```bash
sudo apt install ./tunnelboard_*.deb     # Ubuntu
sudo dnf install ./tunnelboard-*.rpm     # Fedora
```

The `.tar.gz` is a portable alternative and carries its own `uninstall-tunnelboard`.

### Verify a download

Each package has a matching `.SHA256SUMS` file in the
[release](https://github.com/jhenrique09/tunnelboard/releases/latest). With both in the same
directory:

```bash
sha256sum --check tunnelboard-1.0.0-linux-x86_64-deb.SHA256SUMS
```

On macOS, use `shasum -a 256 <file>` and compare the result; on Windows, use
`Get-FileHash <file>`. Linux packages also carry a build provenance attestation:

```bash
gh attestation verify <file> --repo jhenrique09/tunnelboard
```

## Set up the first connection

1. Choose **New connection** and pick the connection type. If you are unsure, ask whoever
   manages the VPN.

   | Type | What you provide |
   | --- | --- |
   | OpenVPN | The `.ovpn` profile, and the certificates and keys it refers to |
   | Fortinet | The gateway address |
   | Azure | The `azurevpnconfig.xml` profile |
   | Pangolin | The server URL |

2. Give it a short name, such as `customer-a`, and choose how you sign in. A saved password
   goes to the system credential vault; leave it empty to be asked each time.
3. Review and choose **Create and connect**. The first start takes longer, because it
   prepares the container images that came with the app.
4. If the connection asks for a one-time code or a browser sign-in, the request appears on
   its row.
5. Choose **Install routing service** when the app offers it. It creates the network
   interface that sends traffic to the right connection, so your system asks for
   administrator approval. macOS and Windows may then ask you to trust a certificate: it
   lets the [help page](ARCHITECTURE.md#unavailable-destination-page) open on HTTPS websites
   while their VPN is down.

Without the routing service, a connection still works as a local SOCKS5 proxy at the
`127.0.0.1` address shown in its details, but other applications do not use it by themselves.

## Choose what goes through the VPN

Open **Routes** on a connection and choose **Add route**:

| Route | Example |
| --- | --- |
| A domain | `erp.customer-a.example.com` |
| Every name under a domain | `*.customer-a.example.com` |
| One address | `10.20.30.40`, with an optional local name |
| A network | `10.20.0.0/16` |

Changes are saved first and take effect when you choose **Apply changes**. The review shows
which routes change and which active connections restart. **Route history** keeps the earlier
revisions; restoring one creates a pending change, which you then apply.

Two connections cannot own the same network. TunnelBoard rejects an ambiguous overlap instead
of guessing.

When a VPN offers its own networks and domains, TunnelBoard shows them for review. It never
changes a route you added yourself. [Configuration](CONFIGURATION.md#networks-offered-by-the-vpn) has
the details.

### An internal address does not open

Usually there is nothing to do: once a connection's networks are saved and applied,
TunnelBoard asks your VPNs for any name the internet does not know. It uses the answer only
when exactly one connection proves it. It does not reach every computer:
[Configuration](CONFIGURATION.md#names-only-a-vpn-knows) lists the limits.

If an address still does not open, choose **Find the VPN for an address** in the application
menu and enter it. TunnelBoard asks each running connection, tells you which one knows it, and
adds the route for you: everything under that domain, or only that name. Then choose **Apply
routes**.

## Check a destination

Open the diagnostics of a connection. In **Guided check**, enter a domain, an IP address, or a
URL and a TCP port, then choose **Check TCP port**. The result separates access through the
VPN from access through your computer's routing, and each stage keeps its evidence. Without a
port, only routing and DNS are checked.

An open port does not prove that a login works. An Oracle listener, for example, can redirect
you to another address, and that address needs a route too.

**Advanced tools** has ping, traceroute, curl, and a terminal. They run in a short-lived
container that shares only the VPN container's network, so they reach what the tunnel reaches,
through its kill switch.

## Organize connections

- Favorites stay at the top, and a connection can belong to one group. A group can be started,
  stopped, or restarted at once.
- <kbd>/</kbd> or <kbd>Ctrl</kbd>+<kbd>F</kbd> focuses the search, and
  <kbd>Ctrl</kbd>+<kbd>K</kbd> opens the command palette. On macOS, use
  <kbd>⌘</kbd> instead of <kbd>Ctrl</kbd>.
- The arrow keys, <kbd>Home</kbd>, and <kbd>End</kbd> move between rows.
  <kbd>Shift</kbd>+<kbd>F10</kbd> opens a row's actions.

## Move connections to another computer

**Export connections**, in the application menu, saves the connections you select with their
routes and profiles. Passwords are optional: they are encrypted under a key that is shown once
and never stored, so keep it apart from the file. **Import connections** checks the whole file
before it shows what can be restored.

Treat an exported file as sensitive even without passwords. It can contain profiles and
private keys.

## Close and quit

While the tray icon is on, closing the window only hides it, and everything stays connected. **Stop all
connections and quit**, in the tray menu, stops every connection and then routing. Quitting
from the application menu or the Dock, or closing the window while the tray is off, does the
same, so no route outlives the app.

If a connection could not be stopped, a notification says so when you quit from the tray, and
the log records it otherwise.

## Update

Choose **Check for updates** in the application menu. It asks GitHub for the newest stable
release only when you open it, and links to the package for your system. TunnelBoard never
installs an update by itself. Install the new package over the current one; your connections
and settings are kept.

If the app then offers to update the routing service, accept it. Connections do not start
while the installed service is outdated.

## Uninstall

1. **On macOS**, first choose **Prepare uninstall** in **Settings**. Then quit TunnelBoard and
   move it to the Trash.
2. **On Windows**, use **Installed apps**. Choosing **Prepare uninstall** first also removes
   the help page certificate from your user's store.
3. **On Linux**, use your software center, `sudo apt remove tunnelboard`, or
   `sudo dnf remove tunnelboard`.

This removes TunnelBoard's containers, driver images, and routing service. Your connections,
profiles, and saved passwords are kept. To delete saved passwords as well, remove the
connections in the app before you uninstall. [Data locations](CONFIGURATION.md#data-locations)
says where the rest is, and [Packaging](PACKAGING.md#removal) lists the limits of the cleanup.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The container engine is not running | Start Docker, OrbStack, or the Podman machine, then try again. |
| A connection refuses to start and mentions the routing service | Start, repair, or update the service from the notice in **Connections**. |
| A connection is up, but a destination does not open | Run the [guided check](#check-a-destination). The usual cause is a missing route, or a change that was not applied. |
| The browser shows a TunnelBoard page | The VPN that owns this address is not connected. The page says why and reloads when it is back. |
| An HTTPS website shows a connection error instead of that page | The help page certificate is not trusted, or the browser was already open when it was installed. Reopen the browser. |
| On Windows, domain routes cannot be activated | A Group Policy controls DNS on this computer. IP and network routes still work. |
| A Pangolin connection stops because its session expired | Start it again. It asks you to sign in in the browser. |
| A Fortinet SAML connection asks you to sign in again | Its session ended with the VPN process. This is expected. |

The **Diagnostics** tab runs read-only checks of the whole installation. If that does not explain it,
[SUPPORT.md](../SUPPORT.md) says where to ask. Remove customer names, domains, and addresses
from anything you post.
