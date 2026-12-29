# Quick start

This guide covers four local workflows:

- a production-like mode where FastAPI serves both the API and the compiled Svelte
  application on port `8844`;
- a development mode where FastAPI runs on port `8844` and Vite serves the Svelte
  application with hot module replacement on port `5173`;
- a desktop mode where pywebview hosts the compiled SPA and calls Python through a
  restricted bridge, with no application API listener;
- a desktop development mode where Vite provides HMR and Python changes restart the
  pywebview process as one coordinated group.

All commands must be run from the repository root unless stated otherwise.

## Requirements

- Python 3.11 or newer, for the standard-library CLI and for the `browser`,
  `desktop`, and `credentials` extras used below;
- Node.js 26 LTS and npm (22.17 or a later 22.x release, and 24, also work);
- Docker with Compose v2, OrbStack through its Docker-compatible CLI, or a validated
  Podman installation. When Podman uses Docker Compose, enable its API socket once
  with `systemctl --user enable --now podman.socket`. On Windows, Podman needs a
  Compose provider: `winget install -e --id Docker.DockerCompose`. Fortinet connections
  need a container engine that runs as root: on Windows and macOS, TunnelBoard offers
  to switch the Podman machine to rootful mode, after you confirm it. On Linux, the
  packaged application offers to set up a rootful Podman service for your account,
  after you confirm it and an administrator authorizes it;
- Linux container support with `NET_ADMIN` and `/dev/net/tun` for real VPN use;
- a few GiB of free disk space if you intend to build driver images locally, which
  is the checkout workflow; packaged desktop releases carry one verified multi-image
  archive.
- Go 1.27 when building a desktop artifact or the native routing service;
- Windows desktop: the Microsoft Edge WebView2 Evergreen Runtime;
- Linux desktop: GTK 3, WebKitGTK 4.1, an Ayatana AppIndicator implementation, a
  graphical polkit agent, systemd, and systemd-resolved; `certutil` from the NSS tools
  for the HTTPS help page.

Every desktop artifact contains exactly one TunnelBoard Routing Service v1 executable
and one official precompiled sing-box 1.14.10 executable for its native target. The
application verifies both against the embedded catalogue and never downloads,
compiles, discovers on `PATH`, or adopts sing-box at runtime. Explicit service setup
installs both protected executables after the operating system presents its native
authorization UI. The application remains unprivileged and never receives, stores,
or logs administrator credentials.

## 1. Prepare the environment

On macOS or Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser,desktop,dev]'
npm --prefix web ci
```

On Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[browser,desktop,dev]"
npm --prefix web ci
```

Start the application and open **System health** to run the read-only prerequisite
checks. Every source-checkout launcher compiles Routing Service v1 when its Go source
or commit changes and stages it with the checksum-verified pinned sing-box under the
ignored `native/routing-service/` directory. A current verified payload is reused.
`scripts/build-desktop.py` uses the same native assembly contract for release bundles.

In a packaged desktop build, choose **Install routing service**. The same UI flow is
available on every supported target:

- macOS uses an administrator approval prompt and installs a launchd LaunchDaemon;
- Ubuntu uses the graphical polkit agent and installs a hardened systemd unit;
- Windows uses UAC and installs a real Windows SCM service.

The service owns resolver integration only while routing is active. Windows assigns
the virtual TUN DNS endpoint to the TunnelBoard interface and installs local NRPT
rules for managed namespaces. If domain Group Policy makes local NRPT rules
ineffective, the dashboard reports that domain-based routes cannot be activated;
configurations using only IP and CIDR routes remain supported. TunnelBoard never
edits the system `hosts` file as a substitute for dynamic DNS answers.

Installation and route activation are separate transactions. If service installation
succeeds but saved routes cannot be activated, TunnelBoard reports **service ready,
routing failed** and leaves the service available for repair. Normal apply, stop,
status, and log requests use authenticated local IPC and do not elevate.

Use **Stop routing** to stop sing-box and remove only TunnelBoard-owned resolver
state while keeping the routing daemon installed. Use **Remove routing service** to
stop routing, unregister the operating-system service, and remove its protected
service and sing-box copies. AppData, imported profiles, credentials, driver images,
and the local database are retained.

The installed service version is independent from the desktop application version.
This implementation uses routing service version `1` and local protocol version `1`.

## 2. Build the driver images

A driver image is built on the machine that will run it. Nothing downloads one,
because nothing uploads one.

That is a deliberate posture, not an omission. Container images are normally
distributed through a **registry** — a server such as Docker Hub or GitHub Container
Registry that hosts images so `docker pull` can fetch them, the way a package index
hosts libraries. TunnelBoard publishes to none, so `drivers build` is the only way an
image comes into existence here.

Publishing later is a separate decision with a real consequence attached: pushing an
image *distributes the software inside it*, which obliges the publisher to carry the
licence notices of everything in it and, for the GPL clients these images are built
around, to offer the corresponding source. Building the same image locally
distributes nothing to anyone and triggers none of that. Nobody has done the review
that publishing would need.

Until an image is built, its driver is listed as unavailable with the reason. That is
deliberate: the operator learns why a connection type cannot be used instead of
finding it missing.

```bash
.venv/bin/python tunnelboard.py drivers list
.venv/bin/python tunnelboard.py drivers build openvpn
.venv/bin/python tunnelboard.py drivers build fortinet
.venv/bin/python tunnelboard.py drivers build azure
.venv/bin/python tunnelboard.py drivers build pangolin
```

Your container runtime has to be running, since the build goes through it. `openvpn`
is quick — it installs the distribution's own client. `pangolin` downloads the
fixed official release asset and verifies its architecture-specific SHA-256 digest.
Both `fortinet` and `azure` compile theirs from source and take a few minutes: the
first because `--saml-login` landed in 1.22 and the distributions ship older, the
second because it needs OpenVPN's control-channel buffer patched to carry an Entra
access token.

Building is an explicit operator action. It is never part of repository validation
or a read-only prerequisite check.

### What the build actually does

The build context is `drivers/`, not the repository root. That is the dependency
direction made physical: a Dockerfile cannot reach `tunnelboard/` even by accident, so the
web application cannot end up inside a container that holds `NET_ADMIN`.

A builder stage compiles the vendor client where one is built from source, and turns
`drivers/contract`, `drivers/agent` and that image's plugin into wheels. Those three
packages have no third-party dependencies between them and none outside, so the wheel
build never contacts a package index — which is exactly why the contract package is
allowed no dependency of its own. The runtime stage then installs from that offline
wheelhouse and keeps no compiler, no package cache and no index access.

Every driver image builds FROM the local shared base `tunnelboard/base`, which holds
Ubuntu 26.04, the interpreter, the kill-switch tooling, the contract and the agent.
Each `drivers build` builds that base first; an unchanged base is a cache hit, so it
costs seconds. A driver is never built while the exact base just verified is missing,
so the container runtime cannot substitute an image from a registry. The same
command then builds the diagnostics image, `tunnelboard/diagnostics`, which holds the
network tools the diagnostics dialog and terminal use; driver images do not carry
them.

Nothing needs to be filled in first. `drivers/images/<image>/digests.lock` records
what each build produced, which is how the host tells a driver that was never built
from one that is ready; its `build_args` are optional overrides for when a build has
to be reproduced exactly. See `drivers/README.md`.

By default the image is built for this machine's architecture. Target another with
`--platform linux/amd64`.

### Rebuilding after a code change

This is the part that catches people. `uvicorn --reload` restarts the host
application when `tunnelboard/` changes, but the agent and the plugins run **inside the
image**. Editing `drivers/agent/` or `drivers/plugins/` changes nothing until the
image is rebuilt and the container is recreated:

```bash
.venv/bin/python tunnelboard.py drivers build openvpn
.venv/bin/python tunnelboard.py down customer-a
.venv/bin/python tunnelboard.py up customer-a
```

The agent and the contract live in the shared base, so an edit under `drivers/agent/`
or `drivers/contract/` produces a new base on that build. Every other driver built on
the previous base is then reported as not matching the trusted build and is rebuilt
the next time it starts.

The container has to be **recreated**, not restarted: a container that already exists
keeps the image layers it was created from. `docker restart` therefore keeps running
the old code. **Restart** in the UI does recreate it — it runs Compose with
`--force-recreate` — so that button is enough and is usually the quicker loop, which
also avoids `tunnelboard.py up` running the full host validation and failing when sing-box is
not installed on a frontend-only machine.

Most of the agent is testable without any of this — the kill-switch ordering, the
SOCKS5 endpoint, the challenge lifecycle and each plugin's state mapping all run
offline in `tests/test_driver_agent.py` and its siblings. Rebuild when you need the
real vendor client in the loop, not on every edit.

## 3. Run the compiled application

Build the Svelte frontend through the repository launcher:

```bash
npm --prefix web run build
```

The command writes `web/build/index.html`. The complete `web/build/` directory is
generated and ignored by Git. The integrated Python server serves that directory
and refuses to start if the compiled entry point is absent.

Run the portable browser launcher, which starts the loopback-only API and serves the
compiled SPA:

```bash
.venv/bin/python scripts/run-browser.py --open-browser
```

The browser launcher and pywebview desktop use the same tray presentation, backed by
separate lifecycle adapters so the desktop process remains independent from FastAPI
and Uvicorn. The tray can open TunnelBoard and enable per-user startup at graphical
login. **Quit** stops only the current presentation (and the Python web server in
browser mode); it does not stop containers or host routing. **Stop all containers
and quit** cleans up the configured containers and sing-box before exiting.

The application menu beside **Add connection** contains **Check for updates**, **About
TunnelBoard**, and **Settings**. **Show in system tray**
is enabled by default; **Start automatically with the system** is opt-in. Tray
visibility takes effect on the next application launch, while login startup is
updated immediately.

**Check for updates** asks the GitHub API for the newest stable release when you open
it, and never on its own. It sends no identifier beyond the application name. When a
newer version exists it links to the package matching your installation, which your
browser downloads; TunnelBoard never downloads or installs an update itself. A source
checkout or an internal build has no release version to compare and only shows the
latest release.

**About TunnelBoard** also identifies the running build. A source checkout shows
version `dev` and channel **Development**; continuous and release artifacts add their
injected version, source commit, and native target. This identity is read-only build
metadata and is not stored in `clients.json` or AppData configuration.

Every stopped connection has an **Edit** action. The shared editor can rename the
connection, choose any authentication method declared by its driver, update the
driver's field-based settings, and keep, replace, or remove protected credentials.
Its driver and allocated SOCKS port do not change. Saving removes the stopped
container so the next **Start** recreates it with the edited configuration; routes
and the imported bundle remain local and are preserved.

On macOS, the installed TunnelBoard Routing Service starts under `launchd`. After
routes have been applied once, its enabled state persists and it relaunches sing-box
after a restart. Choosing **Only sing-box** disables that persisted state until
routes are applied again. Tray autostart is independent and starts only at graphical
login.

To run the integrated server without a tray:

```bash
.venv/bin/tunnelboard-web --port 8844
```

On Windows, the server-only command is:

```powershell
.venv\Scripts\tunnelboard-web.exe --port 8844
```

Open <http://127.0.0.1:8844/>. Stop the server with `Ctrl+C`.

Rebuild the frontend whenever Svelte source files change. The tray and integrated
server do not watch frontend files.

Create a fresh one-shot desktop build and run the desktop shell against it:

```bash
.venv/bin/python scripts/run-desktop.py
```

The desktop process uses `PyWebViewTransport` and `ShellBridgeTransport`. It does not
import or start FastAPI, Uvicorn, or the API WebSocket. pywebview may bind an
ephemeral loopback asset server for `web/build`, but `/api` and terminal operations
are not exposed through it. Closing the window hides it while the tray is enabled;
without the tray, closing exits the desktop presentation normally. **Quit TunnelBoard**
closes the UI, monitors, and bridge sessions without stopping containers or
sing-box.

Checkout login startup consumes the most recent successful static build. It never
runs npm or starts Vite/HMR; only the explicit development launcher below owns the
hot-reload server.

## 4. Local development with hot reload

The coordinated browser launcher starts Uvicorn reload and Vite HMR and stops both
when either process fails. Before starting either process, it prepares or verifies
the checkout-native routing payload:

```bash
.venv/bin/python scripts/run-browser-dev.py
```

Open <http://127.0.0.1:5173/>. In browser mode, Vite proxies only `/api` HTTP and
WebSocket traffic to `127.0.0.1:8844`.

The coordinated desktop launcher starts Vite without an `/api` proxy, opens
pywebview against the loopback Vite origin, preserves frontend HMR, and restarts the
Python GUI when relevant Python files change:

```bash
.venv/bin/python scripts/run-desktop-dev.py
```

The following two-terminal browser setup remains useful when the processes need to
be inspected separately. Do not run `npm run build` after every frontend change;
Vite compiles changes in memory and updates the browser through HMR.

### Terminal 1: FastAPI

Run Uvicorn with Python source reload:

```bash
.venv/bin/uvicorn tunnelboard.api:create_app \
  --factory \
  --host 127.0.0.1 \
  --port 8844 \
  --reload
```

On Windows PowerShell:

```powershell
.venv\Scripts\uvicorn.exe tunnelboard.api:create_app --factory --host 127.0.0.1 --port 8844 --reload
```

Uvicorn restarts the API when Python files change. Refresh the browser after an API
restart so the page receives the new in-memory CSRF token.

### Terminal 2: Svelte and Vite

```bash
npm --prefix web run dev
```

Open <http://127.0.0.1:5173/>. Vite watches Svelte, TypeScript, and CSS files and
applies updates through hot module replacement. Requests under `/api` are proxied
to FastAPI on `127.0.0.1:8844`.

Use port `5173` while developing the frontend. Port `8844` serves the API and may
still serve the last compiled frontend build, but that build does not have HMR.

## 5. Validation commands

Run the backend tests:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Run frontend tests and static checks:

```bash
npm --prefix web test
npm --prefix web run check
npm --prefix web run build
```

`npm test`, `npm run check`, and `npm run build` execute once and exit. Only
`npm run dev` remains active as a frontend watcher.

## 6. Build a native desktop artifact

PyInstaller is a native builder, not a cross-compiler. The universal build entry
accepts only these host/target combinations:

| Native host | Target | Artifact |
| --- | --- | --- |
| Windows x86_64 | `windows-x86_64` | WiX Setup, portable ZIP |
| Windows arm64 | `windows-arm64` | WiX Setup, portable ZIP |
| Ubuntu 22.04 x86_64 | `linux-x86_64` | DEB, portable TAR.GZ |
| Ubuntu 22.04 arm64 | `linux-arm64` | DEB, portable TAR.GZ |
| Fedora Workstation 44 x86_64 | `linux-x86_64` | RPM, portable TAR.GZ |
| Fedora Workstation 44 aarch64 | `linux-arm64` | RPM, portable TAR.GZ |
| macOS 26 arm64 | `macos-arm64` | branded drag-to-Applications DMG |
| macOS 26 x86_64 | `macos-x86_64` | branded drag-to-Applications DMG |

Install the hash-locked build environment, keep Docker, OrbStack, or validated
Podman running, and perform an unsigned local build:

```bash
.venv/bin/python scripts/install-locked-build-environment.py
npm --prefix web ci
.venv/bin/python scripts/build-desktop.py \
  --version 1.0 \
  --output-dir dist/desktop \
  --unsigned
```

On Windows, replace `.venv/bin/python` with
`.venv\Scripts\python.exe`. The command builds the Svelte SPA, produces or consumes
one multi-image driver archive for the native architecture, generates the immutable
Python catalogue, compiles TunnelBoard Routing Service v1, downloads only the official
build-time sing-box release asset after verifying its published checksum, freezes the
onedir application, runs its safe diagnostic, packages it, and verifies the final
artifact. It does not start a VPN, create a TUN interface, alter routes, install the
routing service, or restart a service.

The output contains the package plus `SHA256SUMS`, SBOM, notices, and a build manifest.
Pass `--native-package deb` on Ubuntu, `--native-package rpm` on Fedora, or both
`--native-package msi --native-package setup` on Windows, where the MSI is what Setup
installs and is not written to the output directory. Setup also requires the
official Microsoft WebView2 Evergreen bootstrapper through
`--webview2-bootstrapper PATH`; the build verifies its Microsoft Authenticode signer.
Verify it again on the same native platform with:

```bash
.venv/bin/python scripts/verify-desktop-artifact.py \
  --artifact dist/desktop/tunnelboard-1.0-macos-arm64.dmg \
  --build-manifest dist/desktop/tunnelboard-1.0-macos-arm64.build-manifest.json
```

Use the artifact name for the current target on Windows or Linux. Normal installations
use Setup on Windows, DEB on Ubuntu, or RPM on Fedora. On macOS, open the DMG and drag
`TunnelBoard.app` onto the `Applications` shortcut. Release packages are
not signed, so Windows and macOS warn before the first launch; Linux native packages
have authenticated provenance. The protected publication environment gates creation of the version tag
and GitHub Release after the complete native matrix passes verification. Driver images
are transferred only as workflow artifacts; no build step pushes or pulls them
through a registry.

Desktop installation never installs the privileged routing service; use the explicit
UI setup action after launch. Native uninstall stops/removes configured TunnelBoard
container names and registered driver image references and removes the service plus
protected sing-box while preserving AppData, profiles, credentials, and the database.
The Linux TAR.GZ contains `TunnelBoard/uninstall-tunnelboard`. On macOS, choose **Prepare uninstall** in Settings,
quit TunnelBoard, and then move it from Applications to the Trash.

For a normal release, run **Desktop Release** from `main` and enter a strict SemVer
without `v`, such as `1.0.0`. The workflow creates the annotated `v1.0.0` tag only
after all gates pass, so no local `git tag` command is required. A manually pushed
`v*` tag remains supported for releasing an older commit that is still in `main`
history. Published releases and their assets are immutable to the workflow; only an
unfinished draft for the same tag and commit can be retried.

## Local data

- `clients.example.json` is the safe configuration template tracked by Git.
- `clients.json` is the local, ignored configuration source of truth. The application
  or CLI creates it from the template on first use and never overwrites an
  existing file.
- Imported profiles, certificates, and keys stay under `clients/<client>/`.
- Durable usernames and passwords stay in the logged-in user's native credential
  vault: Keychain on macOS, local-machine Credential Manager on Windows, and Secret
  Service in a Linux desktop D-Bus session. There is no file or environment fallback.
- Operational state and the managed sing-box binary stay under `data/`.
- Generated Compose, sing-box and driver configuration stay under `generated/`. The
  per-connection `driver.json` is written there and mounted read-only; it never
  contains a secret, because credentials reach a driver on stdin at the moment they
  are needed.
- Driver images live in the container runtime, not in the repository. The only trace
  of them here is the build record in `drivers/images/<image>/digests.lock`, which is
  tracked.

In a packaged application, immutable resources stay inside the bundle and mutable
state moves to platform AppData:

- Windows: `%LOCALAPPDATA%\TunnelBoard`;
- Linux: `$XDG_DATA_HOME/tunnelboard` or `~/.local/share/tunnelboard`;
- macOS: `~/Library/Application Support/TunnelBoard`.

The first packaged run copies `clients.example.json` atomically to `clients.json`
without replacing an existing file. Upgrades reuse AppData. Uninstalling the bundle
does not delete AppData or credential-vault items automatically. Remove connections
explicitly before uninstalling when their stored credentials should also be deleted.

Legacy `.env` credential files are not supported, read, migrated, or deleted. Remove
development-only leftovers yourself or reset the local AppData root before starting.

Sensitive and generated paths are ignored by Git. Do not force-add them.
