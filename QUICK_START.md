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

- Python 3.10 or newer;
- Node.js and npm;
- Docker with Compose v2, OrbStack through its Docker-compatible CLI, or a validated
  Podman installation;
- Linux container support with `NET_ADMIN` and `/dev/net/tun` for real VPN use;
- a few GiB of free disk space if you intend to build driver images locally, which
  is the checkout workflow; packaged desktop releases carry verified image archives.
- macOS only: Apple Command Line Tools, whose protected system Python runtime is
  used to isolate the privileged helper from the project virtual environment.
- Windows desktop: the Microsoft Edge WebView2 Evergreen Runtime;
- Linux desktop: GTK 3, WebKitGTK 4.1, and an Ayatana AppIndicator implementation.

The prerequisite checker can install the pinned sing-box binary into local project
storage. It does not install a container runtime, start a native service, or expose
the application outside loopback. On macOS, TUN creation requires elevated
permission. The explicit routing-service setup installs a restricted root helper
after a standard administrator prompt; the web API remains unprivileged and never
receives or stores the administrator password. Homebrew is not required.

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

Run the read-only checks:

```bash
.venv/bin/python bootstrap.py check
```

Use this command on Windows instead:

```powershell
.venv\Scripts\python.exe bootstrap.py check
```

If sing-box is missing, install only the configured, checksum-verified version into
the ignored local `data/runtime/` directory:

```bash
.venv/bin/python bootstrap.py install-sing-box --yes
```

The managed sing-box configuration is stored at
`data/runtime/sing-box/config.json` on every platform unless
`sing_box.install_path` explicitly overrides it. On macOS, the helper copies the
validated binary and active configuration into root-owned storage under
`/Library/Application Support/TunnelBoard/`; service logs are kept in
`/Library/Logs/TunnelBoard/` and remain readable through the TunnelBoard UI.

Linux and Windows already use platform-specific service adapters, but only the
macOS privileged helper is provisioned automatically. Linux expects an existing
`tunnelboard-sing-box.service` systemd unit; Windows expects an existing
`TunnelBoardSingBox` service backed by a suitable service wrapper.

You can install the helper separately without activating routes:

```bash
.venv/bin/python bootstrap.py install-routing-helper
```

Alternatively, **Set up routing service** in the UI installs it and activates the
current routes in one explicit operation. macOS presents the administrator prompt
directly; no password is sent to FastAPI.

The installer stages only the packaged helper source and pinned sing-box binary in
a private `/private/tmp` directory before showing the prompt. This avoids macOS
privacy restrictions on elevated access to projects under `Documents`; the staging
directory is removed immediately after the installer command returns.

Applying routes also writes an `/etc/resolver/<domain>` file per tunnel-only name —
local aliases and client domains with an `internal_dns`. Without it macOS asks the
LAN resolver, which never reaches the tunnel, and names like `alias.internal` fail
to resolve. Stopping the service removes the files; every other domain keeps using
the machine's normal resolver throughout.

To turn routing off, use **Stop routing service** in the UI or
`.venv/bin/python tunnelboard.py deactivate`. The helper stays installed, so activating the
routes again needs no administrator prompt. To remove the helper entirely, use
**Remove routing helper** or:

```bash
.venv/bin/python bootstrap.py uninstall-routing-helper
```

sing-box writes every level to stderr and leaves stdout empty, so both streams go to
one `sing-box.log` and the UI shows a single chronological stream. Only genuine
`ERROR` and `FATAL` lines are reported as the latest service error.

When the installed helper answers with a different protocol version than this build
expects, the **Host routing service** card reads **Update required**, shows both versions,
and offers **Update routing helper**. A helper that does not answer at all is a
different state and still reads as failed or not installed.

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

Building is an explicit operator action. It is never part of repository validation,
and `bootstrap.py check` does not do it.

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
./scripts/build-web.sh
```

The script writes `web/build/index.html`. The complete `web/build/` directory is
generated and ignored by Git. The integrated Python server serves that directory
and refuses to start if the compiled entry point is absent.

Run the portable browser launcher, which starts the loopback-only API and serves the
compiled SPA:

```bash
.venv/bin/python scripts/run-browser.py --open-browser
```

The existing browser tray launcher remains supported:

```bash
./scripts/start-tunnelboard.sh
```

On macOS, this command detaches from the terminal, writes output to
`data/logs/tray.log`, and runs as a menu-bar accessory without a Dock icon. Use
`./scripts/start-tunnelboard.sh --foreground` when terminal output is useful for
diagnosis.

The browser launcher and pywebview desktop use the same tray presentation, backed by
separate lifecycle adapters so the desktop process remains independent from FastAPI
and Uvicorn. The tray can open TunnelBoard and enable per-user startup at graphical
login. **Quit** stops only the current presentation (and the Python web server in
browser mode); it does not stop containers or host routing. **Stop all containers
and quit** cleans up the configured containers and sing-box before exiting.

The application menu beside **Add connection** contains **About TunnelBoard**, a disabled
update check reserved for a future release, and **Settings**. **Show in system tray**
is enabled by default; **Start automatically with the system** is opt-in. Tray
visibility takes effect on the next application launch, while login startup is
updated immediately.

Every stopped connection has an **Edit** action. The shared editor can rename the
connection, choose any authentication method declared by its driver, update the
driver's field-based settings, and keep, replace, or remove protected credentials.
Its driver and allocated SOCKS port do not change. Saving removes the stopped
container so the next **Start** recreates it with the edited configuration; routes
and the imported bundle remain local and are preserved.

On macOS, an installed privileged helper starts under `launchd`. After routes have
been applied once, its enabled state persists and it relaunches sing-box after a
restart. Choosing **Only sing-box** disables that persisted state until routes are
applied again. Tray autostart is independent and starts only at graphical login.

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
when either process fails:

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
| Windows x86_64 | `windows-x86_64` | ZIP |
| Ubuntu 22.04 x86_64 | `linux-x86_64` | TAR.GZ |
| macOS 14 arm64 | `macos-arm64` | ZIP containing `TunnelBoard.app` |

Install the packaging group, keep Docker, OrbStack, or validated Podman running, and
perform an unsigned local build:

```bash
.venv/bin/python -m pip install -e '.[desktop,packaging]'
npm --prefix web ci
.venv/bin/python scripts/build-desktop.py \
  --version 1.0 \
  --output-dir dist/desktop \
  --unsigned
```

On Windows, replace `.venv/bin/python` with
`.venv\Scripts\python.exe`. The command builds the Svelte SPA, produces or consumes
all four driver image archives for the native architecture, generates the immutable
Python catalogue, freezes the onedir application, runs its safe diagnostic, packages
it, and verifies the final artifact. It does not start a VPN, create a TUN interface,
alter routes, install the helper, or restart a service.

The output contains the package plus `SHA256SUMS`, SBOM, notices, and a build manifest.
Verify it again on the same native platform with:

```bash
.venv/bin/python scripts/verify-desktop-artifact.py \
  --artifact dist/desktop/tunnelboard-1.0-macos-arm64.zip \
  --build-manifest dist/desktop/tunnelboard-1.0-macos-arm64.build-manifest.json
```

Use the artifact name for the current target on Windows or Linux. Public releases
omit `--unsigned`, run only in the protected signing environment, and require macOS
notarization and stapling before publication. Driver images are transferred only as
workflow artifacts; no build step pushes or pulls them through a registry.

## Local data

- `clients.example.json` is the safe configuration template tracked by Git.
- `clients.json` is the local, ignored configuration source of truth. The bootstrap,
  API, or CLI creates it from the template on first use and never overwrites an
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
