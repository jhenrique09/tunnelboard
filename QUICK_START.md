# Quick start

This guide covers two local workflows:

- a production-like mode where FastAPI serves both the API and the compiled Svelte
  application on port `8844`;
- a development mode where FastAPI runs on port `8844` and Vite serves the Svelte
  application with hot module replacement on port `5173`.

All commands must be run from the repository root unless stated otherwise.

## Requirements

- Python 3.10 or newer;
- Node.js and npm;
- Docker with Compose v2, OrbStack through its Docker-compatible CLI, or a validated
  Podman installation;
- Linux container support with `NET_ADMIN` and `/dev/net/tun` for real VPN use;
- a few GiB of free disk space if you intend to build driver images locally, which
  is the only way to obtain them.
- macOS only: Apple Command Line Tools, whose protected system Python runtime is
  used to isolate the privileged helper from the project virtual environment.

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
.venv/bin/python -m pip install -e '.[dev]'
npm --prefix web ci
```

On Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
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
`/Library/Application Support/VPNHub/`; service logs are kept in
`/Library/Logs/VPNHub/` and remain readable through the VPN Hub UI.

Linux and Windows already use platform-specific service adapters, but only the
macOS privileged helper is provisioned automatically. Linux expects an existing
`vpnhub-sing-box.service` systemd unit; Windows expects an existing
`VPNHubSingBox` service backed by a suitable service wrapper.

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
`.venv/bin/python vpn.py deactivate`. The helper stays installed, so activating the
routes again needs no administrator prompt. To remove the helper entirely, use
**Remove routing helper** or:

```bash
.venv/bin/python bootstrap.py uninstall-routing-helper
```

sing-box writes every level to stderr and leaves stdout empty, so both streams go to
one `sing-box.log` and the UI shows a single chronological stream. Only genuine
`ERROR` and `FATAL` lines are reported as the latest service error.

When the installed helper answers with a different protocol version than this build
expects, the **Sing-box Service** card reads **Update required**, shows both versions,
and offers **Update routing helper**. A helper that does not answer at all is a
different state and still reads as failed or not installed.

The optional deep container probe creates and removes an ephemeral Alpine container:

```bash
.venv/bin/python bootstrap.py check --deep --yes
```

Normal prerequisite checks omit this optional capability probe. Its result is shown
only after the operator explicitly requests the deep probe.

## 2. Build the driver images

A driver image is built on the machine that will run it. Nothing downloads one,
because nothing uploads one.

That is a deliberate posture, not an omission. Container images are normally
distributed through a **registry** — a server such as Docker Hub or GitHub Container
Registry that hosts images so `docker pull` can fetch them, the way a package index
hosts libraries. VPN Hub publishes to none, so `drivers build` is the only way an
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
.venv/bin/python vpn.py drivers list
.venv/bin/python vpn.py drivers build openvpn
.venv/bin/python vpn.py drivers build fortinet
.venv/bin/python vpn.py drivers build azure
.venv/bin/python vpn.py drivers build pangolin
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
direction made physical: a Dockerfile cannot reach `vpnhub/` even by accident, so the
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
application when `vpnhub/` changes, but the agent and the plugins run **inside the
image**. Editing `drivers/agent/` or `drivers/plugins/` changes nothing until the
image is rebuilt and the container is recreated:

```bash
.venv/bin/python vpn.py drivers build openvpn
.venv/bin/python vpn.py down customer-a
.venv/bin/python vpn.py up customer-a
```

The container has to be **recreated**, not restarted: a container that already exists
keeps the image layers it was created from. `docker restart` therefore keeps running
the old code. **Restart** in the UI does recreate it — it runs Compose with
`--force-recreate` — so that button is enough and is usually the quicker loop, which
also avoids `vpn.py up` running the full host validation and failing when sing-box is
not installed on a frontend-only machine.

Most of the agent is testable without any of this — the kill-switch ordering, the
SOCKS5 endpoint, the challenge lifecycle and each plugin's state mapping all run
offline in `tests/test_driver_agent.py` and its siblings. Rebuild when you need the
real vendor client in the loop, not on every edit.

## 3. Run the production-like application

Build the Svelte frontend through the repository launcher:

```bash
./scripts/build-web.sh
```

The script writes `web/build/index.html`. The complete `web/build/` directory is
generated and ignored by Git. The integrated Python server serves that directory
and refuses to start if the compiled entry point is absent.

Start the system tray and loopback-only API in one process:

```bash
./scripts/start-vpnhub.sh
```

On macOS, this command detaches from the terminal, writes output to
`data/logs/tray.log`, and runs as a menu-bar accessory without a Dock icon. Use
`./scripts/start-vpnhub.sh --foreground` when terminal output is useful for
diagnosis.

The tray can open the web UI, enable per-user startup at graphical login, stop all
configured VPN containers and sing-box, stop only sing-box, or stop only the VPN
containers. **Quit VPN Hub UI** stops only the tray and Python web server; it does
not stop containers or host routing.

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
.venv/bin/vpnhub-web --port 8844
```

On Windows, the server-only command is:

```powershell
.venv\Scripts\vpnhub-web.exe --port 8844
```

Open <http://127.0.0.1:8844/>. Stop the server with `Ctrl+C`.

Rebuild the frontend whenever Svelte source files change. The tray and integrated
server do not watch frontend files.

## 4. Local development with hot reload

Development uses two terminals. Do not run `npm run build` after every frontend
change; Vite compiles changes in memory and updates the browser through HMR.

### Terminal 1: FastAPI

Run Uvicorn with Python source reload:

```bash
.venv/bin/uvicorn vpnhub.api:create_app \
  --factory \
  --host 127.0.0.1 \
  --port 8844 \
  --reload
```

On Windows PowerShell:

```powershell
.venv\Scripts\uvicorn.exe vpnhub.api:create_app --factory --host 127.0.0.1 --port 8844 --reload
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

## Local data

- `clients.example.json` is the safe configuration template tracked by Git.
- `clients.json` is the local, ignored configuration source of truth. The bootstrap,
  API, or CLI creates it from the template on first use and never overwrites an
  existing file.
- Imported profiles, credentials, certificates, and keys stay under
  `clients/<client>/`.
- Operational state and the managed sing-box binary stay under `data/`.
- Generated Compose, sing-box and driver configuration stay under `generated/`. The
  per-connection `driver.json` is written there and mounted read-only; it never
  contains a secret, because credentials reach a driver on stdin at the moment they
  are needed.
- Driver images live in the container runtime, not in the repository. The only trace
  of them here is the build record in `drivers/images/<image>/digests.lock`, which is
  tracked.

Sensitive and generated paths are ignored by Git. Do not force-add them.
