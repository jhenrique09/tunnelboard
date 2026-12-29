# Development

Running TunnelBoard from a checkout, and the checks a change must pass.
[QUICK_START.md](../QUICK_START.md) is the full walkthrough for each platform, and
[CONTRIBUTING.md](../CONTRIBUTING.md) has the rules for a pull request.

- [Requirements](#requirements)
- [Run from source](#run-from-source)
- [Development launchers](#development-launchers)
- [Validation](#validation)
- [Continuous integration](#continuous-integration)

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

## Run from source

```bash
git clone https://github.com/jhenrique09/tunnelboard.git
cd tunnelboard
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser,desktop,dev]'
npm --prefix web ci
```

Add the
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

## Development launchers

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

## Validation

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
