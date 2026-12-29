# Contributing to TunnelBoard

Thank you for considering a contribution. TunnelBoard keeps several corporate VPN
tunnels isolated from each other on one host, so most rules below exist to protect
that isolation and the credentials it handles.

By contributing you agree that your work is licensed under
[GPL-3.0-or-later](LICENSE), the licence of this project. There is no CLA.

## Ground rules

- **English only** in code, identifiers, comments, configuration keys, filenames,
  commit messages, documentation, issues, and pull requests. Discussion in another
  language is fine, but nothing tracked in Git or filed on the tracker.
- **Never commit real identifiers.** No customer or employer names, brands,
  abbreviations, domains, hostnames, URLs, tenant identifiers, email addresses, or
  gateway names, in any tracked file, fixture, snapshot, example, commit message,
  branch name, or screenshot. Use `customer-a` and IANA-reserved example domains
  (`example.com`, `example.net`, `example.org`).
- **Never commit secrets.** `.ovpn` bundles, `.env` files, certificates, private
  keys, authentication helper files, local databases, and generated runtime
  artifacts are ignored by Git on purpose. Do not bypass the ignore rules with
  `git add --force`. Treat every profile as sensitive even when it looks like it
  contains only public configuration.
- Review the full staged diff before every commit.
- Found a security problem instead? Do not open a pull request. Follow
  [SECURITY.md](SECURITY.md).

## Before you start

The detailed architecture records, implementation plan, and reviewed proofs of
concept live in a **private** companion repository. This means an outside
contributor cannot read the normative design documents.

Because of that:

- for bug fixes, small improvements, translations, documentation, and tests, open a
  pull request directly;
- for anything that changes architecture, adds a driver, changes the driver
  contract, changes the routing model, touches credential storage or the archive
  format, or changes packaging and installers, **open an issue first** and wait for
  a maintainer to confirm the approach. The relevant design constraints will be
  summarised in the issue.

Generic WireGuard profiles, remote administration, and dynamic route discovery are
deliberately deferred. Partial implementations of them will not be merged.
Reviewed import of the networks a VPN gateway already offers to a connection is a
separate, planned feature. Open an issue before contributing to it.

## Development setup

Requirements are listed in [Development](docs/DEVELOPMENT.md#requirements) and in detail in
[QUICK_START.md](QUICK_START.md). In short you need Python 3.11 or newer, Node.js
26 LTS and npm, a Docker-compatible container runtime, Git, and Go 1.27 if you
build native desktop artifacts.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[browser,desktop,dev]'
npm --prefix web ci
```

Initialise the local configuration and validate generated artifacts without probing
or changing host networking:

```bash
python3 tunnelboard.py gen --skip-host-checks
```

`QUICK_START.md` covers driver image builds, the browser and desktop launchers, hot
reload, and desktop packaging.

## Architecture invariants

A pull request must preserve all of these. If your change cannot, open an issue
before writing code.

- One container and one isolated Compose network per connection. No native-runtime
  exception, no proxy sidecar.
- One SOCKS5 endpoint per connection, served by the agent inside the driver image
  and published only on `127.0.0.1`.
- A driver reports healthy only after the tunnel is up, the kill switch is loaded,
  and the endpoint is accepted.
- sing-box runs natively on the host in TUN mode, behind the host TUN provider
  contract, and only as the pinned checksum-verified official release.
- All runtime artifacts are generated from the local, ignored `clients.json`, which
  is created from the versioned `clients.example.json` template.
- The source CLI stays compatible with Python 3.11 or newer and the standard
  library only.
- The FastAPI application is loopback-only. The pywebview desktop shell reuses the
  same SPA and application facade and imports neither FastAPI, Uvicorn, nor an API
  WebSocket listener.
- HTTP and pywebview stay behind typed frontend transports; presentation components
  contain no transport-specific behaviour.
- The host package depends only on `tunnelboard_tunnel_contract`. Driver images
  carry the agent and one vendor plugin, never FastAPI, Uvicorn, or the database.
- Credentials travel on stdin or a protected descriptor, never in arguments,
  environment dumps, or logs. Passwords live only in the native credential vault,
  with no plaintext fallback.
- Subprocess arguments are passed as arrays. No shell is invoked for values that
  come from configuration or from the user. Client names and relative paths are
  validated before use in filesystem or subprocess operations.
- Driver images are never pulled as a startup fallback, and sing-box is never
  downloaded, compiled, discovered on `PATH`, or adopted from a host installation
  at runtime.
- The application never receives, stores, or logs administrator credentials.
- The unavailable-destination page parks a connection only under a live, expiring
  lease from the application, answers only ports 80 and 443 for that connection's
  routes, issues certificates only for routed names, and has its certificate
  trusted in the user domain and, on Linux, in the system store by the routing
  service installer the operator approved.

## Validation

Run the narrowest checks that cover your change.

Python changes:

```bash
python3 -m unittest discover -s tests -v      # cross-cutting changes
python3 -m unittest tests.test_<module> -v    # focused changes
python3 -m py_compile tunnelboard.py
```

Configuration generation changes:

```bash
python3 tunnelboard.py gen --skip-host-checks
```

Frontend changes (skip the Python suite for frontend-only work):

```bash
cd web
npm run check
npm test
npm run build
```

Desktop packaging changes additionally need the focused bundle tests and, on a
supported native host, an unsigned build:

```bash
python scripts/install-locked-build-environment.py
python scripts/build-desktop.py --unsigned
```

The build runs only in the hash-locked environment from
`packaging/requirements/desktop-build.lock`, so install it into a fresh virtual
environment that holds nothing else. When you change a pin in the `desktop`
or `packaging` extras, regenerate the lock with `python scripts/lock-desktop-build.py`
(requires uv) in the same commit.

Do not use a target override to simulate a cross-build.

**Automated validation must never start a VPN container, install system files,
restart services, alter host routes, or create a TUN interface.** Those are explicit
operator actions. Do not launch the macOS pywebview entry point from an automated
terminal; use focused non-GUI tests instead.

State in the pull request which checks you ran and which you could not run, and why.

## Commits and pull requests

- Keep commits atomic: one coherent change per commit, unrelated work in separate
  commits.
- Write concise English commit messages in the imperative mood describing the
  completed outcome, for example `Restrict error retries to explicit recovery
  actions`. No prefix convention is required.
- Do not amend, squash, rebase, or reset commits that are already pushed unless a
  maintainer asks for it.
- Keep examples consistent with the implementation and with
  `clients.example.json`. When you change a generated field, update the
  [documentation](docs/CONFIGURATION.md), templates, tests, and example configuration
  together.
- Branch from `main` and target `main`.
- Fill in the pull request template. Describe the behaviour before and after, the
  invariants your change touches, and the validation you ran.

Pushes, pull requests, and manual Desktop CI runs perform validation without
producing artifacts. Use the manual Desktop Build workflow to select one platform
and download unsigned artifacts for internal testing without publishing a release.
Desktop Release builds and publishes the complete release matrix. GitLab CI is an
independent additive validation provider and is not required for a GitHub contribution.

## Reporting bugs and requesting features

Use the issue templates. For a bug include the TunnelBoard version from **About
TunnelBoard**, the operating system and architecture, the container runtime, the
driver involved, and redacted logs. Redact gateway hostnames, usernames, tenant
identifiers, and any customer name before attaching anything.
