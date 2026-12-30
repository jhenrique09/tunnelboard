# Agent Guidelines

This file defines the working rules for automated contributors in this repository.
Human contributors should read [CONTRIBUTING.md](CONTRIBUTING.md), which covers the
same invariants and validation commands.

Several rules below reference the private TunnelBoard documentation repository,
which holds the architecture records, the implementation plan, and retired proofs
of concept. It is not public. An outside contributor cannot satisfy a step that
requires it; open an issue instead and a maintainer will summarise the relevant
constraints.

## Language

- Write all source code, identifiers, comments, configuration keys, filenames, commit messages, and project documentation in English.
- English is mandatory for every tracked public project document, including historical plans and proofs of concept. No public-documentation language exception is permitted.
- Conversation with the project owner may be in Portuguese.

## Current scope

- Support tunnels through the versioned tunnel driver contract in
  `TUNNEL_DRIVER_ARCHITECTURE.md` (private docs repository). Registered drivers are
  `openvpn`,
  `fortinet`, `azure`, and `pangolin`.
- Run each tunnel in its own isolated container, with no native-runtime exception.
- Expose one SOCKS5 endpoint per client on host loopback, served by the agent inside
  the driver image. One container per connection; there is no proxy sidecar.
- Run sing-box natively on the host in TUN mode, behind the host TUN provider
  contract.
- Generate all runtime artifacts from the local, ignored `clients.json` created
  from the versioned `clients.example.json` template.
- Keep the CLI compatible with Python 3.11 or newer and the standard library only.
- Provide a loopback-only FastAPI application for local administration.
- Provide a SvelteKit static SPA as the required local user interface.
- Provide a pywebview desktop shell that reuses the same SPA and application facade
  without importing or starting FastAPI, Uvicorn, or an API WebSocket listener.
- Keep HTTP and pywebview behind typed frontend transports so presentation components
  do not contain transport-specific behavior.

Generic WireGuard profiles, remote administration, and dynamic route discovery are
future work. Record ideas for them in `FUTURE_FEATURES.md` (private docs
repository); do not
add partial implementations. Reviewed import of the networks a gateway already
installs in a driver's own namespace is not route discovery and is in scope: it
also covers the DNS domains the gateway announces, follows
`VPN_ROUTE_SYNC_IMPLEMENTATION_PLAN.md` (private docs repository), keeps
routes with `origin: vpn` distinct from manual routes, never changes a manual
route, and never activates routing without an operator action. Pangolin is the reviewed exception: its official CLI
owns the WireGuard transport behind the same isolated driver contract, kill switch,
and loopback-only SOCKS5 boundary as every other registered driver.

Microsoft's Azure VPN Client is **not** a driver either, and for a different reason:
it is retired on 31 August 2026 and never left public preview. The gateway protocol is
stock OpenVPN with the Entra access token as the password, so `azure` builds
released OpenVPN source with the control-channel buffer patched and no vendor code.

The official FortiClient is **not** a container driver. A retired `forticlient-gui`
spike
mapped its daemon API completely and then withdrew it: the tunnel worker hangs at
`Get DBUS session bus address` and allocates without bound, because that build is
coupled to a desktop session. Do not reopen it as a container driver without new
evidence; it belongs to the future desktop shell, under its own review.

## Architecture invariants

- Pin sing-box to the stable version documented in `README.md`, in one place:
  `PINNED_SING_BOX_VERSION` in `tunnelboard/singbox.py`. The sing-box version is
  never a `clients.json` setting, so a configuration keeps working across
  application releases.
- Publish SOCKS5 ports on `127.0.0.1` only.
- Keep the dependency direction one-way: the host application depends on
  `drivers/contract` and nothing else under `drivers/`. It must never import the
  agent or a vendor plugin, and a driver image must never carry FastAPI, Uvicorn, or
  the local database.
- Treat the kill switch and container isolation as mandatory contract requirements,
  never as capabilities a driver may decline. A driver declares only its contract
  version, its kind, and the authentication methods it can perform.
- Never let a driver report healthy because its process is running. Health is the
  conjunction of an established tunnel, a loaded kill switch, and an accepting
  endpoint.
- Build driver images locally; never pull or publish one. Version pinning is the
  operator's call, not a precondition: `digests.lock` can override any build
  argument, and an image built without overrides tracks upstream, which for
  something rebuilt on the machine that runs it means a rebuild picks up security
  fixes rather than freezing a base that no longer has them.
- Deliver credentials, one-time codes, and session material on stdin or a protected
  descriptor. Never in an argument list, an environment dump, or a log line.
- Never expose credentials, VPN profiles, private keys, or generated bundles to Git.
- Do not share Docker networks between client Compose projects.
- Send internal DNS over TCP through the client SOCKS5 outbound.
- Route domains before CIDRs and keep the direct/private fallback rules last. The
  one exception is TCP to a client's private networks, routed ahead of sniffing so
  a refused or stopped destination is refused rather than accepted; it is emitted
  only while no other client routes domains through its internal DNS.
- Reject ambiguous CIDR overlap across clients.
- Use an address found by asking the VPNs for an unrouted name only when public DNS has
  none, the address is inside the saved networks of the connection that answered, and no
  other connection proves the same name. Never pick between two, and never learn or save
  a route from a DNS answer.
- Do not use `FIREWALL_OUTBOUND_SUBNETS` for networks that must be reached through
  the VPN; that option routes those networks outside the tunnel.
- Never silently install the host sing-box service. Desktop startup may activate an
  already installed, compatible provider and installed configuration without
  elevation. If no configured VPN container is running, deactivate it first so VPN
  routes managed by TunnelBoard are removed before sing-box starts; never perform that cleanup while a
  configured container is active.
- Keep the web API unprivileged. TUN activation must go through TunnelBoard Routing
  Service, installed only after explicit native administrator approval;
  never pass administrator credentials through the API or persist them.
- Keep container commands behind the runtime adapter so Docker-compatible OrbStack
  and validated Podman installations can use the same domain services.
- Treat packaged application resources as immutable. Put configuration, imported
  profiles, generated artifacts, runtime state, logs, and the local database only in
  the platform AppData root selected by `ApplicationPaths`.
- In packaged releases, trust only driver archives whose size, SHA-256, platform,
  reference, and loaded image ID match the generated catalogue embedded in Python.
  Import them only during an explicit start or creation action and never fall back to
  a pull or a silent local build.
- Keep the desktop entry point free of HTTP application frameworks. A pywebview
  loopback asset server may serve only the bundled static SPA and must expose no
  `/api` route, terminal channel, or generic Python object.
- Keep the unavailable-destination page fail-safe. It parks a connection only under
  a live, expiring lease from the application; on lease expiry, service stop, or
  routing deactivation every selector returns to its connection. It answers only
  TCP ports 80 and 443 for destinations routed through the parked connection and
  refuses everything else. Its certificate authority key stays readable only by the
  routing service, it issues leaf certificates only for routed names and addresses
  (plus the reserved probe name, through the protected service channel only), and
  its trust is installed in the user domain and, on Linux, also in the system store
  by the elevated service installer, never by the sandboxed service; uninstalling the
  service removes it. The application configures the user's trust when the routing
  service the operator installed comes up, never overrides a confirmation the system
  shows, and does not ask again once the operator refused until the service is
  installed anew.
- Prerequisite checks are read-only by default. Deep runtime probes and sing-box
  installation require an explicit operator action.
- Install only the pinned sing-box release, verify its published checksum, and
  never execute a remote installer through a shell pipe.

## Security rules

- Never place real customer or operator identifiers in any tracked file in this
  repository. This includes names, brands, abbreviations, domains, hostnames, URLs,
  tenant identifiers, email addresses, gateway names, test fixtures, snapshots,
  examples, documentation, commit messages, tags, and branch names.
- Use neutral identifiers such as `customer-a` and IANA-reserved example domains
  (`example.com`, `example.net`, and `example.org`) in every tracked artifact.
- Real customer identifiers may exist only in ignored local inputs and runtime data
  under `clients/`, `clients.json`, `generated/`, and `data/`. The separately
  versioned private docs repository is exempt only when the project owner explicitly
  chooses to record operational customer context there.
- Before every commit, scan the complete staged content and proposed commit message
  for customer identifiers. Do not create the checkpoint while any such identifier
  remains.
- Treat every `.ovpn`, `.env`, certificate, private key, and authentication helper
  as sensitive, even when it appears to contain only public configuration.
- Keep sensitive inputs under `clients/<client>/`; this directory is local input,
  not a source-controlled configuration store.
- Keep all generated artifacts under `generated/`, which is ignored by Git.
- Do not print environment variable values or inline certificate/key material.
- Validate client names and relative paths before using them in filesystem or
  subprocess operations.
- Pass subprocess arguments as arrays and never invoke a shell for user-provided
  values.

## Implementation workflow

1. Update `IMPLEMENTATION_PLAN.md`, in the private docs repository, when scope or
   acceptance criteria change.
2. Make the smallest coherent change that preserves the architecture invariants.
3. Run the narrowest relevant automated tests. For frontend-only changes, do not
   run Python tests; use the frontend checks in step 7. For Python changes, run the
   focused `unittest` modules or test classes that cover the affected behavior.
4. Run `python3 -m unittest discover -s tests -v` only for cross-cutting changes,
   shared contract or infrastructure changes, broad refactors, release validation,
   or when the affected Python test scope cannot be isolated confidently.
5. When Python source files change, run `python3 -m py_compile tunnelboard.py`.
6. When configuration generation changes, run
   `python3 tunnelboard.py gen --skip-host-checks` for offline generation validation.
7. When frontend files change, run the Svelte type, unit, and production build
   checks defined in `web/package.json`.
8. When desktop packaging changes, run the focused bundle tests and, on a supported
   native host, `python scripts/build-desktop.py --unsigned`; by default the script
   reads the version from `web/package.json` and writes to the repository `out/`
   directory. Never use a target override to simulate cross-build.
   Never launch the macOS pywebview/AppKit entry point directly from an automated
   terminal or agent process. Use focused non-GUI tests for automation; when native
   launch validation is explicitly required, start it through its LaunchAgent or a
   built application bundle in the logged-in graphical session.
9. Inspect `git status --short` and ensure no sensitive file is tracked.
10. Create an atomic Git commit for the completed operation.

Automated validation must not start a VPN container, install system files, restart
services, alter host routes, or create a TUN interface. Those operations require an
explicit command from the operator.

## Git checkpoints

- Create one commit after each coherent operation, including a feature,
  bug fix, refactor, documentation update, configuration change, or test addition.
- Keep commits atomic: do not combine unrelated operations in the same checkpoint.
- Run the relevant validation before committing and report any check that could not
  run in the commit handoff.
- Inspect the complete staged diff before every commit.
- Never commit `.ovpn`, `.env`, credentials, private keys, local databases,
  generated runtime artifacts, or other ignored sensitive files.
- Do not bypass ignore rules with `git add --force`.
- Use concise English commit messages that describe the completed outcome.
- Do not amend, squash, rebase, reset, or rewrite an existing checkpoint unless the
  project owner explicitly requests it.
- If an operation is incomplete or its validation is failing, do not create a
  success checkpoint; leave the changes visible and explain the blocker.

## Documentation

- Keep examples consistent with the implementation and with
  `clients.example.json`.
- Prefer official upstream documentation for version-sensitive behavior.
- When changing a generated field, update the documentation under `docs/`, templates,
  tests, and example configuration together.
- Keep future ideas in `FUTURE_FEATURES.md` (private docs repository), not in current
  acceptance
  criteria.
