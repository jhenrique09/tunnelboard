# Agent Guidelines

This file defines the working rules for automated contributors in this repository.

## Language

- Write all source code, identifiers, comments, configuration keys, filenames, commit messages, and project documentation in English.
- `README.md` and `WEB_UI_IMPLEMENTATION_PLAN.md` are explicit exceptions requested by the project owner and must be maintained in Brazilian Portuguese. Keep code, identifiers, API paths, and configuration examples inside them in English.
- Conversation with the project owner may be in Portuguese.

## Current scope

- Support OpenVPN client tunnels only.
- Run each tunnel in an isolated Gluetun container.
- Expose one SOCKS5 endpoint per client on host loopback.
- Run sing-box natively on the host in TUN mode.
- Generate all runtime artifacts from the local, ignored `clients.json` created
  from the versioned `clients.example.json` template.
- Keep the CLI compatible with Python 3 and the standard library only.
- Provide a loopback-only FastAPI application for local administration.
- Provide a SvelteKit static SPA as the required local user interface.
- Keep the frontend transport compatible with a future Tauri desktop shell.

FortiClient, openfortivpn, WireGuard, MFA automation, remote administration, and
dynamic route discovery are future work. Record ideas for them in
`FUTURE_FEATURES.md`; do not add partial implementations outside the approved web
interface plan.

## Architecture invariants

- Pin sing-box to the stable version documented in `README.md` and
  `clients.example.json`.
- Pin the Gluetun image to an explicit release tag.
- Publish SOCKS5 ports on `127.0.0.1` only.
- Run the pinned SOCKS5 sidecar in the matching Gluetun network namespace so it
  cannot bypass the tunnel firewall or gain an independent default route.
- Never expose credentials, VPN profiles, private keys, or generated bundles to Git.
- Do not share Docker networks between client Compose projects.
- Send internal DNS over TCP through the client SOCKS5 outbound.
- Route domains before CIDRs and keep the direct/private fallback rules last.
- Reject ambiguous CIDR overlap across clients.
- Do not use `FIREWALL_OUTBOUND_SUBNETS` for networks that must be reached through
  the VPN; that option routes those networks outside the tunnel.
- Never silently install or restart the host sing-box service.
- On macOS, keep the web API unprivileged. TUN activation must go through the
  restricted root helper, installed only after explicit administrator approval;
  never pass administrator credentials through the API or persist them.
- Keep container commands behind the runtime adapter so Docker-compatible OrbStack
  and validated Podman installations can use the same domain services.
- Prerequisite checks are read-only by default. Deep runtime probes and sing-box
  installation require an explicit operator action.
- Install only the pinned sing-box release, verify its published checksum, and
  never execute a remote installer through a shell pipe.

## Security rules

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

1. Update `IMPLEMENTATION_PLAN.md` when scope or acceptance criteria change.
2. Make the smallest coherent change that preserves the architecture invariants.
3. Run `python3 -m unittest discover -s tests -v`.
4. Run `python3 -m py_compile vpn.py`.
5. Run `python3 vpn.py gen --skip-host-checks` for offline generation validation.
6. When frontend files change, run the Svelte type, unit, and production build
   checks defined in `web/package.json`.
7. Inspect `git status --short` and ensure no sensitive file is tracked.
8. Create an atomic Git commit for the completed operation.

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
- When changing a generated field, update the README, templates, tests, and example
  configuration together.
- Keep future ideas in `FUTURE_FEATURES.md`, not in current acceptance criteria.
