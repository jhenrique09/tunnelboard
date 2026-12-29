# Security policy

TunnelBoard runs VPN tunnels, holds credentials in the operating-system vault, and
installs a privileged routing service. Security reports are treated as the highest
priority work in this project.

## Reporting a vulnerability

Report privately through GitHub Private Vulnerability Reporting:

1. open the [Security tab](https://github.com/jhenrique09/tunnelboard/security) of this
   repository;
2. choose **Report a vulnerability**;
3. describe the issue using the checklist below.

Do not open a public issue, pull request, or discussion for a suspected
vulnerability, and do not publish a proof of concept before a fix is available.

### What to include

- affected component: host application, driver agent, a vendor plugin, the routing
  service, the desktop bridge, the connection archive format, or packaging;
- affected version: release tag, CI build number, or commit;
- operating system, architecture, and container runtime;
- the trust boundary you believe is crossed and the impact you can demonstrate;
- minimal reproduction steps.

### What never to include

Never attach real credentials, one-time codes, session tokens, VPN profiles,
certificates, private keys, customer names, corporate gateway hostnames, or tenant
identifiers. Use neutral identifiers such as `customer-a` and IANA-reserved example
domains. A report containing real material will be handled as an incident and the
material will be deleted.

### Response

- acknowledgement within 5 business days;
- an initial assessment with severity and a planned fix window within 10 business
  days;
- a fix or documented mitigation before public disclosure, coordinated with you;
- credit in the advisory and release notes unless you ask to stay anonymous.

This project is maintained by a single maintainer in available time. If you do not
hear back within the acknowledgement window, comment on your private report.

## Supported versions

| Version | Supported |
| --- | --- |
| `main` | yes |
| latest published release | yes |
| older releases | no |

Fixes land on `main` and reach users in the next release;
patch releases for older versions are not produced.

## Scope

In scope:

- the host application, its loopback API, and the desktop bridge;
- the driver agent, its kill switch, and the SOCKS5 endpoint;
- the OpenVPN, Fortinet, Azure, and Pangolin plugins and their image definitions;
- TunnelBoard Routing Service and its launchd, systemd, and SCM integration;
- credential storage and the exported connection archive format;
- generated Compose and sing-box configuration;
- packaging, installers, uninstall flows, and release verification.

Out of scope here, report upstream instead:

- sing-box, OpenVPN, openfortivpn, the Pangolin CLI, and the Azure OpenVPN patches;
- pywebview, WebKitGTK, WebView2, Docker, Podman, and OrbStack;
- the operating-system credential vaults.

Also out of scope: findings that require an attacker who already has administrator
or root privileges on the host, physical access to an unlocked session, or a
compromised container image supplied by the reporter.

## Security model

The invariants below are the ones a report should measure TunnelBoard against. A
deviation from any of them is a vulnerability.

- One container and one isolated Compose network per connection. A tunnel must not
  reach another tunnel's network, routes, or DNS.
- SOCKS5 endpoints are published only on `127.0.0.1`. No driver port is exposed on a
  routable address.
- A driver reports healthy only after the tunnel is established, the kill switch is
  loaded, and the endpoint is accepted.
- Credentials, one-time codes, tokens, and session material travel on stdin or a
  protected descriptor. They never appear in process arguments, environment dumps,
  logs, or diagnostics.
- Passwords are stored only in the current user's native credential vault. There is
  no plaintext or file-backed fallback.
- Exported archives encrypt passwords with AES-256-GCM under a random 256-bit key
  shown once and never written by TunnelBoard. An invalid key must never yield
  guessed credentials.
- The local web application listens on loopback only. The desktop process imports no
  HTTP application framework and exposes no API listener.
- Privileged TUN operations go through the routing service. The application never
  receives, stores, or logs administrator credentials.
- Driver images are built locally or embedded in a verified artifact. They are never
  pulled as a startup fallback.
- sing-box is only ever the pinned, checksum-verified official release. Runtime
  download, compilation, `PATH` discovery, and adoption of a host installation are
  forbidden.
- Subprocess arguments are passed as arrays; no shell is invoked for values that
  originate from configuration or the user.

See [Architecture](docs/ARCHITECTURE.md) for the surrounding design, starting with its
[security model](docs/ARCHITECTURE.md#security-model).

## Safe harbour

Research against your own installation, your own accounts, and your own VPN
infrastructure is welcome and will not be met with legal action, provided you act in
good faith, keep findings private until coordinated disclosure, do not access or
exfiltrate data belonging to anyone else, and do not degrade a service you are not
authorised to test. Testing against a third party's VPN gateway is never authorised
by this policy.
