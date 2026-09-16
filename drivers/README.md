# Tunnel drivers

Implementation of the seam described in the tunnel driver architecture record,
which is kept in the maintainer's private documentation repository. TunnelBoard
routes to a local SOCKS5 endpoint owned by a tunnel driver; it does not depend on the
vendor process used to create that endpoint.

## Layout and dependency direction

```text
contract/    types only, standard library only, no vendor knowledge
agent/       the in-container supervisor; depends on contract
plugins/     one vendor implementation each, installed alone in one image
images/      one directory per image, Dockerfile and pinned digests beside it
```

The direction is one-way and it is the point of the split:

- The host application (`../tunnelboard/`) depends on `contract` **only**. It must never
  import `agent` or a plugin; it talks to them through the versioned command and JSON
  contract, invoked as argument arrays through the container runtime adapter.
- `agent` and the plugins are never installed in the host environment. The host wheel
  in `../pyproject.toml` packages `tunnelboard_tunnel_contract` and nothing else from here,
  and `tests/test_driver_contract.py` asserts that.
- A change in `contract` is a breaking change for every image. Keep it small for that
  reason, not for elegance.

## Images

| Driver | Client | Auth methods | Image |
| --- | --- | --- | --- |
| `openvpn` | OpenVPN 2, over the client's own management interface | password, certificate, otp | `images/openvpn/` |
| `fortinet` | `openfortivpn` 1.23.1 built from source, with `pppd` | password, otp, saml | `images/fortinet/` |
| `pangolin` | Official Pangolin CLI 0.15.1, release assets verified by SHA-256 | device | `images/pangolin/` |
| `azure` | Released OpenVPN 2.7.6 with Entra credential buffers patched | oidc | `images/azure/` |

Every image carries the agent's own SOCKS5 server and kill switch, so there is one
container per connection and no proxy sidecar. Two predecessors were removed rather
than kept working: the Gluetun driver with its `go-socks5-proxy` sidecar, and the
`openvpn3` driver built on OpenVPN 3 Linux — a desktop client whose D-Bus services
need most of what the container template withholds. Neither name resolves to
anything, because a configuration that names a client this build does not run should
say so rather than start a different one.

Pangolin is the scoped exception to generic WireGuard being future work. The
official CLI owns the WireGuard transport inside the same container boundary. Its
device session stays on tmpfs, `up` always runs attached so credentials never enter
a child argument list, and peer endpoints discovered through the private Olm Unix
socket are atomically synchronized into the default-deny policy. The CLI's default
hole punching remains enabled so deployments without a usable relay can connect.
After authorization, the plugin performs Olm's authenticated token exchange first,
resolves only the returned exit nodes, and asks the agent to approve those UDP
transports before Olm starts. Peer endpoints reported after registration then keep
that policy current.

None of these images is published. They are built locally with `python3 tunnelboard.py drivers build
<kind>`, which works with no preparation: `digests.lock` records what the build
produced, so the host can report an image that was never built rather than failing at
start time, and its `build_args` are optional overrides for when a build has to be
reproduced exactly. See each image's README for what it contains and what it needs
from the container runtime.

After an interactive challenge has been presented, any later failure exits cleanly
instead of activating Compose's restart policy. The authorized material exists only
in the process or tmpfs, so replaying the container would discard it and open a new
sign-in while the host is still waiting on the original attempt. A new Start action
is the explicit retry.

After an established tunnel disappears, the agent keeps the endpoint closed, gives
the vendor's native reconnect loop a short grace period, and then requests one
in-process recovery. OpenVPN disables future management holds when its initial
connection is released, allowing native ping-restarts to proceed with their own
backoff and retained credentials. An explicit `SIGUSR1` is sent only if management
still reports connected; a restart already in progress is left to OpenVPN. A password-based
Fortinet connection restarts only `openfortivpn` with its in-memory credentials;
interactive sign-ins are never replayed automatically.

## What every driver owes the host

Stated at the level of the seam, because it is what makes carrying several vendors cheap:

> The SOCKS5 endpoint must not carry traffic while the tunnel is not established.

Two mechanisms satisfy that and the agent uses both, because they fail differently: a
default-deny firewall installed *before* the proxy ever starts, which holds even when
the driver process itself is wedged, and proxy shutdown the moment tunnel state changes,
which is faster than any reconciliation loop and also drops connections that were
already established. A driver that implements only the second is not compliant.
