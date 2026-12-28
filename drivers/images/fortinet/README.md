# `fortinet` driver image

Fortinet SSL VPN, using `openfortivpn` built from a pinned source tag. This is the
Fortinet driver TunnelBoard ships, and the reason is evidence rather than preference:

- A retired `forticlient-gui` spike mapped the official FortiClient daemon's local
  REST and WebSocket API completely, and then **withdrew** it as a container driver.
  Its `vpn` tunnel worker stops at `Get DBUS session bus address` and spins,
  allocating without bound — 8 MB at spawn, 1.1 GB at eight seconds, still rising —
  with almost no syscalls. That build's SSL-VPN worker is coupled to a desktop
  session, and satisfying one assumption only reveals the next.
- An `openfortivpn` spike then brought a SAML tunnel up against the same
  gateway, with the sign-in in a browser on the host and no credentials in the image.

The official client remains the better answer where a desktop actually exists, which
is the future desktop shell, outside the container contract.

## What it contains

| Component | Why it is here |
| --- | --- |
| `openfortivpn` 1.24.2, built from source | `--saml-login` landed in 1.22; Ubuntu 22.04 ships 1.17.1 and 24.04 ships 1.21.0 |
| `ppp` 2.5.2 | The tunnel is PPP over TLS |
| `openssl` | TLS tooling beside the client |
| plugin wheel | Built offline in the builder stage |
| shared base | Ubuntu 26.04, `python3`, `tini` (reaps whatever `pppd` leaves behind), `nftables` for the default-deny policy, `iproute2`, `ca-certificates`, `tzdata`, the contract and the agent; see `../base/` |

Both stages build FROM the shared base, so `openfortivpn` is compiled against exactly
the OpenSSL the runtime stage loads.

No compiler survives into the runtime stage, and there is no `socat`: the callback
bridge the SAML flow needs is part of the agent, supervised like everything else.

## Password and OTP delivery

`openfortivpn` 1.24.2 does not implement `--password-on-stdin`. The driver therefore
uses the credential interfaces that release actually provides, without putting a
username, password, or one-time token in the process arguments:

- the username is read from an inherited anonymous descriptor exposed only as
  `/proc/self/fd/<number>`;
- the password and any later OTP are requested through openfortivpn's documented
  `--pinentry` interface;
- the private pinentry child obtains each value from an owner-only Unix socket under
  `/run/tunnelboard`, then exits without logging it.

The host still owns the credential store and sends the challenge response over the
driver control socket. No credential is copied into the image, environment, or a
persistent configuration file.

## Transient reconnects

The driver runs openfortivpn with its documented `--persistent=<interval>` option. A
lost PPP/TLS transport is retried by the existing vendor process every five seconds
by default; the Fortinet connection UI accepts a value from 0 (disabled) through 60
seconds. In openfortivpn 1.24.2, SAML is received before the persistent tunnel loop,
so a reconnect reuses that authenticated session instead of reopening the browser
callback. The agent still closes SOCKS immediately while the PPP interface is absent
and keeps checking the kill switch throughout recovery. Once a connection has been
established, native retries can continue without the former 90-second cutoff.
Password-authenticated processes that exit can restart with their in-memory
credentials using delays from 5 to 60 seconds. SAML processes cannot be recreated
without a fresh operator sign-in, because their session belongs to openfortivpn.
Explicit authentication/certificate rejection stops recovery; new OTP requests are
presented to the operator. Setting the persistent interval to zero preserves the
existing bounded recovery behavior.

## What it needs from the container runtime

- `NET_ADMIN` and `MKNOD` (below), with every other capability dropped.
  Troubleshooting tools are not in this image; `ping`, `traceroute`, `curl` and the
  terminal run in the separate diagnostics container (`../diagnostics/`), which holds
  `NET_RAW` instead.
- **The PPP device cgroup rule**, `c 108:* rmw`. This is the part that is easy to get
  wrong. The kernel may well support PPP — under OrbStack the driver is built in —
  but no image ships the `/dev/ppp` node and the runtime denies the major even once
  the node exists. The driver creates the node itself with the explicitly granted
  `CAP_MKNOD`, so the cgroup rule is the other thing the operator must grant.
  Without it `pppd` reports `Operation not permitted` and then misreports it as
  "this system lacks PPP kernel support", which sends people looking in the wrong
  place. It does **not** need privileged mode.
- **The `ppp_async` kernel module.** Most kernels load it when `pppd` first uses it.
  The WSL kernel sets `dev.tty.ldisc_autoload` to 0, which allows that only to a
  process with `CAP_SYS_MODULE`, so on a Podman machine in WSL the host application
  loads the module before each start. Without it `pppd` reports `Couldn't set tty to
  PPP discipline: Operation not permitted`.
- Published ports: `127.0.0.1:<assigned>:1080/tcp` for the endpoint, and for a SAML
  gateway `127.0.0.1:<sso_port>:<sso_port>/tcp` for the sign-in callback.

## The SAML callback, and why it is shaped this way

The gateway redirects the operator's browser to `http://127.0.0.1:<sso_port>/?id=…`.
TunnelBoard defaults `sso_port` to 8020 and lets `/remote/info`-specific deployments
override it. Two consequences:

- **The port is not ours to choose.** The architecture document preferred a host-side
  listener on an ephemeral port with the cookie handed to the container on stdin. The
  ephemeral half is not achievable — the gateway dictates the target — and doing the
  `id`-to-`SVPNCOOKIE` exchange on the host would mean reimplementing an undocumented
  gateway endpoint. The exchange stays inside the vendor client, which documents it.
- **`openfortivpn` binds that listener to loopback** and `--saml-login=<port>` sets
  only the port. A published container port lands on `eth0`, not on loopback, so the
  agent bridges `eth0:<sso_port>` to `127.0.0.1:<sso_port>` for the life of the
  sign-in. It binds the container's own address, never `0.0.0.0`, so it cannot shadow
  the vendor's own bind.

Because the port is gateway-dictated, two connections to gateways that both use 8020
cannot sign in at the same time. The host serialises interactive sign-ins for that
reason; it is a real constraint, not one this design introduced.

## Certificate pinning

Many corporate gateways are not in the public CA store, and this one was not. The
first connection discovers the digest accepted by its `--trusted-cert` option. A
bounded patch lets that same process continue with exactly the observed certificate,
so the in-memory SAML cookie is not discarded. The driver reports only that public
SHA-256 fingerprint while keeping all other raw vendor output behind the redaction
boundary, and the host persists it after the tunnel becomes healthy. This is trust on
first use, not disabled validation.

When a later certificate differs, a second bounded patch pauses the same
`openfortivpn` process inside TLS verification and asks the owner-only pinentry
broker to wait. The driver publishes the exact public SHA-256 digest as a typed
challenge. The local API accepts only that active challenge and exact digest,
persists it to that connection's `trusted_cert`, and then releases the process. The
patch replaces the old in-memory whitelist rather than accepting both pins. The
already completed SAML session therefore continues without opening the browser
again; a fresh sign-in is needed only if the confirmation challenge expires or is
cancelled. A changed certificate is never accepted merely because it was observed.

Note that a successful pinned run still logs
`Gateway certificate validation failed` at debug level, immediately followed by
`Gateway certificate digest found in white list` — that is the whitelist path
working, and the driver deliberately does not treat the first line as a failure.

The callback bridge starts before `openfortivpn`, because its inbound firewall hole
must exist from the first packet. It retries a callback until the vendor's loopback
listener appears. After the one-shot callback succeeds, browser requests for icons or
other auxiliary resources are closed silently instead of logged as connection errors.
Only after `openfortivpn` accepts the SAML session id, the bridge replaces its success
response with the same callback page the Azure driver uses. That page tells the
operator that the tab can be closed; browsers do not allow the page to close a tab
opened externally. Rejected callback responses keep the vendor's explanation.

The image patches the upstream listener to wait eighteen times for ten seconds. The
challenge reports that same three-minute window, shared with Azure browser sign-in,
and exhaustion is an operator authentication timeout rather than a generic process
failure. It exits without the on-failure restart policy opening a new sign-in.
Acceptance or rejection is logged without the session id.

Fortinet SAML callback port 8020 is the default in both the host and the driver. A
gateway-specific value remains configurable when `/remote/info` advertises another
port.

## Building

```sh
python3 tunnelboard.py drivers build fortinet
```

That works as-is. `digests.lock` holds optional overrides; the image is not published
and is built on the machine that runs it.

The source is GitHub's tag archive, and the build always checks it against
`OPENFORTIVPN_SHA256`. The project publishes no release assets and no signatures, so
that checksum is the only integrity pin. The Dockerfile default covers the default
version, and overriding `OPENFORTIVPN_VERSION` requires overriding the checksum with
it. GitHub does not guarantee that generated tag archives stay byte-stable, so a
mismatch on an unchanged version means the archive changed and has to be reviewed
before a new checksum is recorded.

## Upgrade review: 1.23.1 to 1.24.2

Reviewed on 2026-12-20 against the source diff between the two tags.

- Upstream fixed none of the three problems the patches address: the SAML callback
  window, keeping the SAML session when a certificate is accepted on first use, and
  confirming a changed certificate in the same process.
- `0001` applied unchanged. `0002` was written with no context lines and applied
  without error at the wrong place in `ssl_verify_cert`; `0003` failed. Both were
  regenerated with three lines of context. The build now applies every patch with
  `--fuzz=0` and checks that the first-use branch follows the whitelist lookup.
- The options and the output lines the driver reads are unchanged. A gateway reply
  of `ret=6` is now reported as an unsupported challenge before the generic
  authentication failure; the driver classifies it as an unsupported profile, not as
  rejected credentials, so a saved password is kept.
- `add_trusted_cert` now returns `-errno` on allocation failure. The patched callers
  test only for a non-zero result.
