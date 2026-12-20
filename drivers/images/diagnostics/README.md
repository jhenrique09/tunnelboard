# Diagnostics image

`tunnelboard/diagnostics:<contract>` holds the network tools an operator uses to
troubleshoot a connection, and nothing that runs a tunnel:

| Package | Used for |
| --- | --- |
| `curl` | HTTP and TLS checks from the diagnostics dialog |
| `dnsutils` | `dig` and `nslookup` |
| `iputils-ping` | `ping`; ICMP is why the container keeps `NET_RAW` |
| `traceroute` | path checks from the diagnostics dialog |
| `netcat-openbsd` | plain TCP reachability checks |
| `wget` | a second HTTP client operators commonly reach for |
| `bash` | the interactive terminal's shell, already part of the base distribution |

It builds FROM the shared base (`../base/`), so it adds about 21 MB of compressed
layers on top of layers every driver image already carries. It has no VPN client, no
plugin, no entry point and no health check.

## How it is built and trusted

Exactly like a driver image. In a source checkout it is built together with the
driver images, on the same verified base, by the same explicit action:

- `python3 tunnelboard.py drivers build <kind>` builds the base, the driver and then
  this image, and records all three content IDs in `data/driver-images.json`;
- a start or creation whose driver or diagnostics image is missing or untrusted builds
  whichever is missing, on one base build.

It is never built on demand from the diagnostics dialog. Its record names the base
layers it was built on, and an image built on any other base is not used.

In a checkout, the tunnel does not depend on it. When the driver image is ready but
the diagnostics build fails (for example while a package mirror is unreachable), the
start reports that diagnostics are unavailable and the connection still starts. The
dialog then refuses with the restart message, and the next start tries the build
again. A failed driver build still fails the start.

A packaged release carries it inside the single multi-image archive and lists it in the
embedded catalogue beside the drivers. The same explicit start or creation action that
imports the driver images imports it; nothing else does. Unlike a checkout build, a
release refuses the start when this image does not verify after the import: every
image comes from the same archive, so one that does not match makes the whole archive
suspect.

## How it runs

The diagnostics dialog's ping, traceroute and curl, its interactive terminal, and
`python3 tunnelboard.py shell CLIENT` each start one throwaway container through the
runtime adapter, as an argument array, equivalent to:

```sh
docker run --rm --pull=never \
  --network container:tunnelboard-<client> \
  --cap-drop ALL --cap-add NET_RAW \
  --read-only --security-opt no-new-privileges --tmpfs /tmp \
  --label app.tunnelboard.diagnostics=<client> \
  --mount type=bind,source=<generated>/clients/<client>/resolv.conf,target=/etc/resolv.conf,readonly \
  --name tunnelboard-diag-<client>-<random> \
  <verified diagnostics image ID> <tool...>
```

Podman receives the same arguments. The host refuses to start it unless:

- the driver container `tunnelboard-<client>` is running and identified as the one
  TunnelBoard started, by image ID and Compose project;
- the diagnostics image passes the same verification as a driver image: in a
  checkout, the ID recorded for its last local build, on the base trusted now; in a
  packaged release, the ID its embedded catalogue names. It runs by that content ID,
  so a tag replaced in between is never used.

A missing or unverified diagnostics image is never built, imported or pulled from the
dialog. The operator is told, in their language, to restart the connection, which is
the explicit action that prepares it.

What the container shares, and what it does not:

| | Diagnostics container |
| --- | --- |
| Network namespace | the driver's: same interfaces, routes and kill switch |
| Capabilities | `NET_RAW` only; never `NET_ADMIN`, so it cannot change the kill switch or routes |
| Ports | none published |
| Host paths | only the client's generated `resolv.conf`, read-only (see below) |
| Driver files | none: the control socket, configuration, credentials and vendor state live in the driver's mount namespace |
| Root filesystem | read-only, with a private `/tmp` |

The `resolv.conf` mount is the one deliberate exception to "no host mounts". A
container that joins another's network namespace does not inherit its resolver file,
and Docker refuses `--dns` together with `--network container:`, so without it
internal names would resolve through the runtime's default servers instead of the
tunnel's. It is a single generated file, mounted read-only, that holds only resolver
addresses; the host refuses a symlinked file and a path the mount syntax could
misread.

Because it shares the network namespace, it also shares the loopback interface: a
listener the driver binds to `127.0.0.1` (the SOCKS5 endpoint, or a sign-in callback
while a sign-in is pending) is reachable from it, exactly as it is from the driver.
Unix sockets, including the agent's control socket and OpenVPN's management socket,
are files in the driver's private `/run` and are not.

The terminal is a `bash` login shell in this container, not in the driver. Commands
that need the driver's privileges or files, such as `nft list ruleset`, are not
available there; the host still reads the driver's own state through the versioned
`tunnelboard-driver status` command.

## Cleanup

Every container carries the label `app.tunnelboard.diagnostics=<client>` and a
`tunnelboard-diag-` name. The host removes them:

- by exact name after each tool ends or times out, and when a terminal closes;
- by label before a driver container is stopped, restarted or removed;
- by label for every client when the application starts;
- by label during uninstall cleanup.

Only containers with both the label and the name prefix are removed.

## Operator check list

Automated validation never starts a VPN container, so these two checks are manual.
Run them after building or importing the images:

1. **Diagnostics work on a connected tunnel.** Connect a VPN, open its diagnostics
   dialog, and run ping and traceroute to an internal address, and curl to an internal
   URL by name. Each completes with the expected output, and
   `docker ps --all --filter label=app.tunnelboard.diagnostics` (or `podman ps ...`)
   lists nothing afterwards. Open the interactive terminal, run `dig` against an
   internal name, close the dialog, and confirm the listing is empty again.
2. **A diagnostics container has no network while the tunnel is down.** With the
   connection still running, interrupt the tunnel without stopping the container (for
   example, disconnect the gateway's network path), wait for the dashboard to report
   the tunnel down, and run ping and curl to the same internal and to a public
   address. Both fail: the kill switch drops everything the diagnostics container
   sends, because it uses the driver's network namespace. Restore the path and
   confirm the tools succeed again once the tunnel is back.
