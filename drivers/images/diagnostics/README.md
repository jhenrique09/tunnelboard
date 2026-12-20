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
content ID it was built on, and an image built on any other base is not used.

A packaged release carries it inside the single multi-image archive and lists it in the
embedded catalogue beside the drivers. The same explicit start or creation action that
imports the driver images imports it; nothing else does.
