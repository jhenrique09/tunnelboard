# Shared base image

`tunnelboard/base:<contract>` is the image every driver runtime stage builds FROM. It
holds what the drivers have in common, once:

| Component | Why it is here |
| --- | --- |
| Ubuntu 26.04 | The one distribution every driver runs on; see `../../README.md` for the measurements behind the choice |
| `python3` | The agent's interpreter |
| `tini` | Reaps whatever a vendor client leaves behind; the agent runs as PID 2 |
| `nftables` | The transactional default-deny kill switch |
| `iproute2` | Interface and route inspection, and `ip` for clients that configure their own interface |
| `ca-certificates`, `tzdata` | Gateway trust roots and local timestamps |
| contract + agent wheels | Built offline in the builder stage; no package index is reachable |

It has no vendor client, no entry point and no health check, and it is never started
on its own. Each driver image adds its vendor client, its plugin wheel, its labels,
its entry point and its health check.

`openvpn-source/` is not part of this image. It holds the builder-stage recipe that
compiles OpenVPN 2 from a release tarball, with the release signing key, for the
driver images that build OpenVPN themselves. It lives here because every driver
image's source fingerprint already covers this directory.

## How it is built and trusted

The host builds it before any driver, in the same build path:

```sh
python3 tunnelboard.py drivers build openvpn
```

builds `tunnelboard/base:1` first, records its content ID and a fingerprint of its
ordered layer digests in `data/driver-images.json`, and only then builds the driver
with `--build-arg TUNNELBOARD_BASE=tunnelboard/base:1`. An unchanged base is a
build-cache hit with the same layers, so the drivers already built on it stay
trusted. Its image ID is not stable enough for that: Docker's BuildKit attaches a
provenance attestation to every build, so even a full cache hit gets a new image ID.

A container runtime that does not hold an image named in `FROM` resolves it from a
registry. Nothing named `tunnelboard/base` is published, so that could only ever
fetch somebody else's image. The host therefore fails closed:

- immediately before a driver build it checks that exactly the base it just
  verified is present, by content ID, and refuses to start the build otherwise;
- with Podman it adds `--pull=never`, which is safe because every `FROM` in a driver
  Dockerfile names the base;
- after the build it refuses to record a driver whose layers do not begin with the
  verified base's layers;
- every driver record names the layer fingerprint of the base it was built on. A
  driver built on any other base is reported as not matching the trusted build and
  is rebuilt rather than started.

`TUNNELBOARD_BASE` is reserved: a `digests.lock` cannot override it.

## Overrides

`digests.lock` here is the one place the distribution is chosen. Its `BASE_REF` is
empty by default, which tracks the Dockerfile default and picks up security fixes on
every rebuild. Set it only when a specific build has to be reproduced exactly. Driver
locks no longer carry a `BASE_REF`.

The packaged desktop release does not ship this image on its own. Its layers travel
once inside the single multi-image archive, shared by every driver image that uses
them.
