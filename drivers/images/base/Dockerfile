# TunnelBoard shared base image: the part every driver image has in common.
#
# Build context is `drivers/`, so the contract and the agent are reachable without a
# package index. The result is the local image `tunnelboard/base:<contract>`, which
# every driver runtime stage builds FROM. It is never pulled and never published:
# the host builds it first, records its content ID, and refuses to build a driver
# while that exact image is not present, so a missing base can never be resolved
# from a registry instead.
#
# It builds as-is, tracking the pinned distribution suite. BASE_REF and every other
# argument can be overridden from `digests.lock` when a particular build has to be
# reproduced exactly, but that is opt-in: this image is built on the machine that
# runs it, so following upstream means a rebuild picks up security fixes instead of
# freezing a base that no longer has them.
#
# Ubuntu 24.04 was chosen over Debian stable slim from measurements recorded in
# `drivers/README.md`: it keeps the OpenVPN 2.6 security stream the `openvpn` image
# already used and the PPP 2.4.9 that `openfortivpn` was validated against, while
# the slim Debian suite would have moved `pppd` to the 2.5 series.

ARG BASE_REF=ubuntu:24.04

# --------------------------------------------------------------------- builder
FROM ${BASE_REF} AS builder

ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      python3-pip python3-setuptools python3-wheel \
 && rm -rf /var/lib/apt/lists/*

# The two packages have no third-party dependencies between them and none outside,
# so the wheel build never contacts an index. That is the whole reason the contract
# package is allowed no dependency of its own.
COPY contract /src/contract
COPY agent /src/agent

# Build isolation is off because it is the one thing here that would reach for an
# index: it installs the build requirement itself, ignoring the setuptools the
# stage already installed from the distribution. That one does the build instead.
RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /src/contract /src/agent

# Installed here rather than in the runtime stage, so that stage never needs pip.
# What pip writes under --root is exactly the layout a plain python3 already looks
# in, so the runtime copies the tree in as-is.
RUN python3 -m pip install --no-index --no-deps --break-system-packages \
      --root /pyroot /wheelhouse/*.whl

# --------------------------------------------------------------------- runtime
FROM ${BASE_REF} AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Only what every driver needs: the agent's interpreter, the init that reaps the
# vendor client, the kill-switch frontend, interface inspection, and the trust
# store and time zones a TLS gateway check depends on. Each driver image adds its
# own vendor client on top and nothing here is driver-specific.
RUN set -eu; \
    apt-get update; \
    apt-get install --yes --no-install-recommends \
      ca-certificates \
      iproute2 \
      nftables \
      python3 \
      tini \
      tzdata; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

# Installed from the verified wheelhouse only. No index is reachable at any point,
# and pip stays behind in the builder rather than shipping inside the image.
COPY --from=builder /pyroot /

# Read-only mounts and ephemeral state. Nothing durable lives in the image.
RUN mkdir -p /tunnelboard/config /run/tunnelboard \
 && chmod 700 /run/tunnelboard

# Record what this build actually produced. A driver image appends its own lines
# to a separate file, so this one always describes the shared layers.
RUN set -eu; \
    . /etc/os-release; \
    { \
      echo "distribution=${ID} ${VERSION_ID}"; \
      echo "architecture=$(dpkg --print-architecture)"; \
      echo "python=$(python3 --version)"; \
      echo "agent=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-agent'))")"; \
      echo "contract=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-contract'))")"; \
    } > /tunnelboard/base-metadata

LABEL app.tunnelboard.image.role="base" \
      app.tunnelboard.driver.contract="1" \
      app.tunnelboard.driver.publishable="false"
