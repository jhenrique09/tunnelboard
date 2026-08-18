# VPN Hub tunnel driver image: official OpenVPN 3 Linux client.
#
# Build context is `drivers/`, so the contract, the agent and this plugin are all
# reachable without a package index.
#
# It builds as-is, tracking the pinned repository suite. Every version below can be
# overridden from `digests.lock` when a particular build has to be reproduced
# exactly, but that is opt-in: this image is built on the machine that runs it, so
# following upstream means a rebuild picks up security fixes instead of freezing a
# base that no longer has them.

ARG BASE_REF=ubuntu:24.04

# --------------------------------------------------------------------- builder
FROM ${BASE_REF} AS builder

ARG PYTHON_VERSION=3.12
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      python3-pip python3-venv python3-setuptools python3-wheel \
 && rm -rf /var/lib/apt/lists/*

# The three packages have no third-party dependencies between them and none
# outside, so the wheel build never contacts an index. That is the whole reason
# the contract package is allowed no dependency of its own.
COPY contract /src/contract
COPY agent /src/agent
COPY plugins/openvpn3 /src/plugin

# Build isolation is off because it is the one thing here that would reach for an
# index: it installs the build requirement itself, ignoring the setuptools the
# stage already installed from the distribution. That one does the build instead.
RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /src/contract /src/agent /src/plugin

# Installed here rather than in the runtime stage, so that stage never needs pip.
# What pip writes under --root is exactly the layout a plain python3 already looks
# in, so the runtime copies the tree in as-is.
RUN python3 -m pip install --no-index --no-deps --break-system-packages \
      --root /pyroot /wheelhouse/*.whl

# --------------------------------------------------------------------- runtime
FROM ${BASE_REF} AS runtime

# All optional. Empty means "whatever the pinned suite currently offers", which is
# the right default for an image rebuilt on demand; set them in digests.lock only
# when a build has to be reproduced byte for byte.
ARG OPENVPN3_VERSION=
ARG OPENVPN3_SIGNING_URL=https://packages.openvpn.net/packages-repo.gpg
ARG OPENVPN3_SIGNING_SHA256=
ARG OPENVPN3_SUITE=noble
ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# The suite is a named release, never a rolling alias, and apt verifies every
# package against the repository signature. The optional checksum below is a
# separate, stronger claim: that this is the same signing material a previous build
# saw. It is checked when supplied and skipped when not.
#
# OpenVPN publishes that key ASCII-armored, so it is stored under a `.asc` name.
# That suffix is what tells apt to read it as armored; under `.gpg` apt expects a
# binary keyring, fails to parse this one, and reports the repository as unsigned.
RUN set -eu; \
    apt-get update; \
    apt-get install --yes --no-install-recommends ca-certificates curl; \
    curl --fail --silent --show-error --location "${OPENVPN3_SIGNING_URL}" \
      -o /usr/share/keyrings/openvpn3.asc; \
    if [ -n "${OPENVPN3_SIGNING_SHA256}" ]; then \
      echo "${OPENVPN3_SIGNING_SHA256}  /usr/share/keyrings/openvpn3.asc" | sha256sum --check -; \
    fi; \
    echo "deb [signed-by=/usr/share/keyrings/openvpn3.asc] https://packages.openvpn.net/openvpn3/debian ${OPENVPN3_SUITE} main" \
      > /etc/apt/sources.list.d/openvpn3.list; \
    apt-get update; \
    apt-get install --yes --no-install-recommends \
      "openvpn3${OPENVPN3_VERSION:+=${OPENVPN3_VERSION}}" \
      dbus \
      iproute2 \
      nftables \
      python3 \
      python3-dbus \
      python3-gi \
      tini; \
    apt-get purge --yes curl; \
    apt-get autoremove --yes; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

# Installed from the verified wheelhouse only. No index is reachable at any point,
# and pip stays behind in the builder rather than shipping inside the driver.
COPY --from=builder /pyroot /

# Read-only mounts and ephemeral state. Nothing durable lives in the image.
RUN mkdir -p /vpnhub/config /run/vpnhub /run/dbus \
 && chmod 700 /run/vpnhub

# Record what this build actually produced, so a running container can be asked
# what it is without trusting the tag it was started from.
RUN set -eu; \
    { \
      echo "openvpn3=$(openvpn3 version | head -n 1)"; \
      echo "architecture=$(dpkg --print-architecture)"; \
      echo "python=$(python3 --version)"; \
      echo "agent=$(python3 -c "import importlib.metadata as m; print(m.version('vpnhub-tunnel-agent'))")"; \
      echo "contract=$(python3 -c "import importlib.metadata as m; print(m.version('vpnhub-tunnel-contract'))")"; \
    } > /vpnhub/build-metadata

LABEL io.vpnhub.driver.kind="openvpn3" \
      io.vpnhub.driver.contract="1" \
      io.vpnhub.driver.publishable="false"

# tini reaps whatever the OpenVPN 3 backend services leave behind. The agent runs
# as PID 2 rather than PID 1 for exactly that reason.
ENTRYPOINT ["/usr/bin/tini", "--", "vpnhub-driver"]
CMD ["serve", "--config", "/vpnhub/config/driver.json"]

# Health is the agent's own conjunction: connected, kill switch loaded, endpoint
# accepting. It contacts no third-party service.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
  CMD ["vpnhub-driver", "health"]
