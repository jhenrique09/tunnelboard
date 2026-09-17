# TunnelBoard tunnel driver image: Azure point-to-site with Microsoft Entra ID.
#
# Build context is `drivers/`, so the contract, the agent and this plugin are all
# reachable without a package index.
#
# It builds as-is and tracks security updates from the base suite. Build arguments
# can be overridden from `digests.lock` when a particular build has to be reproduced
# exactly. OpenVPN itself stays on the released version below until its three patches
# are reviewed against a newer release.
#
# Nothing here is Microsoft's. The gateway speaks stock OpenVPN with the Entra
# access token as the password, so this builds released OpenVPN source with three
# patches and drives it from the agent. Microsoft's own Linux client is retired on
# 31 August 2026; this has no such date, and can be rebuilt and audited by anyone.

ARG BASE_REF=ubuntu:24.04

# --------------------------------------------------------------------- builder
FROM ${BASE_REF} AS builder

# 2.7 is the current release series and the patches are generated against it.
# 2.6.12 also builds and also needs the patch; keep it in mind for diagnosis, since
# 2.6 announces the buffer overflow out loud and 2.7 hits the same wall in silence.
ARG OPENVPN_VERSION=2.7.6
# Optional. The release tarball is served over HTTPS from the project's own update
# host; supply a checksum when a build has to be reproduced exactly.
ARG OPENVPN_SHA256=
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      build-essential ca-certificates curl patch pkg-config \
      libssl-dev liblzo2-dev libpam0g-dev libcap-ng-dev libnl-genl-3-dev \
      python3-pip python3-setuptools python3-venv python3-wheel \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN set -eu; \
    curl --fail --silent --show-error --location -O \
      "https://swupdate.openvpn.net/community/releases/openvpn-${OPENVPN_VERSION}.tar.gz"; \
    if [ -n "${OPENVPN_SHA256}" ]; then \
      echo "${OPENVPN_SHA256}  openvpn-${OPENVPN_VERSION}.tar.gz" | sha256sum --check -; \
    fi; \
    tar xzf "openvpn-${OPENVPN_VERSION}.tar.gz"

COPY images/azure/patches/ /src/patches/
# The build fails if a patch stops applying, and then verifies the constant landed.
# A silently skipped patch does not fail here: it fails at connect time, as a gateway
# reset that is indistinguishable from a rejected token. That is a very long way from
# the cause, so it is worth two lines to make it impossible.
RUN set -eu; \
    cd "openvpn-${OPENVPN_VERSION}"; \
    for patch in /src/patches/*.patch; do \
      echo "applying ${patch}"; patch -p1 --forward < "${patch}"; \
    done; \
    grep -q "TLS_CHANNEL_BUF_SIZE 8192" src/openvpn/common.h; \
    grep -q "#define USER_PASS_LEN 4096" src/openvpn/misc.h; \
    grep -q "#define OPTION_PARM_SIZE 4096" src/openvpn/options.h; \
    grep -q "command_line_new(8192)" src/openvpn/manage.c; \
    ./configure --prefix=/opt/openvpn-azure --disable-lz4; \
    make -j"$(nproc)"; \
    make install

COPY contract /pkg/contract
COPY agent /pkg/agent
COPY plugins/azure /pkg/plugin
# These three Python packages have no third-party runtime dependencies. Their wheel
# build therefore follows the same offline path as the generic OpenVPN image.
# Build isolation is off because it is the one thing here that would reach for an
# index: it installs the build requirement itself, ignoring the setuptools the
# stage already installed from the distribution. That one does the build instead.
RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /pkg/contract /pkg/agent /pkg/plugin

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

RUN set -eu; \
    apt-get update; \
    apt-get install --yes --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      dnsutils \
      iproute2 \
      iputils-ping \
      libcap-ng0 \
      liblzo2-2 \
      libnl-genl-3-200 \
      libpam0g \
      libssl3 \
      netcat-openbsd \
      nftables \
      python3 \
      tini \
      traceroute \
      tzdata \
      wget; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

COPY --from=builder /opt/openvpn-azure /opt/openvpn-azure
# Installed from the verified wheelhouse only. No index is reachable at any point,
# and pip stays behind in the builder rather than shipping inside the driver.
COPY --from=builder /pyroot /

ENV PATH="/opt/openvpn-azure/sbin:${PATH}"

# Read-only mounts and ephemeral state. Nothing durable lives in the image, and the
# derived profile the driver renders is written under /run.
RUN mkdir -p /tunnelboard/config /run/tunnelboard \
 && chmod 700 /run/tunnelboard

# Record what this build actually produced, so a running container can be asked
# what it is without trusting the tag it was started from.
RUN set -eu; \
    { \
      echo "openvpn=$(openvpn --version | head -n 1)"; \
      echo "openvpn_patched=tls-channel-buf-size,user-pass-len,management-command-len"; \
      echo "architecture=$(dpkg --print-architecture)"; \
      echo "python=$(python3 --version)"; \
      echo "agent=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-agent'))")"; \
      echo "contract=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-contract'))")"; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.driver.kind="azure" \
      app.tunnelboard.driver.contract="1" \
      app.tunnelboard.driver.publishable="false"

# tini reaps whatever the client leaves behind. The agent runs as PID 2 rather than
# PID 1 for exactly that reason.
ENTRYPOINT ["/usr/bin/tini", "--", "tunnelboard-driver"]
CMD ["serve", "--config", "/tunnelboard/config/driver.json"]

# Health is the agent's own conjunction: connected, kill switch loaded, endpoint
# accepting. It contacts no third-party service.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
  CMD ["tunnelboard-driver", "health"]
