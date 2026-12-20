# TunnelBoard tunnel driver image: Azure point-to-site with Microsoft Entra ID.
#
# Build context is `drivers/`, so this plugin is reachable without a package index.
# Both stages build FROM the local shared base, so the patched client is compiled
# against exactly the libraries the runtime stage loads, and the contract and agent
# come from that base.
#
# It builds as-is and tracks security updates from the base suite. Build arguments
# can be overridden from `digests.lock` when a particular build has to be reproduced
# exactly. OpenVPN is built the way OpenP2S builds it: the release OpenP2S pins,
# verified by checksum and release signature like every other OpenVPN build here,
# plus OpenP2S's two patches, verified by checksum (see `patches/README.md`).
#
# Nothing here is Microsoft's. The gateway speaks stock OpenVPN with the Entra
# access token as the password, so this builds released OpenVPN source with two
# patches and drives it from the agent. Microsoft's own Linux client is retired on
# 31 August 2026; this has no such date, and can be rebuilt and audited by anyone.

# The local shared base, never a registry reference. The host passes it explicitly
# after verifying that exactly the base it built is present, and refuses to build
# this image otherwise; see `drivers/images/base/`.
ARG TUNNELBOARD_BASE=tunnelboard/base:1

# --------------------------------------------------------------------- builder
FROM ${TUNNELBOARD_BASE} AS builder

# The release OpenP2S v0.3.0 pins, which its patches are measured against. The
# agent's multi-line base64 password needs 2.7.2 or newer.
ARG OPENVPN_VERSION=2.7.8
# The SHA-256 of that release tarball, as in OpenP2S's manifest. The shared recipe
# checks it together with the release signature, so overriding the version in
# `digests.lock` requires overriding the checksum with it.
ARG OPENVPN_SHA256=c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      build-essential ca-certificates curl gpg gpgv patch pkg-config \
      libssl-dev liblzo2-dev libcap-ng-dev \
      python3-pip python3-setuptools python3-wheel \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
# The same verified fetch as the generic OpenVPN image. Only the fetch is shared:
# the patches below go between it and this image's own build.
COPY images/base/openvpn-source/ /src/openvpn-source/
RUN sh /src/openvpn-source/openvpn-source.sh fetch \
      "${OPENVPN_VERSION}" "${OPENVPN_SHA256}" "/src/openvpn-${OPENVPN_VERSION}"

COPY images/azure/patches/ /src/patches/
# The patches must be exactly OpenP2S's, the build fails if one stops applying
# without fuzz, and then it verifies the constants landed. A silently skipped patch
# does not fail here: it fails at connect time, as a gateway reset that is
# indistinguishable from a rejected token. That is a very long way from the cause,
# so it is worth a few lines to make it impossible.
# Configured like the generic OpenVPN image. Data channel offload stays off, so a
# kernel with the `ovpn` module cannot give the tunnel a kernel device instead of
# the `/dev/net/tun` interface the kill switch and the endpoint are validated
# against. No plugins: the rendered profile loads none. The installed default
# `dns-updown` script is not used either; DNS belongs to the image's own `up` hook.
# Without plugins and offload, PAM and netlink are not build or runtime needs.
RUN set -eu; \
    cd /src/patches; \
    printf '%s  %s\n' \
      a0a934656b95c9f5d1b6ee0900a1f0e925cadf005d37064f83d639ddeb5279a4 0001-long-credentials.patch \
      8ecbbe3e2e720924b68324cf6ee0e759a19c115c4c67d27ef9d47222d2864c80 0002-experimental-azure-compat.patch \
      | sha256sum --check --strict; \
    cd "/src/openvpn-${OPENVPN_VERSION}"; \
    for patch in /src/patches/*.patch; do \
      echo "applying ${patch}"; patch -p1 --forward --fuzz=0 < "${patch}"; \
    done; \
    grep -q "#define TLS_CHANNEL_BUF_SIZE 16384" src/openvpn/common.h; \
    grep -q "#define USER_PASS_LEN 8192" src/openvpn/misc.h; \
    grep -q "experimental-azure-compat" src/openvpn/options.c; \
    ./configure --prefix=/opt/openvpn-azure --disable-lz4 \
      --disable-dco --disable-plugins --disable-dns-updown-by-default; \
    make -j"$(nproc)"; \
    make install

COPY plugins/azure /pkg/plugin
# The plugin has no third-party runtime dependency. Its wheel build therefore
# follows the same offline path as the generic OpenVPN image.
# Build isolation is off because it is the one thing here that would reach for an
# index: it installs the build requirement itself, ignoring the setuptools the
# stage already installed from the distribution. That one does the build instead.
RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /pkg/plugin

# Installed here rather than in the runtime stage, so that stage never needs pip.
# What pip writes under --root is exactly the layout a plain python3 already looks
# in, so the runtime copies the tree in as-is.
RUN python3 -m pip install --no-index --no-deps --break-system-packages \
      --root /pyroot /wheelhouse/*.whl

# --------------------------------------------------------------------- runtime
FROM ${TUNNELBOARD_BASE} AS runtime

# No troubleshooting tools here: they live in the separate diagnostics image,
# which runs beside this container in its network namespace. See
# `drivers/images/diagnostics/`.
RUN set -eu; \
    apt-get update; \
    apt-get install --yes --no-install-recommends \
      libcap-ng0 \
      liblzo2-2 \
      libssl3t64; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

COPY --from=builder /opt/openvpn-azure /opt/openvpn-azure
# Installed from the verified wheelhouse only. No index is reachable at any point,
# and pip stays behind in the builder rather than shipping inside the driver.
COPY --from=builder /pyroot /

ENV PATH="/opt/openvpn-azure/sbin:${PATH}"

# Record what this build actually produced, so a running container can be asked
# what it is without trusting the tag it was started from.
RUN set -eu; \
    { \
      echo "openvpn=$(openvpn --version | head -n 1)"; \
      echo "openvpn_patched=openp2s-long-credentials,openp2s-experimental-azure-compat"; \
      echo "plugin=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-azure'))")"; \
      cat /tunnelboard/base-metadata; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.image.role="driver" \
      app.tunnelboard.driver.kind="azure" \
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
