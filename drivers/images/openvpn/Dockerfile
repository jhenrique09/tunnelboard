# TunnelBoard tunnel driver image: OpenVPN 2, the client that runs headless.
#
# Build context is `drivers/`, so this plugin is reachable without a package index.
# Both stages build FROM the local shared base, so OpenVPN is compiled against
# exactly the libraries the runtime stage loads, and the contract and agent come
# from that base.
#
# OpenVPN is built from the latest upstream release rather than installed from the
# distribution, whose package trails upstream by several releases. The recipe is
# shared with the other image that compiles OpenVPN (`../base/openvpn-source/`);
# this image takes none of the Azure patches. The cost is that a security fix needs
# a version bump here instead of a plain rebuild. The distribution packages for the
# libraries it links still follow the base suite, so a rebuild picks up their fixes.
#
# There is no D-Bus here, and that is the point. The OpenVPN 3 Linux client this
# replaced is a desktop client whose backend services need a system bus, an
# activatable hostname service and a setuid launch helper; a container that grants
# those is no longer running with least privilege. This image needs NET_ADMIN and
# `/dev/net/tun`, and nothing else.

# The local shared base, never a registry reference. The host passes it explicitly
# after verifying that exactly the base it built is present, and refuses to build
# this image otherwise; see `drivers/images/base/`.
ARG TUNNELBOARD_BASE=tunnelboard/base:1

# --------------------------------------------------------------------- builder
# Built on the shared base, so the plugin is packaged by the same interpreter that
# runs it. The contract and the agent are already installed there.
FROM ${TUNNELBOARD_BASE} AS builder

# The latest upstream release and the SHA-256 of its tarball. Both are checked
# together with the release signature, so overriding the version in `digests.lock`
# requires overriding the checksum with it.
ARG OPENVPN_VERSION=2.7.10
ARG OPENVPN_SHA256=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      build-essential ca-certificates curl gpg gpgv pkg-config \
      libssl-dev liblzo2-dev liblz4-dev libcap-ng-dev \
      python3-pip python3-setuptools python3-wheel \
 && rm -rf /var/lib/apt/lists/*

COPY images/base/openvpn-source/ /src/openvpn-source/
RUN sh /src/openvpn-source/openvpn-source.sh fetch \
      "${OPENVPN_VERSION}" "${OPENVPN_SHA256}" /src/openvpn

# LZO and LZ4 stay: OpenVPN 2.7 never compresses on send, but it can only
# decompress what a gateway still sends if it was built with both, and the 2.6
# package this replaced had both.
# Data channel offload stays off. With it, a kernel that has the `ovpn` module would
# give the tunnel a kernel device instead of the `/dev/net/tun` interface the kill
# switch and the endpoint are validated against.
# No plugins and no PAM: the profile filter drops `plugin`, so nothing could load
# them. The installed default `dns-updown` script is not used either; DNS belongs to
# the image's own `up` hook.
RUN sh /src/openvpn-source/openvpn-source.sh build /src/openvpn /opt/openvpn \
      --disable-dco \
      --disable-plugins \
      --disable-plugin-auth-pam \
      --disable-plugin-down-root \
      --disable-dns-updown-by-default

# The plugin has no third-party dependency, so the wheel build never contacts an
# index. That is the whole reason the contract package is allowed no dependency
# of its own.
COPY plugins/openvpn /src/plugin

# Build isolation is off because it is the one thing here that would reach for an
# index: it installs the build requirement itself, ignoring the setuptools the
# stage already installed from the distribution. That one does the build instead.
RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /src/plugin

# Installed here rather than in the runtime stage, so that stage never needs pip.
# What pip writes under --root is exactly the layout a plain python3 already looks
# in, so the runtime copies the tree in as-is.
RUN python3 -m pip install --no-index --no-deps --break-system-packages \
      --root /pyroot /wheelhouse/*.whl

# --------------------------------------------------------------------- runtime
FROM ${TUNNELBOARD_BASE} AS runtime

# Only the libraries the client links. No troubleshooting tools here: they live in
# the separate diagnostics image, which runs beside this container in its network
# namespace. See `drivers/images/diagnostics/`.
RUN set -eu; \
    apt-get update; \
    apt-get install --yes --no-install-recommends \
      libcap-ng0 \
      liblz4-1 \
      liblzo2-2 \
      libssl3t64; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

# Only the executable. The default `dns-updown` script, the documentation and the
# development headers stay behind in the builder.
COPY --from=builder /opt/openvpn/sbin/openvpn /usr/sbin/openvpn
# Installed from the verified wheelhouse only. No index is reachable at any point,
# and pip stays behind in the builder rather than shipping inside the driver.
COPY --from=builder /pyroot /

# Record what this build actually produced, so a running container can be asked
# what it is without trusting the tag it was started from.
RUN set -eu; \
    { \
      echo "openvpn=$(openvpn --version | head -n 1)"; \
      echo "plugin=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-openvpn'))")"; \
      cat /tunnelboard/base-metadata; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.image.role="driver" \
      app.tunnelboard.driver.kind="openvpn" \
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
