# TunnelBoard tunnel driver image: OpenVPN 2, the client that runs headless.
#
# Build context is `drivers/`, so this plugin is reachable without a package index.
# The runtime stage builds FROM the local shared base, which already carries the
# distribution, the interpreter, the kill-switch tooling, the contract and the agent.
#
# It builds as-is, tracking the base's distribution suite. Every version below can be
# overridden from `digests.lock` when a particular build has to be reproduced
# exactly, but that is opt-in: this image is built on the machine that runs it, so
# following upstream means a rebuild picks up security fixes instead of freezing a
# base that no longer has them.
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

ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      python3-pip python3-setuptools python3-wheel \
 && rm -rf /var/lib/apt/lists/*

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

# Optional. Empty means "whatever the pinned suite currently offers", which is the
# right default for an image rebuilt on demand; set it in digests.lock only when a
# build has to be reproduced exactly.
ARG OPENVPN_VERSION=
# The distribution's own package, verified by apt against the suite signature. No
# third-party repository and no key to fetch: OpenVPN 2 is in main, and a rebuild
# picks up the security updates published for it.
# No troubleshooting tools here: they live in the separate diagnostics image,
# which runs beside this container in its network namespace. See
# `drivers/images/diagnostics/`.
RUN set -eu; \
    apt-get update; \
    apt-get install --yes --no-install-recommends \
      "openvpn${OPENVPN_VERSION:+=${OPENVPN_VERSION}}"; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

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
