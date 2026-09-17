# TunnelBoard tunnel driver image: Fortinet SSL VPN through openfortivpn.
#
# Build context is `drivers/`. It builds as-is; every version below can be
# overridden from `digests.lock` when a build has to be reproduced exactly.
#
# openfortivpn is built from a pinned tag rather than installed from a distribution,
# because `--saml-login` landed in 1.22 and the versions the distributions ship are
# older: Ubuntu 22.04 has 1.17.1 with no SAML at all, and 24.04 has 1.21.0 with only
# `--cookie-on-stdin`. This was measured, not assumed; it comes from a retired
# `openfortivpn` spike.

ARG BASE_REF=debian:bookworm-slim

# --------------------------------------------------------------------- builder
FROM ${BASE_REF} AS builder

ARG OPENFORTIVPN_VERSION=1.23.1
# Optional. GitHub's auto-generated tag archives are not guaranteed byte-stable
# across git versions, so a recorded checksum here can start failing through no
# fault of the source. Supply one when a build must be reproduced exactly.
ARG OPENFORTIVPN_SHA256=
ENV DEBIAN_FRONTEND=noninteractive

# build-essential rather than a bare gcc: the upstream configure step cannot link
# without it and fails with "C compiler cannot create executables".
RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      autoconf automake build-essential ca-certificates curl libssl-dev patch \
      pkg-config python3-pip python3-setuptools python3-venv python3-wheel \
 && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    curl --fail --silent --show-error --location \
      "https://github.com/adrienverge/openfortivpn/archive/refs/tags/v${OPENFORTIVPN_VERSION}.tar.gz" \
      -o /tmp/openfortivpn.tar.gz; \
    if [ -n "${OPENFORTIVPN_SHA256}" ]; then \
      echo "${OPENFORTIVPN_SHA256}  /tmp/openfortivpn.tar.gz" | sha256sum --check -; \
    fi; \
    mkdir /tmp/openfortivpn; \
    tar --extract --file /tmp/openfortivpn.tar.gz --directory /tmp/openfortivpn --strip-components=1

WORKDIR /tmp/openfortivpn
COPY images/fortinet/patches/ /tmp/patches/
# Keep the browser sign-in window aligned with the challenge shown by the host.
# Fail the build if an upstream change prevents the patch from landing cleanly.
RUN set -eu; \
    for patch_file in /tmp/patches/*.patch; do \
      echo "applying ${patch_file}"; patch -p1 --forward < "${patch_file}"; \
    done; \
    grep -q "int max_tries = 18;" src/http_server.c; \
    grep -q 'cert_whitelist == NULL' src/tunnel.c; \
    grep -q 'tunnelboard_certificate_%s' src/tunnel.c; \
    grep -q 'replace_trusted_cert' src/config.c; \
    ./autogen.sh \
 && ./configure --prefix=/usr --sysconfdir=/etc \
 && make -j"$(nproc)" \
 && make install DESTDIR=/staging

COPY contract /src/contract
COPY agent /src/agent
COPY plugins/fortinet /src/plugin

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

# The password flow depends on this console script. Catch an incomplete plugin
# wheel while building the image rather than at the first gateway sign-in.
RUN test -x /pyroot/usr/local/bin/tunnelboard-fortinet-pinentry

# --------------------------------------------------------------------- runtime
FROM ${BASE_REF} AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# iptables is not decoration. The FortiClient spike found its kill-switch binary
# panicking on a nil iptables handle in an image built without it; nftables here
# provides the same kernel path for our own policy through the nft frontend.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      dnsutils \
      iproute2 \
      iputils-ping \
      netcat-openbsd \
      nftables \
      openssl \
      ppp \
      python3 \
      tini \
      traceroute \
      tzdata \
      wget \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

COPY --from=builder /staging/usr/bin/openfortivpn /usr/bin/openfortivpn
# Installed from the verified wheelhouse only. No index is reachable at any point,
# and pip stays behind in the builder rather than shipping inside the driver.
COPY --from=builder /pyroot /

RUN mkdir -p /tunnelboard/config /run/tunnelboard \
 && chmod 700 /run/tunnelboard

RUN set -eu; \
    { \
      echo "openfortivpn=$(openfortivpn --version)"; \
      echo "pppd=$(pppd --version 2>&1 | head -n 1)"; \
      echo "architecture=$(dpkg --print-architecture)"; \
      echo "python=$(python3 --version)"; \
      echo "agent=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-agent'))")"; \
      echo "contract=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-contract'))")"; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.driver.kind="fortinet" \
      app.tunnelboard.driver.contract="1" \
      app.tunnelboard.driver.publishable="false"

ENTRYPOINT ["/usr/bin/tini", "--", "tunnelboard-driver"]
CMD ["serve", "--config", "/tunnelboard/config/driver.json"]

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
  CMD ["tunnelboard-driver", "health"]
