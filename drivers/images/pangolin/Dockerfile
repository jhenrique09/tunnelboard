# TunnelBoard tunnel driver image: Pangolin through the official CLI.
#
# Build context is `drivers/`. The CLI version and both supported release-asset
# digests are fixed here and repeated in digests.lock for explicit reproducibility.
# Both stages build FROM the local shared base, which carries the distribution, the
# interpreter, the kill-switch tooling, the contract and the agent. The CLI is a
# statically linked Go binary, so it places no requirement on the base's C library.

# The local shared base, never a registry reference. The host passes it explicitly
# after verifying that exactly the base it built is present, and refuses to build
# this image otherwise; see `drivers/images/base/`.
ARG TUNNELBOARD_BASE=tunnelboard/base:1

# --------------------------------------------------------------------- builder
FROM ${TUNNELBOARD_BASE} AS builder

ARG TARGETARCH
ARG PANGOLIN_VERSION=0.15.1
ARG PANGOLIN_SHA256_AMD64=91b6a66af9da52152e49963af802f044c96e7b20e1e0299884ed951313aa9cb1
ARG PANGOLIN_SHA256_ARM64=a82def973202317acfc7360c1a42ee54a29912a0462818e1b78661ff5ff76f75
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      python3-pip python3-setuptools python3-wheel wget \
 && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) asset_arch=linux_amd64; digest="${PANGOLIN_SHA256_AMD64}" ;; \
      arm64) asset_arch=linux_arm64; digest="${PANGOLIN_SHA256_ARM64}" ;; \
      *) echo "unsupported Pangolin architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    wget --quiet --output-document=/usr/local/bin/pangolin \
      "https://github.com/fosrl/cli/releases/download/${PANGOLIN_VERSION}/pangolin-cli_${asset_arch}"; \
    echo "${digest}  /usr/local/bin/pangolin" | sha256sum --check -; \
    chmod 0755 /usr/local/bin/pangolin

COPY plugins/pangolin /src/plugin

RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /src/plugin
RUN python3 -m pip install --no-index --no-deps --break-system-packages \
      --root /pyroot /wheelhouse/*.whl

# --------------------------------------------------------------------- runtime
FROM ${TUNNELBOARD_BASE} AS runtime

ENV PANGOLIN_CLI_DISABLE_UPDATE_CHECK=true

# The official CLI creates and configures the WireGuard interface itself with `ip`;
# a minimal Ubuntu rootfs does not include it, so the shared base installs iproute2.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      bash curl dnsutils iputils-ping netcat-openbsd traceroute wget \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

COPY --from=builder /usr/local/bin/pangolin /usr/local/bin/pangolin
COPY --from=builder /pyroot /

RUN set -eu; \
    { \
      echo "pangolin=$(pangolin version)"; \
      echo "plugin=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-pangolin'))")"; \
      cat /tunnelboard/base-metadata; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.image.role="driver" \
      app.tunnelboard.driver.kind="pangolin" \
      app.tunnelboard.driver.contract="1" \
      app.tunnelboard.driver.publishable="false"

ENTRYPOINT ["/usr/bin/tini", "--", "tunnelboard-driver"]
CMD ["serve", "--config", "/tunnelboard/config/driver.json"]

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
  CMD ["tunnelboard-driver", "health"]
