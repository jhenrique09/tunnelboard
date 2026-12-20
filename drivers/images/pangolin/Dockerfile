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
ARG PANGOLIN_VERSION=0.24.3
ARG PANGOLIN_SHA256_AMD64=7b048b3fb0d39a9b942ab5529a872820680a98c31374371c88972e0248b7f383
ARG PANGOLIN_SHA256_ARM64=1a84d14e9d55c28f00e7338ba856affe7e79a5fb3766875ce60287b04d379c6e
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

ENV PANGOLIN_CLI_DISABLE_UPDATE_CHECK=true \
    PANGOLIN_CLI_DISABLE_COMPANION_MODE=true

# The official CLI opens /dev/net/tun and configures the WireGuard interface's
# addresses and routes over netlink; it does not run `ip`, which is present only
# because the shared base carries iproute2. Nothing else is installed: the CLI is a
# static binary, and troubleshooting tools live in the separate diagnostics image
# (`drivers/images/diagnostics/`).

COPY --from=builder /usr/local/bin/pangolin /usr/local/bin/pangolin
COPY --from=builder /pyroot /

# The CLI prints a one-time notice before the version and records it under $HOME,
# so the version is read with a throwaway home and only its last line is kept.
RUN set -eu; \
    pangolin_version="$(HOME=/tmp/pangolin-version pangolin version | tail -n 1)"; \
    rm -rf /tmp/pangolin-version; \
    { \
      echo "pangolin=${pangolin_version}"; \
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
