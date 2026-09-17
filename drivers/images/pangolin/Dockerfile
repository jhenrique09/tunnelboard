# TunnelBoard tunnel driver image: Pangolin through the official CLI.
#
# Build context is `drivers/`. The CLI version and both supported release-asset
# digests are fixed here and repeated in digests.lock for explicit reproducibility.

ARG BASE_REF=debian:bookworm-slim

# --------------------------------------------------------------------- builder
FROM ${BASE_REF} AS builder

ARG TARGETARCH
ARG PANGOLIN_VERSION=0.15.1
ARG PANGOLIN_SHA256_AMD64=91b6a66af9da52152e49963af802f044c96e7b20e1e0299884ed951313aa9cb1
ARG PANGOLIN_SHA256_ARM64=a82def973202317acfc7360c1a42ee54a29912a0462818e1b78661ff5ff76f75
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      ca-certificates python3-pip python3-setuptools python3-wheel wget \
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

COPY contract /src/contract
COPY agent /src/agent
COPY plugins/pangolin /src/plugin

RUN python3 -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir /wheelhouse \
      /src/contract /src/agent /src/plugin
RUN python3 -m pip install --no-index --no-deps --break-system-packages \
      --root /pyroot /wheelhouse/*.whl

# --------------------------------------------------------------------- runtime
FROM ${BASE_REF} AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PANGOLIN_CLI_DISABLE_UPDATE_CHECK=true

# A minimal Ubuntu or Debian rootfs does not include `ip`; iproute2 is explicit
# because the official CLI creates and configures the WireGuard interface itself.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      bash ca-certificates curl dnsutils iproute2 iputils-ping netcat-openbsd \
      nftables python3 tini traceroute tzdata wget \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

COPY --from=builder /usr/local/bin/pangolin /usr/local/bin/pangolin
COPY --from=builder /pyroot /

RUN mkdir -p /tunnelboard/config /run/tunnelboard \
 && chmod 0700 /run/tunnelboard

RUN set -eu; \
    { \
      echo "pangolin=$(pangolin version)"; \
      echo "architecture=$(dpkg --print-architecture)"; \
      echo "python=$(python3 --version)"; \
      echo "agent=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-agent'))")"; \
      echo "contract=$(python3 -c "import importlib.metadata as m; print(m.version('tunnelboard-tunnel-contract'))")"; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.driver.kind="pangolin" \
      app.tunnelboard.driver.contract="1" \
      app.tunnelboard.driver.publishable="false"

ENTRYPOINT ["/usr/bin/tini", "--", "tunnelboard-driver"]
CMD ["serve", "--config", "/tunnelboard/config/driver.json"]

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
  CMD ["tunnelboard-driver", "health"]
