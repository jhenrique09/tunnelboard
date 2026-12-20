# TunnelBoard diagnostics image: network tools that run beside a tunnel, never in it.
#
# Build context is `drivers/`. The image builds FROM the local shared base, exactly
# like a driver image, and adds the operator's troubleshooting tools and nothing
# else: no VPN client, no plugin, no entry point. The host runs it as a short-lived
# container that joins one connected driver container's network namespace, with
# every capability dropped except NET_RAW, a read-only root, and no access to the
# driver's control socket, configuration, credentials or state. A driver image
# therefore no longer needs to carry these tools or NET_RAW at all.
#
# Because it shares the driver's network namespace, everything it sends leaves
# through the driver's kill switch: with the tunnel down it reaches nothing.

# The local shared base, never a registry reference. The host passes it explicitly
# after verifying that exactly the base it built is present, and refuses to build
# this image otherwise; see `drivers/images/base/`.
ARG TUNNELBOARD_BASE=tunnelboard/base:1

FROM ${TUNNELBOARD_BASE}

# What the connection diagnostics and the interactive terminal use. `bash` is
# already part of the base distribution and is listed so the terminal's shell is
# a stated requirement rather than an accident of the rootfs.
#   curl            HTTP and TLS checks from the diagnostics dialog
#   dnsutils        dig and nslookup for resolver checks
#   iputils-ping    ping (ICMP, the reason for NET_RAW)
#   netcat-openbsd  plain TCP reachability checks
#   traceroute      path checks from the diagnostics dialog
#   wget            a second HTTP client operators commonly reach for
RUN apt-get update \
 && apt-get install --yes --no-install-recommends \
      bash curl dnsutils iputils-ping netcat-openbsd traceroute wget \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb

RUN set -eu; \
    { \
      echo "curl=$(curl --version | head -n 1)"; \
      echo "dig=$(dig -v 2>&1 | head -n 1)"; \
      echo "traceroute=$(traceroute --version 2>&1 | head -n 1)"; \
      cat /tunnelboard/base-metadata; \
    } > /tunnelboard/build-metadata

LABEL app.tunnelboard.image.role="diagnostics" \
      app.tunnelboard.driver.contract="1" \
      app.tunnelboard.driver.publishable="false"

# No entry point: the host always names the tool it runs.
CMD ["/bin/bash", "-l"]
