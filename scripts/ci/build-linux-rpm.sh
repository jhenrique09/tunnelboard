#!/usr/bin/env bash
set -euo pipefail

: "${CI_VERSION:?CI_VERSION is required}"
: "${HOST_TARGET:?HOST_TARGET is required}"
: "${DRIVER_IMAGES_DIR:?DRIVER_IMAGES_DIR is required}"

python3 -m venv .venv
.venv/bin/python scripts/install-locked-build-environment.py
npm --prefix web ci
.venv/bin/python -c \
  "import os; from tunnelboard.desktop_packaging import DesktopTarget; actual = DesktopTarget.detect().name; print(actual); assert actual == os.environ['HOST_TARGET']"
(
  cd routing-service
  go test ./...
)
NO_AT_BRIDGE=1 xvfb-run --auto-servernum .venv/bin/python scripts/build-desktop.py \
  --version "$CI_VERSION" \
  --output-dir desktop-artifacts \
  --driver-images-dir "$DRIVER_IMAGES_DIR" \
  --native-package rpm \
  --unsigned
LANG=C.UTF-8 LC_ALL=C.UTF-8 .venv/bin/python scripts/check-rpm.py desktop-artifacts/*.rpm
dnf install --assumeyes ./desktop-artifacts/*.rpm
NO_AT_BRIDGE=1 xvfb-run --auto-servernum /usr/bin/tunnelboard \
  --diagnose \
  --diagnostic-output /tmp/tunnelboard-installed-diagnostic.json
dnf remove --assumeyes tunnelboard
test ! -e /usr/bin/tunnelboard
