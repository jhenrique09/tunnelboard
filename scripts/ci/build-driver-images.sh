#!/usr/bin/env bash
set -euo pipefail

: "${CI_VERSION:?CI_VERSION is required}"
: "${HOST_TARGET:?HOST_TARGET is required}"
: "${DRIVER_IMAGES_DIR:?DRIVER_IMAGES_DIR is required}"

python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -c \
  "import os; from tunnelboard.desktop_packaging import DesktopTarget; actual = DesktopTarget.detect().name; print(actual); assert actual == os.environ['HOST_TARGET']"

attempt=0
until docker info >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "Docker did not become ready" >&2
    exit 1
  fi
  sleep 1
done

.venv/bin/python scripts/build-driver-bundles.py \
  --version "$CI_VERSION" \
  --host-target "$HOST_TARGET" \
  --output-dir "$DRIVER_IMAGES_DIR"
