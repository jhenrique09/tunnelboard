#!/usr/bin/env bash
set -euo pipefail

# Linux CI must run the route-sync network-namespace scenarios, never skip them.
export TUNNELBOARD_REQUIRE_NETNS_TESTS=1

python -m pip install -e ".[browser,desktop,dev,packaging]"
python -m unittest discover -s tests -v
python -m py_compile tunnelboard.py
python tunnelboard.py gen --skip-host-checks
