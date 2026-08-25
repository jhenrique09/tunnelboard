#!/usr/bin/env bash
set -euo pipefail

python -m pip install -e ".[browser,desktop,dev,packaging]"
python -m unittest discover -s tests -v
python -m py_compile tunnelboard.py
python tunnelboard.py gen --skip-host-checks
