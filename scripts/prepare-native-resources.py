#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Prepare verified native routing resources for a source checkout."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.native_resources import prepare_development_native_resources
from tunnelboard.errors import TunnelBoardError


def main() -> int:
    try:
        changed = prepare_development_native_resources(ROOT)
    except TunnelBoardError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    if changed:
        print("Prepared verified native routing resources for this checkout.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
