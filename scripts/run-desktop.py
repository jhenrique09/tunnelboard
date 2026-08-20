#!/usr/bin/env python3
"""Run the compiled SPA in pywebview from a source checkout."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vpnhub.desktop import main


if __name__ == "__main__":
    raise SystemExit(main())
