#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build all driver image archives for one supported desktop target."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.driver_bundles import build_driver_bundles
from tunnelboard.errors import TunnelBoardError


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--version", required=True)
    result.add_argument("--host-target", required=True)
    result.add_argument("--output-dir", type=Path, required=True)
    return result


def main(arguments: list[str] | None = None) -> int:
    options = parser().parse_args(arguments)
    try:
        manifest = build_driver_bundles(
            root=ROOT,
            output_directory=options.output_dir,
            release_version=options.version,
            host_target=options.host_target,
        )
    except (OSError, TunnelBoardError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"Driver image manifest: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
