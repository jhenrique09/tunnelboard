#!/usr/bin/env python3
"""Build, package and verify TunnelBoard for the current native desktop target."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.desktop_packaging import build_desktop_release
from tunnelboard.errors import TunnelBoardError


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--version", required=True)
    result.add_argument("--output-dir", type=Path, required=True)
    result.add_argument("--driver-images-dir", type=Path)
    result.add_argument("--unsigned", action="store_true")
    return result


def main(arguments: list[str] | None = None) -> int:
    options = parser().parse_args(arguments)
    try:
        manifest = build_desktop_release(
            root=ROOT,
            output_directory=options.output_dir,
            version=options.version,
            driver_images_directory=options.driver_images_dir,
            unsigned=options.unsigned,
        )
    except (OSError, TunnelBoardError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"Desktop build manifest: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
