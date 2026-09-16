#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Verify a packaged TunnelBoard desktop artifact and its optional build manifest."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.desktop_packaging import DesktopTarget, verify_artifact
from tunnelboard.errors import TunnelBoardError


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--build-manifest", type=Path)
    options = parser.parse_args(arguments)
    try:
        expected = None
        target = DesktopTarget.detect()
        if options.build_manifest is not None:
            document = json.loads(options.build_manifest.read_text(encoding="utf-8"))
            if document.get("target") != target.name:
                raise TunnelBoardError("build manifest target does not match this host")
            expected = document.get("artifact_sha256")
            if not isinstance(expected, str):
                raise TunnelBoardError("build manifest artifact SHA-256 is invalid")
        result = verify_artifact(options.artifact, target, expected_sha256=expected)
    except (OSError, json.JSONDecodeError, TunnelBoardError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
