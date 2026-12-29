#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build, package and verify TunnelBoard for the current native desktop target."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.desktop_packaging import build_desktop_release
from tunnelboard.errors import TunnelBoardError


def frontend_version(package_path: Path = ROOT / "web/package.json") -> str:
    """Return the default artifact version declared by the frontend package."""
    try:
        document = json.loads(package_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise TunnelBoardError(
            f"could not read the frontend version from {package_path}: {error}"
        ) from error
    version = document.get("version") if isinstance(document, dict) else None
    if not isinstance(version, str) or not version.strip():
        raise TunnelBoardError(
            f"frontend package version is missing or invalid in {package_path}"
        )
    return version.strip()


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument(
        "--version",
        help="artifact version (defaults to web/package.json)",
    )
    result.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "out",
        help="artifact directory (default: %(default)s)",
    )
    result.add_argument("--driver-images-dir", type=Path)
    result.add_argument("--unsigned", action="store_true")
    result.add_argument(
        "--native-package",
        action="append",
        choices=("deb", "rpm", "msi", "setup"),
        default=[],
        help=(
            "additional native package format (repeatable); with setup, the msi is "
            "only its payload and is not written to the output directory"
        ),
    )
    result.add_argument(
        "--webview2-bootstrapper",
        type=Path,
        help="official Microsoft WebView2 Evergreen bootstrapper for Windows setup",
    )
    result.add_argument(
        "--setup-payload-dir",
        type=Path,
        help="directory that keeps the MSI built for Windows setup, for testing",
    )
    return result


def main(arguments: list[str] | None = None) -> int:
    options = parser().parse_args(arguments)
    try:
        version = options.version or frontend_version()
        manifest = build_desktop_release(
            root=ROOT,
            output_directory=options.output_dir,
            version=version,
            driver_images_directory=options.driver_images_dir,
            unsigned=options.unsigned,
            native_package_formats=options.native_package,
            webview2_bootstrapper=options.webview2_bootstrapper,
            setup_payload_directory=options.setup_payload_dir,
            replace_existing=options.unsigned and options.driver_images_dir is None,
        )
    except (OSError, TunnelBoardError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"Desktop build manifest: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
