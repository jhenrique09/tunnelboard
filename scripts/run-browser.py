#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the compiled SPA with the loopback-only FastAPI adapter."""

from __future__ import annotations

import argparse
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.app_paths import ApplicationPaths
from tunnelboard.errors import TunnelBoardError
from tunnelboard.web import create_server
from scripts.native_resources import prepare_development_native_resources


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Run TunnelBoard in the local browser.")
    result.add_argument("--config", type=Path)
    result.add_argument("--port", type=int, default=8844)
    result.add_argument("--open-browser", action="store_true")
    return result


def main(arguments: list[str] | None = None) -> int:
    options = parser().parse_args(arguments)
    prepare_development_native_resources(ROOT)
    paths = ApplicationPaths.detect(checkout_root=ROOT, frozen=False)
    config = options.config or paths.config
    if sys.prefix == sys.base_prefix:
        raise SystemExit("Error: activate the project virtual environment first")
    if not paths.web.joinpath("index.html").is_file():
        raise SystemExit("Error: run npm --prefix web run build first")
    if not config.is_file():
        raise SystemExit(f"Error: local configuration not found: {config}")
    try:
        server = create_server(
            config,
            port=options.port,
            static_directory=paths.web,
        )
        if options.open_browser:
            threading.Timer(
                0.8,
                webbrowser.open,
                args=(f"http://127.0.0.1:{options.port}/",),
            ).start()
        server.run()
        return 0
    except KeyboardInterrupt:
        return 0
    except (OSError, TunnelBoardError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
