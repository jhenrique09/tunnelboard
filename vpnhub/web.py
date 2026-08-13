"""Development entry point for the loopback-only VPN Hub server."""

from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn

from .api import create_app
from .core import DEFAULT_CONFIG


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the local VPN Hub web API.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--port", type=int, default=8844)
    return parser


def main() -> None:
    options = build_parser().parse_args()
    if not 1 <= options.port <= 65535:
        raise SystemExit("port must be between 1 and 65535")
    uvicorn.run(
        create_app(options.config),
        host="127.0.0.1",
        port=options.port,
        access_log=False,
        server_header=False,
    )


if __name__ == "__main__":
    main()
