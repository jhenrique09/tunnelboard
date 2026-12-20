# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Integrated entry point for the loopback-only API and compiled web UI."""

from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn

from .api import DEFAULT_STATIC_DIRECTORY, create_app
from .core import DEFAULT_CONFIG
from .errors import TunnelBoardError
from .localization import localize, message, system_locale


def _text(code: str, **arguments: str | int | float | bool | None) -> str:
    return localize(message(code, **arguments), system_locale())


def compiled_web_directory(
    directory: Path = DEFAULT_STATIC_DIRECTORY,
) -> Path:
    """Return a complete static build or fail before opening the API port."""
    selected = directory.resolve()
    if not selected.is_dir() or not (selected / "index.html").is_file():
        raise TunnelBoardError(
            f"compiled web UI not found at {selected}; run npm --prefix web run build first"
        )
    return selected


def create_server(
    config_path: Path = DEFAULT_CONFIG,
    *,
    port: int = 8844,
    static_directory: Path = DEFAULT_STATIC_DIRECTORY,
    notification_sink=None,
    status_sink=None,
    activity_sink=None,
) -> uvicorn.Server:
    if not 1 <= port <= 65535:
        raise TunnelBoardError("port must be between 1 and 65535")
    compiled = compiled_web_directory(static_directory)
    config = uvicorn.Config(
        create_app(
            config_path,
            static_directory=compiled,
            notification_sink=notification_sink,
            status_sink=status_sink,
            activity_sink=activity_sink,
            monitor_connections=True,
        ),
        host="127.0.0.1",
        port=port,
        access_log=False,
        server_header=False,
    )
    return uvicorn.Server(config)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=_text("web.description")
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--port", type=int, default=8844)
    return parser


def main() -> None:
    options = build_parser().parse_args()
    try:
        server = create_server(options.config, port=options.port)
    except TunnelBoardError as error:
        raise SystemExit(_text("cli.error", detail=str(error))) from error
    try:
        server.run()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
