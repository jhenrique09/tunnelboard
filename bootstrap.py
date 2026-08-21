#!/usr/bin/env python3
"""Validate TunnelBoard prerequisites and explicitly install pinned local tools."""

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path

from tunnelboard.core import DEFAULT_CONFIG, ensure_local_config, load_settings
from tunnelboard.errors import TunnelBoardError
from tunnelboard.installation import install_configured_sing_box
from tunnelboard.localization import localize, message, system_locale
from tunnelboard.macos_helper import (
    install_macos_privileged_helper,
    uninstall_macos_privileged_helper,
)
from tunnelboard.prerequisites import check_prerequisites, human_report, json_report


def _text(code: str, **arguments: str | int | float | bool | None) -> str:
    return localize(message(code, **arguments), system_locale())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=_text("bootstrap.description"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help=_text("bootstrap.check_help"))
    check.add_argument("--runtime", choices=("auto", "docker", "podman"), default="auto")
    check.add_argument("--json", action="store_true", help=_text("bootstrap.json_help"))

    install = commands.add_parser("install-sing-box", help=_text("bootstrap.install_help"))
    install.add_argument("--yes", action="store_true", help=_text("bootstrap.yes_help"))
    helper = commands.add_parser(
        "install-routing-helper",
        help=_text("bootstrap.install_helper_help"),
    )
    helper.add_argument(
        "--yes", action="store_true", help=_text("bootstrap.yes_help")
    )
    remove_helper = commands.add_parser(
        "uninstall-routing-helper",
        help=_text("bootstrap.remove_helper_help"),
    )
    remove_helper.add_argument(
        "--yes", action="store_true", help=_text("bootstrap.yes_help")
    )
    return parser


def confirm(message: str) -> bool:
    if not sys.stdin.isatty():
        return False
    answer = input(_text("bootstrap.confirm", prompt=message)).strip().lower()
    return answer in {"y", "yes", "s", "sim"}


def command_check(options: argparse.Namespace) -> int:
    report = check_prerequisites(
        options.config,
        runtime_preference=options.runtime,
    )
    print(json_report(report) if options.json else human_report(report))
    return report.exit_code


def command_install(options: argparse.Namespace) -> int:
    settings = load_settings(options.config)
    if not options.yes and not confirm(
        _text("bootstrap.install_confirm", version=settings.sing_box_version)
    ):
        print(_text("bootstrap.install_cancelled"))
        return 1
    result = install_configured_sing_box(options.config)
    print(_text("bootstrap.sing_box_installed", version=settings.sing_box_version, path=str(result.binary)))
    print(_text("bootstrap.service_not_started"))
    return 0


def command_install_helper(options: argparse.Namespace) -> int:
    if platform.system() != "Darwin":
        raise TunnelBoardError("the privileged routing helper is only used on macOS")
    settings = load_settings(options.config)
    if not options.yes and not confirm(
        _text("bootstrap.helper_install_confirm")
    ):
        print(_text("bootstrap.install_cancelled"))
        return 1
    client = install_macos_privileged_helper(settings)
    print(_text("bootstrap.helper_installed", version=str(client.ping().get("helper_version", "unknown"))))
    print(_text("bootstrap.routes_not_activated"))
    return 0


def command_uninstall_helper(options: argparse.Namespace) -> int:
    if platform.system() != "Darwin":
        raise TunnelBoardError("the privileged routing helper is only used on macOS")
    settings = load_settings(options.config)
    if not options.yes and not confirm(
        _text("bootstrap.helper_remove_confirm")
    ):
        print(_text("bootstrap.removal_cancelled"))
        return 1
    uninstall_macos_privileged_helper(settings)
    print(_text("bootstrap.helper_removed"))
    print(_text("bootstrap.routes_inactive"))
    return 0


def main(arguments: list[str] | None = None) -> int:
    options = build_parser().parse_args(arguments)
    try:
        ensure_local_config(options.config)
        if options.command == "check":
            return command_check(options)
        if options.command == "install-sing-box":
            return command_install(options)
        if options.command == "install-routing-helper":
            return command_install_helper(options)
        if options.command == "uninstall-routing-helper":
            return command_uninstall_helper(options)
    except TunnelBoardError as error:
        print(_text("cli.error", detail=str(error)), file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
