#!/usr/bin/env python3
"""Validate VPN Hub prerequisites and explicitly install pinned local tools."""

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path

from vpnhub.core import DEFAULT_CONFIG, ensure_local_config, load_settings
from vpnhub.errors import VpnHubError
from vpnhub.installation import install_configured_sing_box
from vpnhub.macos_helper import (
    install_macos_privileged_helper,
    uninstall_macos_privileged_helper,
)
from vpnhub.prerequisites import check_prerequisites, human_report, json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate and prepare VPN Hub prerequisites.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help="inspect local prerequisites")
    check.add_argument("--runtime", choices=("auto", "docker", "podman"), default="auto")
    check.add_argument("--deep", action="store_true", help="run an ephemeral capability probe")
    check.add_argument("--yes", action="store_true", help="approve the ephemeral deep probe")
    check.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    install = commands.add_parser("install-sing-box", help="install the pinned local sing-box binary")
    install.add_argument("--yes", action="store_true", help="skip the interactive confirmation")
    helper = commands.add_parser(
        "install-routing-helper",
        help="install the restricted privileged macOS routing helper",
    )
    helper.add_argument(
        "--yes", action="store_true", help="skip the interactive confirmation"
    )
    remove_helper = commands.add_parser(
        "uninstall-routing-helper",
        help="remove the privileged macOS routing helper and its resolver files",
    )
    remove_helper.add_argument(
        "--yes", action="store_true", help="skip the interactive confirmation"
    )
    return parser


def confirm(message: str) -> bool:
    if not sys.stdin.isatty():
        return False
    answer = input(f"{message} [y/N] ").strip().lower()
    return answer in {"y", "yes"}


def command_check(options: argparse.Namespace) -> int:
    allow_deep = options.yes
    if options.deep and not options.json and not options.yes:
        allow_deep = confirm(
            "Run a temporary Alpine container with NET_ADMIN and /dev/net/tun?"
        )
    report = check_prerequisites(
        options.config,
        runtime_preference=options.runtime,
        deep=options.deep,
        allow_deep_mutation=allow_deep,
    )
    print(json_report(report) if options.json else human_report(report))
    return report.exit_code


def command_install(options: argparse.Namespace) -> int:
    settings = load_settings(options.config)
    if not options.yes and not confirm(
        f"Download and install sing-box {settings.sing_box_version} into local VPN Hub storage?"
    ):
        print("Installation cancelled.")
        return 1
    result = install_configured_sing_box(options.config)
    print(f"Installed sing-box {settings.sing_box_version} at {result.binary}")
    print(
        "The native service was not started. On macOS, install the restricted "
        "routing helper before activating TUN routes."
    )
    return 0


def command_install_helper(options: argparse.Namespace) -> int:
    if platform.system() != "Darwin":
        raise VpnHubError("the privileged routing helper is only used on macOS")
    settings = load_settings(options.config)
    if not options.yes and not confirm(
        "Install the restricted VPN Hub helper with administrator approval? "
        "The web API will remain unprivileged"
    ):
        print("Installation cancelled.")
        return 1
    client = install_macos_privileged_helper(settings)
    print(
        "Installed privileged routing helper "
        f"{client.ping().get('helper_version', 'unknown')}."
    )
    print("The helper is installed, but routes were not activated.")
    return 0


def command_uninstall_helper(options: argparse.Namespace) -> int:
    if platform.system() != "Darwin":
        raise VpnHubError("the privileged routing helper is only used on macOS")
    settings = load_settings(options.config)
    if not options.yes and not confirm(
        "Stop routing and remove the VPN Hub helper, its sing-box copy, logs, and "
        "/etc/resolver entries with administrator approval?"
    ):
        print("Removal cancelled.")
        return 1
    uninstall_macos_privileged_helper(settings)
    print("Removed the privileged routing helper.")
    print("Routes are no longer active. Reinstall the helper to activate them again.")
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
    except VpnHubError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
