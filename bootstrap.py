#!/usr/bin/env python3
"""Validate VPN Hub prerequisites and explicitly install pinned local tools."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from vpnhub.core import (
    DEFAULT_CONFIG,
    build_sing_box_config,
    load_settings,
    parse_sing_box_version,
)
from vpnhub.errors import VpnHubError
from vpnhub.prerequisites import check_prerequisites, human_report, json_report
from vpnhub.singbox import install_sing_box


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
    project_root = options.config.resolve().parent
    if not options.yes and not confirm(
        f"Download and install sing-box {settings.sing_box_version} into local VPN Hub storage?"
    ):
        print("Installation cancelled.")
        return 1
    with tempfile.TemporaryDirectory(prefix="vpnhub-sing-box-check-") as temporary:
        config_path = Path(temporary) / "config.json"
        config_path.write_text(
            json.dumps(build_sing_box_config(settings), indent=2) + "\n",
            encoding="utf-8",
        )

        def verify(candidate: Path) -> None:
            version = subprocess.run(
                [str(candidate), "version"],
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            detected = (
                parse_sing_box_version(version.stdout)
                if version.returncode == 0
                else None
            )
            if detected != settings.sing_box_version:
                raise VpnHubError(
                    "downloaded sing-box failed version verification: expected "
                    f"{settings.sing_box_version}, got {detected}"
                )
            check = subprocess.run(
                [str(candidate), "check", "-c", str(config_path)],
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if check.returncode != 0:
                detail = (
                    check.stderr or check.stdout or "configuration check failed"
                ).strip()
                raise VpnHubError(
                    f"downloaded sing-box rejected the generated config: {detail}"
                )

        result = install_sing_box(
            project_root,
            settings.sing_box_version,
            verifier=verify,
        )
    print(f"Installed sing-box {settings.sing_box_version} at {result.binary}")
    print("The native service was not provisioned or restarted.")
    return 0


def main(arguments: list[str] | None = None) -> int:
    options = build_parser().parse_args(arguments)
    try:
        if options.command == "check":
            return command_check(options)
        if options.command == "install-sing-box":
            return command_install(options)
    except VpnHubError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
