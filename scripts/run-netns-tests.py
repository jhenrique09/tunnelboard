#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the route-sync network-namespace scenarios where Linux is not the host.

`tests/test_route_sync_netns.py` needs a Linux kernel. On macOS this runs that same
module inside a throwaway container of the locally built `tunnelboard/base` image:

- `--rm --network none --cap-add NET_ADMIN`, every other capability dropped;
- the repository mounted read-only, and only the recordings directory writable,
  and only with `--update`;
- `--pull=never`: nothing is pulled and nothing is built.

It is not a driver container: no VPN client, no credential, no published port. The
container's seccomp profile refuses `unshare --user`, so the helper runs directly
in the container's own, already isolated, network namespace and removes the dummy
links it creates after each scenario.

When no container runtime or no base image is present it reports a skip and exits 0.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tunnelboard.drivers import base_image_reference  # noqa: E402
from tunnelboard.errors import TunnelBoardError  # noqa: E402
from tunnelboard.process import run  # noqa: E402
from tunnelboard.runtime import resolve_runtime  # noqa: E402


MOUNT_POINT = "/repo"
FIXTURES = Path("tests/fixtures/route_sync_netns")
TEST_MODULE = "tests.test_route_sync_netns"
# Every runtime call is bounded, like the application's own (tunnelboard/process.py).
PROBE_TIMEOUT = 30.0
RUN_TIMEOUT = 600.0
SOURCES = (
    "drivers/contract/src",
    "drivers/agent/src",
    "drivers/plugins/pangolin/src",
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Run the route-sync namespace scenarios in a throwaway container."
    )
    result.add_argument(
        "--runtime", default="auto", choices=("auto", "docker", "podman")
    )
    result.add_argument(
        "--update",
        action="store_true",
        help="rewrite the recordings under tests/fixtures/route_sync_netns",
    )
    return result


def _bind(source: Path, target: str, *, readonly: bool) -> list[str]:
    text = str(source)
    if any(character in text for character in ',"\n'):
        raise TunnelBoardError(
            "the repository path cannot be passed to the container runtime"
        )
    option = f"type=bind,source={text},target={target}"
    return ["--mount", option + (",readonly" if readonly else "")]


def run_command(executable: str, image: str, *, update: bool) -> list[str]:
    arguments = [
        executable,
        "run",
        "--rm",
        "--pull=never",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_ADMIN",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "--security-opt",
        "no-new-privileges",
        *_bind(ROOT, MOUNT_POINT, readonly=True),
    ]
    if update:
        arguments.extend(
            _bind(ROOT / FIXTURES, f"{MOUNT_POINT}/{FIXTURES.as_posix()}", readonly=False)
        )
    environment = {
        "TUNNELBOARD_NETNS_DIRECT": "1",
        "TUNNELBOARD_REQUIRE_NETNS_TESTS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": ":".join(f"{MOUNT_POINT}/{source}" for source in SOURCES),
    }
    if update:
        environment["TUNNELBOARD_UPDATE_NETNS_FIXTURES"] = "1"
    for name, value in environment.items():
        arguments.extend(["--env", f"{name}={value}"])
    arguments.extend(
        [
            "--workdir",
            MOUNT_POINT,
            "--entrypoint",
            "python3",
            image,
            "-m",
            "unittest",
            "-v",
            TEST_MODULE,
        ]
    )
    return arguments


def main(argv: list[str] | None = None) -> int:
    options = parser().parse_args(argv)
    try:
        runtime = resolve_runtime(options.runtime)
    except TunnelBoardError as error:
        print(f"SKIP: no usable container runtime ({error})")
        return 0
    image = base_image_reference()
    probe = run(runtime.image_inspect_command(image), timeout=PROBE_TIMEOUT)
    if probe.returncode != 0:
        print(
            f"SKIP: the local {image} image is not present; build the driver images "
            "first (this script never pulls or builds)"
        )
        return 0
    if options.update:
        (ROOT / FIXTURES).mkdir(parents=True, exist_ok=True)
    try:
        command = run_command(runtime.executable, image, update=options.update)
    except TunnelBoardError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    result = run(command, timeout=RUN_TIMEOUT)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
