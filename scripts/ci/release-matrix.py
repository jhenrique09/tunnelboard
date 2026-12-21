# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Select the native release jobs for one platform set without building anything."""

import json
import os
import runpy
from pathlib import Path


TARGETS = runpy.run_path(str(Path(__file__).with_name("desktop-matrix.py")))["TARGETS"]
PLATFORM_SETS = {
    "all": tuple(target[0] for target in TARGETS),
    "macos": ("macos-arm64", "macos-x86_64"),
}
# Driver images are built on native Linux runners, one per CPU architecture.
DRIVER_BUILDERS = {
    "amd64": ("linux-x86_64", "ubuntu-22.04", "x64"),
    "arm64": ("linux-arm64", "ubuntu-24.04-arm", "arm64"),
}


def driver_architecture(target):
    return "arm64" if target.endswith("-arm64") else "amd64"


def build_release_matrices(event, platforms):
    if event != "workflow_dispatch":
        # Only a manual dispatch may narrow a release; any other trigger, such as
        # a tag push, always releases every platform.
        if platforms not in ("", "all"):
            raise ValueError("Only a manual release may select a platform subset")
        platforms = "all"
    if platforms not in PLATFORM_SETS:
        raise ValueError("Unsupported release platform set")

    selected = PLATFORM_SETS[platforms]
    packages = []
    for target, runner, python_architecture, node_architecture in TARGETS:
        if target not in selected:
            continue
        packages.append({
            "runner": runner,
            "image_artifact": "release-driver-images-" + driver_architecture(target),
            "host_target": target,
            "python_architecture": python_architecture,
            "node_architecture": node_architecture,
        })

    needed = {driver_architecture(entry["host_target"]) for entry in packages}
    drivers = []
    for architecture, (target, runner, python_architecture) in DRIVER_BUILDERS.items():
        if architecture in needed:
            drivers.append({
                "runner": runner,
                "host_target": target,
                "artifact": "release-driver-images-" + architecture,
                "python_architecture": python_architecture,
            })

    has_rpm = any(target.startswith("linux-") for target in selected)
    return {
        "platforms": platforms,
        "targets": " ".join(selected),
        "drivers": {"include": drivers},
        "packages": {"include": packages},
        "has_rpm": has_rpm,
    }


def main():
    matrices = build_release_matrices(
        os.environ["GITHUB_EVENT_NAME"], os.environ.get("RELEASE_PLATFORMS", "")
    )
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for name, value in matrices.items():
            if not isinstance(value, str):
                value = json.dumps(value, separators=(",", ":"))
            output.write(f"{name}={value}\n")


if __name__ == "__main__":
    main()
