# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Select native GitHub CI jobs without building or starting any runtime."""

import json
import os


TARGETS = (
    ("linux-x86_64", "ubuntu-22.04", "x64", "x64"),
    ("linux-arm64", "ubuntu-24.04-arm", "arm64", "arm64"),
    ("windows-x86_64", "windows-2025", "x64", "x64"),
    ("windows-arm64", "windows-11-arm", "arm64", "x64"),
    ("macos-arm64", "macos-26", "arm64", "arm64"),
    ("macos-x86_64", "macos-26-intel", "x64", "x64"),
)


def build_matrices(event, platform="all"):
    if event not in {"push", "pull_request", "workflow_dispatch"}:
        raise ValueError("Unsupported CI event")
    if platform not in {"all", *(target[0] for target in TARGETS)}:
        raise ValueError("Unsupported desktop platform")

    desktop = []
    if event == "workflow_dispatch":
        for target, runner, python_architecture, node_architecture in TARGETS:
            if platform not in {"all", target}:
                continue
            desktop.append({
                "host_target": target,
                "runner": runner,
                "python_architecture": python_architecture,
                "node_architecture": node_architecture,
                "image_artifact": "driver-images-" + (
                    "arm64" if target.endswith("-arm64") else "amd64"
                ),
            })

    artifacts = {entry["image_artifact"] for entry in desktop}
    if event == "push":
        artifacts = {"driver-images-amd64"}
    drivers = []
    for target, runner, architecture, _ in TARGETS[:2]:
        artifact = "driver-images-" + ("arm64" if architecture == "arm64" else "amd64")
        if artifact in artifacts:
            drivers.append({
                "host_target": target,
                "runner": runner,
                "python_architecture": architecture,
                "artifact": artifact,
            })

    rpm = [entry for entry in desktop if entry["host_target"].startswith("linux-")]
    return {
        "drivers": {"include": drivers},
        "desktop": {"include": desktop},
        "rpm": {"include": rpm},
        "has_rpm": bool(rpm),
    }


def main():
    matrices = build_matrices(
        os.environ["GITHUB_EVENT_NAME"], os.environ.get("CI_PLATFORM") or "all"
    )
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for name, value in matrices.items():
            output.write(f"{name}={json.dumps(value, separators=(',', ':'))}\n")


if __name__ == "__main__":
    main()
