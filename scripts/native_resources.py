# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Prepare verified native routing resources for source-checkout launchers."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.desktop_packaging import (
    DesktopTarget,
    prepare_native_routing_resources,
    write_json,
)
from tunnelboard.driver_bundles import source_commit
from tunnelboard.errors import TunnelBoardError
from tunnelboard.routing_service import verify_resources


def routing_service_source_sha256(root: Path) -> str:
    source = root / "routing-service"
    if not source.is_dir() or source.is_symlink():
        raise TunnelBoardError("routing-service source directory is missing or unsafe")
    digest = hashlib.sha256()
    files = [
        path
        for path in source.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and "__pycache__" not in path.parts
    ]
    for path in sorted(files):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    return digest.hexdigest()


def configured_sing_box_version(root: Path) -> str:
    try:
        document = json.loads((root / "clients.example.json").read_text(encoding="utf-8"))
        version = document["sing_box"]["version"]
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise TunnelBoardError(
            "clients.example.json does not declare the development sing-box version"
        ) from error
    if not isinstance(version, str) or not version:
        raise TunnelBoardError("the development sing-box version is invalid")
    return version


def prepare_development_native_resources(root: Path) -> bool:
    """Build a stale checkout payload and return whether files were replaced."""
    checkout = root.resolve()
    commit = source_commit(checkout)
    source_digest = routing_service_source_sha256(checkout)
    sing_box_version = configured_sing_box_version(checkout)
    paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, checkout, checkout)
    try:
        catalogue = verify_resources(paths)
    except TunnelBoardError:
        catalogue = {}
    if (
        catalogue.get("source_commit") == commit
        and catalogue.get("development_source_sha256") == source_digest
        and isinstance(catalogue.get("sing_box"), dict)
        and catalogue["sing_box"].get("version") == sing_box_version
    ):
        return False

    native_root = checkout / "native"
    native_root.mkdir(mode=0o700, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".routing-service-", dir=native_root))
    payload = staging / "payload"
    target = paths.routing_service.parent
    backup = staging / "previous"
    replaced = False
    try:
        document = prepare_native_routing_resources(
            root=checkout,
            output_directory=payload,
            target=DesktopTarget.detect(),
            commit=commit,
            sing_box_version=sing_box_version,
        )
        document["development_source_sha256"] = source_digest
        write_json(payload / "routing-service.manifest.json", document)
        staged_paths = ApplicationPaths(
            RuntimeEnvironment.CHECKOUT,
            staging,
            checkout,
        )
        staged_native = staged_paths.routing_service.parent
        staged_native.parent.mkdir(parents=True, exist_ok=True)
        os.replace(payload, staged_native)
        verify_resources(staged_paths)

        if target.exists():
            if target.is_symlink() or not target.is_dir():
                raise TunnelBoardError(
                    "development routing-service target is not a safe directory"
                )
            os.replace(target, backup)
            replaced = True
        try:
            os.replace(staged_native, target)
        except Exception:
            if replaced:
                os.replace(backup, target)
            raise
        if replaced:
            shutil.rmtree(backup)
        return True
    finally:
        shutil.rmtree(staging, ignore_errors=True)
