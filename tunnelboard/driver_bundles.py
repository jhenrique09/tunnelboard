# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build the deterministic, locally transferred driver image release archive.

Every image a release needs is written into one multi-image archive. The images
share the base layers, and an archive stores each layer once, so the release
carries the distribution, the interpreter and the agent a single time instead of
once per driver.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Sequence

from .drivers import (
    BASE_IMAGE,
    DIAGNOSTICS_IMAGE,
    DRIVERS,
    DRIVERS_BY_KIND,
    LocalImage,
    build_base_image,
    build_local_image,
    local_image_reference,
)
from .embedded_images import (
    CATALOGUE_SCHEMA_VERSION,
    TARGET_IMAGE_PLATFORMS,
    archive_name_for,
    parse_catalogue,
    runtime_image_identity,
)
from .errors import TunnelBoardError
from .runtime import RuntimeAdapter, resolve_runtime


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
SOURCE_COMMIT_RE = re.compile(r"^[0-9a-f]{40,64}$")
IGNORED_SOURCE_NAMES = {"__pycache__", ".DS_Store"}


def command_runner(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(list(arguments), 127, "", str(error))


def source_commit(root: Path, runner: Runner = command_runner) -> str:
    result = runner(["git", "-C", str(root), "rev-parse", "HEAD"])
    value = (result.stdout or "").strip()
    if result.returncode != 0 or SOURCE_COMMIT_RE.fullmatch(value) is None:
        raise TunnelBoardError("could not determine the source commit for driver images")
    return value


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def driver_source_hashes(root: Path, driver: LocalImage) -> dict[str, str]:
    """Hash every reviewed source subtree that can affect one release image.

    That includes the shared base image, which every one of them builds FROM, and
    for a driver its plugin. The diagnostics image has no plugin.
    """
    candidates = [
        root / "drivers/agent",
        root / "drivers/contract",
        root / "drivers/images" / BASE_IMAGE.image_directory,
    ]
    if driver.kind in DRIVERS_BY_KIND:
        candidates.append(root / "drivers/plugins" / driver.kind)
    if driver.image_path is not None:
        candidates.append(root / "drivers/images" / driver.image_path.name)
    files: set[Path] = set()
    for directory in candidates:
        if not directory.is_dir() or directory.is_symlink():
            raise TunnelBoardError(f"driver build source is missing or unsafe: {directory}")
        for candidate in directory.rglob("*"):
            if (
                candidate.is_file()
                and not candidate.is_symlink()
                and not any(part in IGNORED_SOURCE_NAMES for part in candidate.parts)
                and candidate.suffix not in {".pyc", ".pyo"}
            ):
                files.add(candidate)
    result = {}
    for candidate in sorted(files):
        relative = candidate.relative_to(root).as_posix()
        result[relative] = file_sha256(candidate)
    return result


def _gzip(source: Path, target: Path) -> None:
    with source.open("rb") as input_stream, target.open("wb") as output_stream:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=output_stream,
            mtime=0,
        ) as compressed:
            shutil.copyfileobj(input_stream, compressed, length=1024 * 1024)


def _write_json(path: Path, document: object) -> None:
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def build_driver_bundles(
    *,
    root: Path,
    output_directory: Path,
    release_version: str,
    host_target: str,
    runtime: RuntimeAdapter | None = None,
    runner: Runner = command_runner,
    commit: str | None = None,
) -> Path:
    """Build and export all registered images without any registry transfer."""
    image_platform = TARGET_IMAGE_PLATFORMS.get(host_target)
    if image_platform is None:
        raise TunnelBoardError(f"unsupported desktop target: {host_target}")
    if not release_version or len(release_version) > 128:
        raise TunnelBoardError("release version is invalid")
    destination = output_directory.resolve()
    if destination.exists() and any(destination.iterdir()):
        raise TunnelBoardError("driver image output directory must be empty")
    destination.parent.mkdir(parents=True, exist_ok=True)
    selected_runtime = runtime or resolve_runtime("auto")
    selected_commit = commit or source_commit(root, runner)
    if SOURCE_COMMIT_RE.fullmatch(selected_commit) is None:
        raise TunnelBoardError("source commit is invalid")
    with tempfile.TemporaryDirectory(
        prefix="tunnelboard-driver-images-",
        dir=destination.parent,
    ) as temporary:
        staging = Path(temporary)
        # Built once, before any driver, and verified by content ID for each of them.
        base = build_base_image(selected_runtime, runner, platform=image_platform)
        images = []
        # The diagnostics image ships beside the drivers in the same archive, so the
        # explicit action that imports a driver imports it too.
        for driver in (*DRIVERS, DIAGNOSTICS_IMAGE):
            reference = local_image_reference(driver.kind)
            image_id = build_local_image(
                driver,
                selected_runtime,
                runner,
                platform=image_platform,
                base=base,
            )
            inspected_id, inspected_platform = runtime_image_identity(
                selected_runtime,
                runner,
                reference,
            )
            if inspected_id != image_id or inspected_platform != image_platform:
                raise TunnelBoardError(
                    f"built {driver.kind} image identity or platform is inconsistent"
                )
            images.append(
                {
                    "kind": driver.kind,
                    "contract_version": driver.contract_version,
                    "image_platform": image_platform,
                    "reference": reference,
                    "image_id": image_id,
                    "source_hashes": driver_source_hashes(root, driver),
                }
            )
        # One save for every image, so layers they share are stored once.
        raw_archive = staging / "driver-images.tar"
        saved = runner(
            selected_runtime.image_save_command(
                [image["reference"] for image in images], raw_archive
            )
        )
        if saved.returncode != 0 or not raw_archive.is_file():
            message = (saved.stderr or saved.stdout or "image save failed").strip()
            raise TunnelBoardError(message)
        archive_name = archive_name_for(image_platform)
        archive = staging / archive_name
        _gzip(raw_archive, archive)
        raw_archive.unlink()
        manifest = {
            "schema_version": CATALOGUE_SCHEMA_VERSION,
            "release_version": release_version,
            "source_commit": selected_commit,
            "host_target": host_target,
            "built_at": datetime.now(UTC).isoformat(),
            "base_image_id": base.image_id,
            "archive": {
                "name": archive_name,
                "size": archive.stat().st_size,
                "sha256": file_sha256(archive),
            },
            "images": images,
        }
        # The runtime parser validates the security-critical subset before this
        # directory can become build input.
        parse_catalogue(manifest)
        _write_json(staging / "driver-images.manifest.json", manifest)
        destination.mkdir(parents=True, exist_ok=True)
        for artifact in staging.iterdir():
            os.replace(artifact, destination / artifact.name)
    return destination / "driver-images.manifest.json"
