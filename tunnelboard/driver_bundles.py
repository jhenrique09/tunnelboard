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
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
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
from .hashing import file_sha256
from .images import normalize_image_id
from .process import run
from .runtime import RuntimeAdapter, resolve_runtime, runtime_command_timeout


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
OCI_CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
OCI_LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar"
OCI_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
SOURCE_COMMIT_RE = re.compile(r"^[0-9a-f]{40,64}$")
IGNORED_SOURCE_NAMES = {"__pycache__", ".DS_Store"}


def command_runner(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run(arguments, timeout=runtime_command_timeout(arguments))


def source_commit(root: Path, runner: Runner = command_runner) -> str:
    result = runner(["git", "-C", str(root), "rev-parse", "HEAD"])
    value = (result.stdout or "").strip()
    if result.returncode != 0 or SOURCE_COMMIT_RE.fullmatch(value) is None:
        raise TunnelBoardError("could not determine the source commit for driver images")
    return value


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


_CONFIG_DIGEST_RE = re.compile(r"(?:^|/)(?:blobs/sha256/)?([0-9a-f]{64})(?:\.json)?$")
MAX_ARCHIVE_MANIFEST_BYTES = 1024 * 1024


def archive_config_digests(
    archive: Path, references: Sequence[str]
) -> dict[str, str]:
    """The configuration digest of each saved image, read from the archive itself.

    A Docker engine with the classic image store, and Podman, identify an image by
    this digest after `load`, while a containerd-store engine reports the manifest
    digest the catalogue records as `image_id`. Reading it from the saved archive
    works the same whichever runtime built the release.
    """
    try:
        with tarfile.open(archive, "r:") as bundle:
            member = bundle.getmember("manifest.json")
            if not member.isfile() or member.size > MAX_ARCHIVE_MANIFEST_BYTES:
                raise TunnelBoardError("saved image archive manifest is invalid")
            stream = bundle.extractfile(member)
            if stream is None:
                raise TunnelBoardError("saved image archive manifest is invalid")
            document = json.loads(stream.read())
    except (OSError, KeyError, tarfile.TarError, UnicodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("saved image archive manifest is unreadable") from error
    if not isinstance(document, list):
        raise TunnelBoardError("saved image archive manifest is invalid")
    digests: dict[str, str] = {}
    for entry in document:
        if not isinstance(entry, dict):
            raise TunnelBoardError("saved image archive manifest is invalid")
        config = entry.get("Config")
        tags = entry.get("RepoTags")
        match = _CONFIG_DIGEST_RE.search(config) if isinstance(config, str) else None
        if match is None or not isinstance(tags, list):
            raise TunnelBoardError("saved image archive manifest is invalid")
        for tag in tags:
            for reference in references:
                # Podman qualifies an unqualified name with `localhost/`.
                if isinstance(tag, str) and (
                    tag == reference or tag.endswith("/" + reference)
                ):
                    digests[reference] = f"sha256:{match.group(1)}"
    missing = [reference for reference in references if reference not in digests]
    if missing:
        raise TunnelBoardError(
            "saved image archive does not name " + ", ".join(missing)
        )
    return digests


def archive_manifest_digests(
    archive: Path, references: Sequence[str]
) -> dict[str, str]:
    """The manifest digest of each saved image that the archive's OCI index names.

    A containerd-store engine identifies a loaded image by this digest. An engine
    with the classic store writes it into the archive but never reports it as the
    image ID, so a release built there can only learn it from the archive. An
    archive without an OCI index, such as Podman's docker-archive, names none.
    """
    try:
        with tarfile.open(archive, "r:") as bundle:
            if "index.json" not in bundle.getnames():
                return {}
            member = bundle.getmember("index.json")
            if not member.isfile() or member.size > MAX_ARCHIVE_MANIFEST_BYTES:
                raise TunnelBoardError("saved image archive index is invalid")
            stream = bundle.extractfile(member)
            if stream is None:
                raise TunnelBoardError("saved image archive index is invalid")
            document = json.loads(stream.read())
    except (OSError, KeyError, tarfile.TarError, UnicodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("saved image archive index is unreadable") from error
    descriptors = document.get("manifests") if isinstance(document, dict) else None
    if not isinstance(descriptors, list):
        raise TunnelBoardError("saved image archive index is invalid")
    digests: dict[str, str] = {}
    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            raise TunnelBoardError("saved image archive index is invalid")
        annotations = descriptor.get("annotations")
        name = (
            annotations.get("io.containerd.image.name")
            if isinstance(annotations, dict)
            else None
        )
        if not isinstance(name, str):
            continue
        for reference in references:
            if name == reference or name.endswith("/" + reference):
                digest = normalize_image_id(descriptor.get("digest"))
                if digest is None:
                    raise TunnelBoardError("saved image archive index is invalid")
                digests[reference] = digest
    return digests


def write_portable_archive(
    source: Path, target: Path, references: Sequence[str]
) -> None:
    """Rewrite Podman's docker-archive the way Docker saves the same images.

    Podman prefixes each name with `localhost/`, which Docker keeps, so the release's
    names would not exist after `load`. It also writes no OCI index, so a
    containerd-store engine derives a manifest digest the catalogue cannot know.
    Layers and configurations are copied unchanged.
    """
    written: dict[str, dict[str, object]] = {}
    with tarfile.open(source, "r:") as bundle, tarfile.open(target, "w:") as portable:

        def add(name: str, content: bytes) -> None:
            member = tarfile.TarInfo(name)
            member.size = len(content)
            portable.addfile(member, io.BytesIO(content))

        def add_blob(media_type: str, content: bytes) -> dict[str, object]:
            digest = hashlib.sha256(content).hexdigest()
            add(f"blobs/sha256/{digest}", content)
            return {
                "mediaType": media_type,
                "digest": f"sha256:{digest}",
                "size": len(content),
            }

        def copy_blob(name: str, media_type: str) -> dict[str, object]:
            if name not in written:
                stream = bundle.extractfile(name)
                if stream is None:
                    raise TunnelBoardError("saved image archive is invalid")
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                size = stream.tell()
                stream.seek(0)
                member = tarfile.TarInfo(f"blobs/sha256/{digest}")
                member.size = size
                portable.addfile(member, stream)
                written[name] = {
                    "mediaType": media_type,
                    "digest": f"sha256:{digest}",
                    "size": size,
                }
            return written[name]

        try:
            stream = bundle.extractfile("manifest.json")
            entries = json.loads(stream.read()) if stream is not None else None
            images = []
            index = []
            for reference in references:
                entry = next(
                    item
                    for item in entries
                    if any(
                        tag == reference or tag.endswith("/" + reference)
                        for tag in item["RepoTags"]
                    )
                )
                config = copy_blob(entry["Config"], OCI_CONFIG_TYPE)
                layers = [copy_blob(layer, OCI_LAYER_TYPE) for layer in entry["Layers"]]
                manifest = add_blob(
                    OCI_MANIFEST_TYPE,
                    json.dumps(
                        {
                            "schemaVersion": 2,
                            "mediaType": OCI_MANIFEST_TYPE,
                            "config": config,
                            "layers": layers,
                        }
                    ).encode(),
                )
                manifest["annotations"] = {
                    "io.containerd.image.name": f"docker.io/{reference}",
                    "org.opencontainers.image.ref.name": reference.rpartition(":")[2],
                }
                index.append(manifest)
                images.append(
                    {
                        "Config": _blob_path(config),
                        "RepoTags": [reference],
                        "Layers": [_blob_path(layer) for layer in layers],
                    }
                )
        except (KeyError, StopIteration, TypeError, ValueError) as error:
            raise TunnelBoardError("saved image archive is invalid") from error
        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add(
            "index.json",
            json.dumps(
                {"schemaVersion": 2, "mediaType": OCI_INDEX_TYPE, "manifests": index}
            ).encode(),
        )
        add("manifest.json", json.dumps(images).encode())


def _blob_path(descriptor: dict[str, object]) -> str:
    return "blobs/" + str(descriptor["digest"]).replace(":", "/")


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
        references = [image["reference"] for image in images]
        if selected_runtime.kind == "podman":
            portable_archive = staging / "portable-images.tar"
            write_portable_archive(raw_archive, portable_archive, references)
            os.replace(portable_archive, raw_archive)
        configs = archive_config_digests(raw_archive, references)
        manifests = archive_manifest_digests(raw_archive, references)
        for image in images:
            config_id = normalize_image_id(configs[image["reference"]])
            if config_id == image["image_id"]:
                # Built on a classic store, which reports the configuration digest.
                # The operator's engine may report the manifest digest instead.
                image["image_id"] = manifests.get(image["reference"], config_id)
            if config_id is not None and config_id != image["image_id"]:
                image["config_image_id"] = config_id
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
