# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Validate and import driver images carried by a frozen desktop release.

A release carries every image in one multi-image archive, so the explicit start or
creation action that needs one image imports all of them at once. Each image is
then verified against its own content ID before any of them is recorded.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

from tunnelboard_tunnel_contract import CONTRACT_VERSION

from ._embedded_driver_catalogue import CATALOGUE, SCHEMA_VERSION
from .app_paths import ApplicationPaths
from .errors import TunnelBoardError
from .images import IMAGE_ID_RE, ImageRecordStore, normalize_image_id
from .runtime import RuntimeAdapter


# Version 2 replaced one archive per image with one archive record shared by every
# image entry. A version 1 trust root is refused rather than interpreted.
CATALOGUE_SCHEMA_VERSION = 2
ARCHIVE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\.tar\.gz$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SUPPORTED_IMAGE_PLATFORMS = {"linux/amd64", "linux/arm64"}
TARGET_IMAGE_PLATFORMS = {
    "windows-x86_64": "linux/amd64",
    "windows-arm64": "linux/arm64",
    "linux-x86_64": "linux/amd64",
    "linux-arm64": "linux/arm64",
    "macos-arm64": "linux/arm64",
    "macos-x86_64": "linux/amd64",
}
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024 * 1024


def archive_name_for(image_platform: str) -> str:
    """The file name of the one image archive a release carries for a platform."""
    return f"tunnelboard-images-{image_platform.replace('/', '-')}.tar.gz"


@dataclass(frozen=True)
class EmbeddedImageArchive:
    """The single archive every embedded image is loaded from."""

    name: str
    size: int
    sha256: str


@dataclass(frozen=True)
class EmbeddedDriverImage:
    kind: str
    contract_version: str
    host_target: str
    image_platform: str
    reference: str
    image_id: str
    release_version: str
    source_commit: str
    archive: EmbeddedImageArchive
    # The configuration digest a runtime with the classic image store reports after
    # loading the archive, when the release names it beside the manifest digest.
    config_image_id: str | None = None

    @property
    def accepted_image_ids(self) -> tuple[str, ...]:
        return tuple(
            value for value in (self.image_id, self.config_image_id) if value is not None
        )

    @property
    def archive_name(self) -> str:
        return self.archive.name

    @property
    def archive_size(self) -> int:
        return self.archive.size

    @property
    def archive_sha256(self) -> str:
        return self.archive.sha256


def _text(document: Mapping[str, object], name: str) -> str:
    value = document.get(name)
    if not isinstance(value, str) or not value:
        raise TunnelBoardError(f"embedded image field {name} must be a non-empty string")
    return value


def _parse_archive(source: Mapping[str, object]) -> EmbeddedImageArchive:
    raw = source.get("archive")
    if not isinstance(raw, Mapping):
        raise TunnelBoardError("embedded driver catalogue has no image archive record")
    name = _text(raw, "name")
    if not ARCHIVE_NAME_RE.fullmatch(name) or Path(name).name != name:
        raise TunnelBoardError("embedded image archive name is unsafe")
    size = raw.get("size")
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or size <= 0
        or size > MAX_ARCHIVE_BYTES
    ):
        raise TunnelBoardError("embedded image archive size is invalid")
    sha256 = _text(raw, "sha256")
    if not SHA256_RE.fullmatch(sha256):
        raise TunnelBoardError("embedded image archive SHA-256 is invalid")
    return EmbeddedImageArchive(name, size, sha256)


def parse_catalogue(
    document: Mapping[str, object] | None = None,
) -> dict[str, EmbeddedDriverImage]:
    """Parse the generated Python trust root without trusting the JSON manifest."""
    source = CATALOGUE if document is None else document
    if not isinstance(source, Mapping):
        raise TunnelBoardError("embedded driver catalogue must be an object")
    schema = source.get("schema_version")
    if schema != CATALOGUE_SCHEMA_VERSION or (
        document is None and SCHEMA_VERSION != CATALOGUE_SCHEMA_VERSION
    ):
        raise TunnelBoardError("embedded driver catalogue schema is unsupported")
    release_version = _text(source, "release_version")
    source_commit = _text(source, "source_commit")
    host_target = _text(source, "host_target")
    expected_platform = TARGET_IMAGE_PLATFORMS.get(host_target)
    if expected_platform is None:
        raise TunnelBoardError("embedded driver catalogue host target is unsupported")
    archive = _parse_archive(source)
    entries = source.get("images")
    if not isinstance(entries, list) or not entries:
        raise TunnelBoardError("embedded driver catalogue contains no images")
    result: dict[str, EmbeddedDriverImage] = {}
    image_ids: set[str] = set()
    for raw in entries:
        if not isinstance(raw, Mapping):
            raise TunnelBoardError("embedded driver image entry must be an object")
        kind = _text(raw, "kind")
        if re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", kind) is None:
            raise TunnelBoardError("embedded driver kind is invalid")
        if kind in result:
            raise TunnelBoardError(f"embedded driver catalogue repeats {kind}")
        contract_version = raw.get("contract_version")
        if contract_version != CONTRACT_VERSION:
            raise TunnelBoardError(f"embedded {kind} image uses another driver contract")
        image_platform = _text(raw, "image_platform")
        if image_platform not in SUPPORTED_IMAGE_PLATFORMS:
            raise TunnelBoardError(f"embedded {kind} image platform is unsupported")
        if image_platform != expected_platform:
            raise TunnelBoardError(f"embedded {kind} image has the wrong target platform")
        image_id = _text(raw, "image_id")
        if not IMAGE_ID_RE.fullmatch(image_id):
            raise TunnelBoardError(f"embedded {kind} image ID is invalid")
        if image_id in image_ids:
            raise TunnelBoardError(f"embedded {kind} image ID repeats another image")
        image_ids.add(image_id)
        config_image_id = raw.get("config_image_id")
        if config_image_id is not None:
            if not isinstance(config_image_id, str) or not IMAGE_ID_RE.fullmatch(
                config_image_id
            ):
                raise TunnelBoardError(f"embedded {kind} configuration digest is invalid")
            if config_image_id in image_ids:
                raise TunnelBoardError(f"embedded {kind} image ID repeats another image")
            image_ids.add(config_image_id)
        reference = _text(raw, "reference")
        if reference != f"tunnelboard/{kind}:{CONTRACT_VERSION}":
            raise TunnelBoardError(f"embedded {kind} image reference is invalid")
        result[kind] = EmbeddedDriverImage(
            kind=kind,
            contract_version=contract_version,
            host_target=host_target,
            image_platform=image_platform,
            reference=reference,
            image_id=image_id,
            release_version=release_version,
            source_commit=source_commit,
            archive=archive,
            config_image_id=config_image_id,
        )
    return result


def catalogue_archive(entries: Mapping[str, EmbeddedDriverImage]) -> EmbeddedImageArchive:
    """The one archive every parsed entry shares."""
    archives = {entry.archive for entry in entries.values()}
    if len(archives) != 1:
        raise TunnelBoardError("embedded driver images must share one archive")
    return next(iter(archives))


def verify_manifest(paths: ApplicationPaths, catalogue: Mapping[str, object]) -> None:
    """Require the inventory manifest to exactly mirror the Python trust root."""
    manifest = paths.driver_images_manifest
    if not _safe_regular_file(manifest, _bundle_resource_roots(paths)):
        raise TunnelBoardError("bundled driver image manifest is missing or unsafe")
    try:
        decoded = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("bundled driver image manifest is invalid") from error
    if decoded != catalogue:
        raise TunnelBoardError("bundled driver image manifest does not match the trust root")


def verify_archive(
    paths: ApplicationPaths,
    archive: EmbeddedImageArchive | EmbeddedDriverImage,
) -> Path:
    record = archive.archive if isinstance(archive, EmbeddedDriverImage) else archive
    return verify_archive_file(
        paths.driver_images / record.name,
        record,
        allowed_symlink_roots=_bundle_resource_roots(paths),
    )


def _bundle_resource_roots(paths: ApplicationPaths) -> tuple[Path, ...]:
    if not paths.bundled:
        return ()
    resources = paths.resources_root.resolve()
    return (resources, (resources.parent / "Resources").resolve())


def _safe_regular_file(path: Path, allowed_symlink_roots: Iterable[Path]) -> bool:
    try:
        metadata = path.lstat()
    except OSError:
        return False
    if stat.S_ISREG(metadata.st_mode):
        return True
    if not stat.S_ISLNK(metadata.st_mode):
        return False
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            return False
        return any(resolved.is_relative_to(root) for root in allowed_symlink_roots)
    except OSError:
        return False


def verify_archive_file(
    archive: Path,
    record: EmbeddedImageArchive | EmbeddedDriverImage,
    *,
    allowed_symlink_roots: Iterable[Path] = (),
) -> Path:
    expected = record.archive if isinstance(record, EmbeddedDriverImage) else record
    try:
        archive.lstat()
    except OSError as error:
        raise TunnelBoardError("bundled driver image archive is missing") from error
    if not _safe_regular_file(archive, allowed_symlink_roots):
        raise TunnelBoardError("bundled driver image archive is unsafe")
    if archive.stat().st_size != expected.size:
        raise TunnelBoardError("bundled driver image archive has the wrong size")
    digest = hashlib.sha256()
    try:
        with archive.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise TunnelBoardError("bundled driver image archive cannot be read") from error
    if not hmac.compare_digest(digest.hexdigest(), expected.sha256):
        raise TunnelBoardError("bundled driver image archive failed SHA-256 verification")
    return archive


def runtime_image_identity(
    runtime: RuntimeAdapter,
    runner,
    reference: str,
) -> tuple[str, str]:
    result = runner(runtime.image_inspect_command(reference))
    if result.returncode != 0:
        raise TunnelBoardError(f"loaded driver image reference is unavailable: {reference}")
    try:
        document = json.loads((result.stdout or "").strip())
    except json.JSONDecodeError as error:
        raise TunnelBoardError("container runtime returned invalid image metadata") from error
    if not isinstance(document, dict):
        raise TunnelBoardError("container runtime returned invalid image metadata")
    image_id = normalize_image_id(document.get("id"))
    operating_system = document.get("os")
    architecture = document.get("architecture")
    if image_id is None:
        raise TunnelBoardError("container runtime returned an invalid image ID")
    if operating_system != "linux" or architecture not in {"amd64", "arm64"}:
        raise TunnelBoardError("loaded driver image has an unsupported platform")
    return image_id, f"{operating_system}/{architecture}"


def import_embedded_images(
    paths: ApplicationPaths,
    runtime: RuntimeAdapter,
    runner,
    store: ImageRecordStore,
    *,
    catalogue: Mapping[str, object] | None = None,
) -> dict[str, EmbeddedDriverImage]:
    """Import the verified release archive during an explicit operator action.

    The archive holds every image of the release, so one load imports all of them.
    Every loaded image must then match its own catalogue ID and platform; only when
    all of them do is any of them recorded as trusted.
    """
    trust_root = CATALOGUE if catalogue is None else catalogue
    entries = parse_catalogue(trust_root)
    verify_manifest(paths, trust_root)
    archive = verify_archive(paths, catalogue_archive(entries))
    loaded = runner(runtime.image_load_command(archive))
    if loaded.returncode != 0:
        message = (loaded.stderr or loaded.stdout or "container runtime image load failed").strip()
        raise TunnelBoardError(message)
    loaded_ids: dict[str, str] = {}
    for kind, entry in entries.items():
        image_id, image_platform = runtime_image_identity(runtime, runner, entry.reference)
        if image_id not in entry.accepted_image_ids:
            raise TunnelBoardError(f"loaded {kind} image ID does not match the desktop release")
        if image_platform != entry.image_platform:
            raise TunnelBoardError(
                f"loaded {kind} image platform does not match the desktop release"
            )
        loaded_ids[kind] = image_id
    for kind, entry in entries.items():
        # The ID this runtime reports, which the release names among its IDs.
        store.record(
            kind,
            loaded_ids[kind],
            origin="bundled_release",
            release_version=entry.release_version,
            archive_sha256=entry.archive_sha256,
        )
    return entries


def import_embedded_image(
    kind: str,
    paths: ApplicationPaths,
    runtime: RuntimeAdapter,
    runner,
    store: ImageRecordStore,
    *,
    catalogue: Mapping[str, object] | None = None,
) -> EmbeddedDriverImage:
    """Import the release archive for an action that needs `kind`.

    Refuses before touching the runtime when the release does not carry `kind`.
    Every other image in the archive is imported and verified at the same time.
    """
    trust_root = CATALOGUE if catalogue is None else catalogue
    if kind not in parse_catalogue(trust_root):
        raise TunnelBoardError(f"the desktop release does not contain the {kind} image")
    return import_embedded_images(
        paths, runtime, runner, store, catalogue=trust_root
    )[kind]
