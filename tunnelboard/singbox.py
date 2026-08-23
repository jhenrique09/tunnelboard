"""Build-time retrieval and verification of the pinned official sing-box release."""

from __future__ import annotations

import hashlib
import io
import json
import platform
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .errors import TunnelBoardError


GITHUB_RELEASE_API = "https://api.github.com/repos/SagerNet/sing-box/releases/tags/v{version}"
MAX_ARCHIVE_SIZE = 150 * 1024 * 1024
MAX_BINARY_SIZE = 100 * 1024 * 1024


@dataclass(frozen=True)
class ReleaseAsset:
    name: str
    url: str
    sha256: str
    size: int


Fetcher = Callable[[str], bytes]


def url_fetcher(url: str) -> bytes:
    attempts = 5
    for attempt in range(attempts):
        selected_url = url
        if attempt:
            separator = "&" if "?" in url else "?"
            selected_url = f"{url}{separator}tunnelboard_retry={attempt}"
        request = urllib.request.Request(
            selected_url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "tunnelboard-build",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                length = response.headers.get("Content-Length")
                if length and int(length) > MAX_ARCHIVE_SIZE:
                    raise TunnelBoardError("sing-box download exceeds the allowed size")
                data = response.read(MAX_ARCHIVE_SIZE + 1)
            break
        except urllib.error.HTTPError as error:
            if error.code < 500 or attempt == attempts - 1:
                raise TunnelBoardError(f"could not download {url}: {error}") from error
            time.sleep(2**attempt)
        except OSError as error:
            raise TunnelBoardError(f"could not download {url}: {error}") from error
    if len(data) > MAX_ARCHIVE_SIZE:
        raise TunnelBoardError("sing-box download exceeds the allowed size")
    return data


def platform_asset_name(
    version: str,
    system: str | None = None,
    machine: str | None = None,
) -> str:
    system_name = system or platform.system()
    machine_name = (machine or platform.machine()).lower()
    systems = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}
    architectures = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }
    if system_name not in systems or machine_name not in architectures:
        raise TunnelBoardError(
            f"unsupported sing-box installation platform: {system_name}/{machine_name}"
        )
    suffix = ".zip" if system_name == "Windows" else ".tar.gz"
    return (
        f"sing-box-{version}-{systems[system_name]}-"
        f"{architectures[machine_name]}{suffix}"
    )


def release_asset(
    version: str,
    fetcher: Fetcher = url_fetcher,
    system: str | None = None,
    machine: str | None = None,
) -> ReleaseAsset:
    expected_name = platform_asset_name(version, system, machine)
    metadata_url = GITHUB_RELEASE_API.format(version=version)
    try:
        metadata = json.loads(fetcher(metadata_url))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("GitHub returned invalid sing-box release metadata") from error
    if metadata.get("tag_name") != f"v{version}" or metadata.get("prerelease") is True:
        raise TunnelBoardError(f"sing-box release metadata does not match v{version}")
    for raw_asset in metadata.get("assets", []):
        if raw_asset.get("name") != expected_name:
            continue
        digest = raw_asset.get("digest", "")
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise TunnelBoardError(f"release asset {expected_name} has no published SHA-256 digest")
        size = raw_asset.get("size")
        if not isinstance(size, int) or not 0 < size <= MAX_ARCHIVE_SIZE:
            raise TunnelBoardError(f"release asset {expected_name} has an invalid size")
        url = raw_asset.get("browser_download_url")
        if not isinstance(url, str) or not url.startswith(
            "https://github.com/SagerNet/sing-box/releases/download/"
        ):
            raise TunnelBoardError(f"release asset {expected_name} has an unexpected URL")
        return ReleaseAsset(expected_name, url, digest.removeprefix("sha256:"), size)
    raise TunnelBoardError(f"sing-box release v{version} does not contain {expected_name}")


def _binary_from_tar(archive: bytes) -> bytes:
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            candidates = [
                member
                for member in bundle.getmembers()
                if member.isfile() and Path(member.name).name == "sing-box"
            ]
            if len(candidates) != 1:
                raise TunnelBoardError("sing-box archive does not contain exactly one binary")
            member = candidates[0]
            if member.size <= 0 or member.size > MAX_BINARY_SIZE:
                raise TunnelBoardError("sing-box binary has an invalid size")
            stream = bundle.extractfile(member)
            if stream is None:
                raise TunnelBoardError("could not read sing-box binary from archive")
            return stream.read(MAX_BINARY_SIZE + 1)
    except (tarfile.TarError, OSError) as error:
        raise TunnelBoardError(f"invalid sing-box tar archive: {error}") from error


def _binary_from_zip(archive: bytes) -> bytes:
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            candidates = [
                info
                for info in bundle.infolist()
                if not info.is_dir() and Path(info.filename).name == "sing-box.exe"
            ]
            if len(candidates) != 1:
                raise TunnelBoardError("sing-box archive does not contain exactly one executable")
            info = candidates[0]
            if info.file_size <= 0 or info.file_size > MAX_BINARY_SIZE:
                raise TunnelBoardError("sing-box executable has an invalid size")
            return bundle.read(info)
    except (zipfile.BadZipFile, OSError) as error:
        raise TunnelBoardError(f"invalid sing-box zip archive: {error}") from error


def extract_binary(asset: ReleaseAsset, archive: bytes) -> bytes:
    if len(archive) != asset.size:
        raise TunnelBoardError(
            f"downloaded asset size mismatch: expected {asset.size}, got {len(archive)}"
        )
    actual_digest = hashlib.sha256(archive).hexdigest()
    if actual_digest != asset.sha256:
        raise TunnelBoardError(
            f"sing-box checksum mismatch: expected {asset.sha256}, got {actual_digest}"
        )
    binary = _binary_from_zip(archive) if asset.name.endswith(".zip") else _binary_from_tar(archive)
    if len(binary) > MAX_BINARY_SIZE:
        raise TunnelBoardError("sing-box binary exceeds the allowed size")
    return binary
