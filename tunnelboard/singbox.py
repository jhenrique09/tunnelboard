# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build-time retrieval and verification of the pinned official sing-box release."""

from __future__ import annotations

import hashlib
import io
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


GITHUB_RELEASE_DOWNLOAD = "https://github.com/SagerNet/sing-box/releases/download/v{version}/{name}"
MAX_ARCHIVE_SIZE = 150 * 1024 * 1024
MAX_BINARY_SIZE = 100 * 1024 * 1024
PINNED_SING_BOX_VERSION = "1.14.10"
PINNED_RELEASE_ASSETS = {
    PINNED_SING_BOX_VERSION: {
        "sing-box-1.14.10-darwin-amd64.tar.gz": (
            30_104_543,
            "f76d7c2a27e2034f142d94b59f3fdd986822dc5ed7b970925e2098704731a993",
        ),
        "sing-box-1.14.10-darwin-arm64.tar.gz": (
            27_799_682,
            "6a50c4b429911288d4a204d26d17030f113bd2158d0aa4493960baba52740675",
        ),
        "sing-box-1.14.10-linux-amd64.tar.gz": (
            30_345_421,
            "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef",
        ),
        "sing-box-1.14.10-linux-arm64.tar.gz": (
            27_877_054,
            "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578",
        ),
        "sing-box-1.14.10-windows-amd64.zip": (
            31_424_990,
            "d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77",
        ),
        "sing-box-1.14.10-windows-arm64.zip": (
            28_082_355,
            "d222b986517aaf285e3ded7caa957dadf6f2a5b589ccad853b02fcf33025e2b4",
        ),
    },
}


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
    system: str | None = None,
    machine: str | None = None,
) -> ReleaseAsset:
    expected_name = platform_asset_name(version, system, machine)
    try:
        size, digest = PINNED_RELEASE_ASSETS[version][expected_name]
    except KeyError as error:
        raise TunnelBoardError(
            f"sing-box release asset is not pinned: {expected_name}"
        ) from error
    url = GITHUB_RELEASE_DOWNLOAD.format(version=version, name=expected_name)
    return ReleaseAsset(expected_name, url, digest, size)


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
