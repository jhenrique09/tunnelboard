# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Operator-requested lookup of the newest published TunnelBoard release.

The check runs only when the operator asks for it and only reads. It never downloads
or installs anything: it answers with links to the project's own release, which the
operator opens in a browser.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from .errors import TunnelBoardError
from .localization import Message


REPOSITORY_URL = "https://github.com/jhenrique09/tunnelboard"
RELEASES_URL = f"{REPOSITORY_URL}/releases"
RELEASES_API_URL = (
    "https://api.github.com/repos/jhenrique09/tunnelboard/releases?per_page=20"
)
REQUEST_TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# A packaged interpreter looks for certificate authorities where they were on the
# machine that built it, which may not exist on the machine that runs it.
SYSTEM_CA_BUNDLES = (
    Path("/etc/ssl/cert.pem"),
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
    Path("/etc/pki/tls/certs/ca-bundle.crt"),
    Path("/etc/ssl/ca-bundle.pem"),
)

_STABLE_VERSION = re.compile(
    r"v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
)
_VERSION = re.compile(
    _STABLE_VERSION.pattern + r"(?P<prerelease>-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
)
# The artifact names of desktop_packaging.py and native_packages.py, by suffix. The
# MSI is also what Setup installs, so Setup is the one to offer for it.
_ASSET_SUFFIXES = {
    ("windows-x86_64", "msi"): "-windows-x86_64-setup.exe",
    ("windows-arm64", "msi"): "-windows-arm64-setup.exe",
    ("windows-x86_64", "portable"): "-windows-x86_64.zip",
    ("windows-arm64", "portable"): "-windows-arm64.zip",
    ("macos-arm64", "portable"): "-macos-arm64.dmg",
    ("macos-x86_64", "portable"): "-macos-x86_64.dmg",
    ("linux-x86_64", "deb"): "_amd64.deb",
    ("linux-arm64", "deb"): "_arm64.deb",
    ("linux-x86_64", "rpm"): ".x86_64.rpm",
    ("linux-arm64", "rpm"): ".aarch64.rpm",
    ("linux-x86_64", "portable"): "-linux-x86_64.tar.gz",
    ("linux-arm64", "portable"): "-linux-arm64.tar.gz",
}

ReleaseFetcher = Callable[[], bytes]


def update_check_error(detail: str) -> TunnelBoardError:
    return TunnelBoardError(
        detail, operator_message=Message("error.update_check_failed", {})
    )


def trusted_context(
    bundles: Iterable[Path] = SYSTEM_CA_BUNDLES,
) -> ssl.SSLContext:
    """A verifying context that also finds the system's authorities when packaged."""
    context = ssl.create_default_context()
    if context.cert_store_stats()["x509_ca"]:
        return context
    for bundle in bundles:
        try:
            context.load_verify_locations(cafile=str(bundle))
        except (OSError, ssl.SSLError):
            continue
        break
    return context


def fetch_releases() -> bytes:
    request = urllib.request.Request(
        RELEASES_API_URL,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "TunnelBoard",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(
            request, timeout=REQUEST_TIMEOUT_SECONDS, context=trusted_context()
        ) as response:
            content = response.read(MAX_RESPONSE_BYTES + 1)
    except (OSError, ValueError) as error:
        raise update_check_error(f"could not read the published releases: {error}") from error
    if len(content) > MAX_RESPONSE_BYTES:
        raise update_check_error("the published release list exceeds the allowed size")
    return content


def _stable_version(value: object) -> tuple[int, int, int] | None:
    match = _STABLE_VERSION.fullmatch(value) if isinstance(value, str) else None
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def is_newer(candidate: tuple[int, int, int], current: str) -> bool:
    """Whether a stable release supersedes the running version."""
    match = _VERSION.fullmatch(current)
    if match is None:
        raise update_check_error("the running application version is not a release version")
    running = (int(match[1]), int(match[2]), int(match[3]))
    # A prerelease comes before the stable version it leads to.
    return candidate > running or (candidate == running and bool(match["prerelease"]))


def newest_stable_release(document: object) -> Mapping[str, object] | None:
    """Pick by version, not by date: a later patch of an older line is not newer."""
    if not isinstance(document, list):
        raise update_check_error("the published release list is invalid")
    published = [
        release
        for release in document
        if isinstance(release, dict)
        and release.get("draft") is False
        and release.get("prerelease") is False
        and _stable_version(release.get("tag_name")) is not None
    ]
    return max(
        published,
        key=lambda release: _stable_version(release["tag_name"]) or (0, 0, 0),
        default=None,
    )


def release_download_url(
    release: Mapping[str, object], target: str | None, package_format: str | None
) -> str | None:
    """The asset matching this installation, if the release carries it."""
    suffix = _ASSET_SUFFIXES.get((target or "", package_format or ""))
    assets = release.get("assets")
    if suffix is None or not isinstance(assets, list):
        return None
    prefix = f"{RELEASES_URL}/download/{release['tag_name']}/"
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name, url = asset.get("name"), asset.get("browser_download_url")
        if (
            isinstance(name, str)
            and re.fullmatch(r"tunnelboard[-_][0-9A-Za-z._+-]+", name)
            and name.endswith(suffix)
            and url == prefix + name
        ):
            return prefix + name
    return None


def check_for_updates(
    build: Mapping[str, str | None], fetcher: ReleaseFetcher = fetch_releases
) -> dict[str, str | None]:
    """Compare the running build with the newest stable release.

    ``status`` is ``available``, ``current``, or ``development`` for a build that has
    no release version to compare.
    """
    try:
        document = json.loads(fetcher())
    except ValueError as error:
        raise update_check_error("the published release list is not valid JSON") from error
    release = newest_stable_release(document)
    current = build.get("application_version") or ""
    latest = _stable_version(release["tag_name"]) if release else None
    if build.get("build_channel") != "release":
        status = "development"
    elif latest is not None and is_newer(latest, current):
        status = "available"
    else:
        status = "current"

    published_at = release.get("published_at") if release else None
    return {
        "status": status,
        "current_version": current,
        "latest_version": ".".join(map(str, latest)) if latest else None,
        "published_at": published_at if isinstance(published_at, str) else None,
        "release_url": f"{RELEASES_URL}/tag/{release['tag_name']}" if release else RELEASES_URL,
        "download_url": (
            release_download_url(
                release, build.get("build_target"), build.get("package_format")
            )
            if release and status == "available"
            else None
        ),
    }
