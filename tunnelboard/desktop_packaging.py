# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Native desktop target detection, resource preparation and artifact metadata."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import plistlib
import pprint
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from .app_paths import ApplicationPaths, RuntimeEnvironment
from .driver_bundles import build_driver_bundles, source_commit
from .hashing import file_sha256
from .drivers import RELEASE_IMAGE_KINDS
from .embedded_images import (
    CATALOGUE_SCHEMA_VERSION,
    catalogue_archive,
    parse_catalogue,
    verify_archive_file,
)
from .errors import TunnelBoardError
from .routing_service import SERVICE_PROTOCOL_VERSION, SERVICE_VERSION
from .singbox import (
    PINNED_SING_BOX_VERSION,
    Fetcher,
    extract_binary,
    release_asset,
    url_fetcher,
)


VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
MACOS_MINIMUM_VERSION = "26.0"
NOTARY_PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$")
NOTARY_KEY_ID_RE = re.compile(r"^[A-Za-z0-9]{4,64}$")
NOTARY_ISSUER_RE = re.compile(r"^[0-9A-Fa-f][0-9A-Fa-f-]{7,63}$")
SENSITIVE_SUFFIXES = {
    ".ovpn",
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".sqlite",
    ".sqlite3",
    ".db",
}
FORBIDDEN_MODULE_PARTS = {
    "desktop_packaging.pyc",
    "fastapi",
    "native_packages.pyc",
    "native_resources.pyc",
    "singbox.pyc",
    "starlette",
    "uvicorn",
}
FORBIDDEN_BACKEND_PARTS = {
    "macos-arm64": {
        # Required only by the Linux Secret Service backend.
        "cryptography",
        "_tcl_data",
        "_tk_data",
        "gi",
        "gtk",
        "tcl",
        "tk",
        "secretservice.pyc",
        "windows.pyc",
        "kwallet.pyc",
        "libsecret.pyc",
        "file.pyc",
        "chainer.pyc",
        "null.pyc",
        "keyrings",
    },
    "linux-x86_64": {
        "appkit",
        "foundation",
        "_tcl_data",
        "_tk_data",
        "tcl",
        "tk",
        "macos.pyc",
        "windows.pyc",
        "kwallet.pyc",
        "libsecret.pyc",
        "file.pyc",
        "chainer.pyc",
        "null.pyc",
        "keyrings",
    },
    "windows-x86_64": {
        "appkit",
        "foundation",
        "cryptography",
        "_tcl_data",
        "_tk_data",
        "gi",
        "gtk",
        "tcl",
        "tk",
        "macos.pyc",
        "secretservice.pyc",
        "kwallet.pyc",
        "libsecret.pyc",
        "file.pyc",
        "chainer.pyc",
        "null.pyc",
        "keyrings",
    },
}
DESKTOP_COMPONENTS = (
    "tunnelboard",
    "keyring",
    "jaraco.classes",
    "jaraco.context",
    "jaraco.functools",
    "SecretStorage",
    "jeepney",
    "pywin32-ctypes",
    "more-itertools",
    "cryptography",
    "pycryptodomex",
    "cffi",
    "pycparser",
    "backports.tarfile",
    "importlib-metadata",
    "lazy-importer",
    "zipp",
    "pywebview",
    "pystray",
    "Pillow",
    "ptyprocess",
    "pywinpty",
    "pyobjc-core",
    "pyobjc-framework-Cocoa",
    "pyobjc-framework-WebKit",
)
DESKTOP_ICON_ASSETS = {
    "png": "tunnelboard.png",
    "ico": "tunnelboard.ico",
    "icns": "tunnelboard.icns",
    "tray_dark": "tray-dark.png",
    "tray_white": "tray-white.png",
}
MACHO_MAGICS = {
    b"\xca\xfe\xba\xbe",
    b"\xca\xfe\xba\xbf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
}
NATIVE_RESOURCE_TARGETS = {
    "macos-arm64": ("darwin", "arm64", "Darwin", "arm64"),
    "macos-x86_64": ("darwin", "amd64", "Darwin", "x86_64"),
    "linux-x86_64": ("linux", "amd64", "Linux", "x86_64"),
    "linux-arm64": ("linux", "arm64", "Linux", "arm64"),
    "windows-x86_64": ("windows", "amd64", "Windows", "x86_64"),
    "windows-arm64": ("windows", "arm64", "Windows", "arm64"),
}

FORBIDDEN_BACKEND_PARTS["macos-x86_64"] = FORBIDDEN_BACKEND_PARTS["macos-arm64"]
FORBIDDEN_BACKEND_PARTS["linux-arm64"] = FORBIDDEN_BACKEND_PARTS["linux-x86_64"]
FORBIDDEN_BACKEND_PARTS["windows-arm64"] = FORBIDDEN_BACKEND_PARTS["windows-x86_64"]


def desktop_build_channel(version: str) -> str:
    """Classify checkout/continuous builds separately from release builds."""
    return (
        "development"
        if version == "dev" or version.startswith("0.0.0-ci.")
        else "release"
    )


def windows_file_version(version: str) -> tuple[int, int, int, int]:
    """Map the public build version to the four numeric Windows version fields."""
    semantic = re.match(r"^(\d+)\.(\d+)\.(\d+)", version)
    if semantic is None:
        return (0, 0, 0, 0)
    build = re.search(r"-ci\.(\d+)(?:[.+-]|$)", version)
    values = (*semantic.groups(), build.group(1) if build else "0")
    major, minor, patch, revision = (
        min(int(value), 65535) for value in values
    )
    return (major, minor, patch, revision)


def write_windows_version_file(path: Path, version: str) -> None:
    """Write the PyInstaller resource that Explorer displays for TunnelBoard.exe."""
    numeric_version = windows_file_version(version)
    path.write_text(
        f"""VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={numeric_version!r},
    prodvers={numeric_version!r},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0),
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', 'TunnelBoard'),
        StringStruct('FileDescription', 'TunnelBoard desktop application'),
        StringStruct('FileVersion', {version!r}),
        StringStruct('InternalName', 'TunnelBoard'),
        StringStruct('OriginalFilename', 'TunnelBoard.exe'),
        StringStruct('ProductName', 'TunnelBoard'),
        StringStruct('ProductVersion', {version!r}),
      ]),
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])]),
  ],
)
""",
        encoding="utf-8",
    )


@dataclass(frozen=True)
class DesktopTarget:
    name: str
    system: str
    machine: str
    image_platform: str
    extension: str
    minimum_system_version: str | None = None

    @classmethod
    def detect(
        cls,
        *,
        system: str | None = None,
        machine: str | None = None,
    ) -> "DesktopTarget":
        detected_system = system or platform.system()
        detected_machine = (machine or platform.machine()).lower()
        normalized_machine = {
            "aarch64": "arm64",
            "amd64": "x86_64",
        }.get(detected_machine, detected_machine)
        values = {
            ("Darwin", "arm64"): cls(
                "macos-arm64",
                "Darwin",
                "arm64",
                "linux/arm64",
                ".dmg",
                MACOS_MINIMUM_VERSION,
            ),
            ("Darwin", "x86_64"): cls(
                "macos-x86_64",
                "Darwin",
                "x86_64",
                "linux/amd64",
                ".dmg",
                MACOS_MINIMUM_VERSION,
            ),
            ("Linux", "x86_64"): cls(
                "linux-x86_64", "Linux", "x86_64", "linux/amd64", ".tar.gz"
            ),
            ("Linux", "arm64"): cls(
                "linux-arm64", "Linux", "arm64", "linux/arm64", ".tar.gz"
            ),
            ("Windows", "x86_64"): cls(
                "windows-x86_64", "Windows", "x86_64", "linux/amd64", ".zip"
            ),
            ("Windows", "arm64"): cls(
                "windows-arm64", "Windows", "arm64", "linux/arm64", ".zip"
            ),
        }
        try:
            return values[(detected_system, normalized_machine)]
        except KeyError as error:
            raise TunnelBoardError(
                f"unsupported desktop build host: {detected_system} {detected_machine}"
            ) from error


def _version_tuple(value: str) -> tuple[int, ...]:
    try:
        parts = tuple(int(part) for part in value.split("."))
    except ValueError as error:
        raise TunnelBoardError(f"invalid system version: {value!r}") from error
    if not parts or any(part < 0 for part in parts):
        raise TunnelBoardError(f"invalid system version: {value!r}")
    return parts + (0,) * max(0, 3 - len(parts))


def validate_native_system_version(
    target: DesktopTarget,
    *,
    system_version: str | None = None,
) -> str | None:
    """Refuse a native build host older than the release compatibility floor."""
    minimum = target.minimum_system_version
    if minimum is None:
        return None
    detected = system_version if system_version is not None else platform.mac_ver()[0]
    if not detected:
        raise TunnelBoardError("could not determine the native macOS build host version")
    if _version_tuple(detected) < _version_tuple(minimum):
        raise TunnelBoardError(
            f"macOS {minimum} or newer is required to build {target.name}"
        )
    return detected


def _macho_minimum_versions(output: str) -> tuple[str, ...]:
    versions: list[str] = []
    command = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith("cmd "):
            command = line.removeprefix("cmd ")
        elif command == "LC_BUILD_VERSION" and line.startswith("minos "):
            versions.append(line.removeprefix("minos ").split()[0])
        elif command == "LC_VERSION_MIN_MACOSX" and line.startswith("version "):
            versions.append(line.removeprefix("version ").split()[0])
    return tuple(versions)


def verify_macos_binary_compatibility(
    bundle: Path,
    target: DesktopTarget,
) -> dict[str, object] | None:
    """Ensure no Mach-O entry silently raises the declared macOS floor."""
    if target.system != "Darwin":
        return None
    minimum = target.minimum_system_version
    if minimum is None:
        raise TunnelBoardError("the macOS target has no minimum system version")
    otool = shutil.which("otool")
    if otool is None:
        raise TunnelBoardError("otool is required to verify the macOS desktop bundle")
    checked: list[dict[str, object]] = []
    resolved_paths: set[Path] = set()
    resolved_bundle = bundle.resolve()
    for item in sorted(bundle.rglob("*")):
        if not item.is_file():
            continue
        try:
            resolved = item.resolve(strict=True)
            if not resolved.is_relative_to(resolved_bundle):
                raise TunnelBoardError(
                    f"bundled file resolves outside the application: {item.name}"
                )
            if resolved in resolved_paths:
                continue
            resolved_paths.add(resolved)
            with resolved.open("rb") as stream:
                magic = stream.read(4)
        except OSError as error:
            raise TunnelBoardError(f"could not inspect bundled file: {item.name}") from error
        if magic not in MACHO_MAGICS:
            continue
        try:
            result = subprocess.run(
                [otool, "-l", str(resolved)],
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as error:
            raise TunnelBoardError("could not execute otool") from error
        if result.returncode != 0:
            raise TunnelBoardError(f"otool could not inspect bundled Mach-O file: {item.name}")
        versions = _macho_minimum_versions(result.stdout)
        if not versions:
            raise TunnelBoardError(
                f"bundled Mach-O file has no macOS deployment target: {item.name}"
            )
        incompatible = [
            version
            for version in versions
            if _version_tuple(version) > _version_tuple(minimum)
        ]
        if incompatible:
            raise TunnelBoardError(
                f"bundled Mach-O file requires macOS {max(incompatible, key=_version_tuple)}: "
                f"{item.name}"
            )
        checked.append(
            {
                "path": item.relative_to(bundle).as_posix(),
                "minimum_versions": list(versions),
            }
        )
    if not checked:
        raise TunnelBoardError("the macOS desktop bundle contains no Mach-O files")
    return {
        "declared_minimum": minimum,
        "mach_o_files": checked,
    }


def read_driver_manifest(directory: Path, target: DesktopTarget) -> dict[str, object]:
    if directory.is_symlink() or not directory.is_dir():
        raise TunnelBoardError("driver image input directory is missing or unsafe")
    manifest_path = directory / "driver-images.manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise TunnelBoardError("driver image input manifest is missing or unsafe")
    try:
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("driver image input manifest is invalid") from error
    entries = parse_catalogue(document)
    if any(entry.image_platform != target.image_platform for entry in entries.values()):
        raise TunnelBoardError("driver images were built for another desktop architecture")
    if set(entries) != set(RELEASE_IMAGE_KINDS):
        raise TunnelBoardError(
            "driver image input must contain every registered driver and the "
            "diagnostics image"
        )
    archive = catalogue_archive(entries)
    verify_archive_file(directory / archive.name, archive)
    normalized = dict(document)
    normalized["host_target"] = target.name
    return normalized


def write_catalogue_module(directory: Path, catalogue: Mapping[str, object]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "_tunnelboard_embedded_catalogue.py"
    target.write_text(
        "\"\"\"Generated immutable desktop driver image trust root.\"\"\"\n\n"
        f"SCHEMA_VERSION = {CATALOGUE_SCHEMA_VERSION}\n"
        f"CATALOGUE = {pprint.pformat(dict(catalogue), sort_dicts=True, width=100)}\n",
        encoding="utf-8",
        newline="\n",
    )
    return target


def generate_icons(
    directory: Path,
    *,
    source_directory: Path | None = None,
) -> dict[str, Path]:
    """Stage the reviewed application and tray artwork without transforming it."""
    source = source_directory or Path(__file__).resolve().parent.parent / "packaging/icons"
    if source.is_symlink() or not source.is_dir():
        raise TunnelBoardError("desktop icon source directory is missing or unsafe")
    directory.mkdir(parents=True, exist_ok=True)
    staged: dict[str, Path] = {}
    for key, name in DESKTOP_ICON_ASSETS.items():
        asset = source / name
        if asset.is_symlink() or not asset.is_file():
            raise TunnelBoardError(f"desktop icon asset is missing or unsafe: {name}")
        target = directory / name
        shutil.copy2(asset, target)
        staged[key] = target
    return staged


def run_checked(
    arguments: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str] | None = None,
) -> None:
    try:
        result = subprocess.run(
            list(arguments),
            cwd=cwd,
            env=dict(environment) if environment is not None else None,
            check=False,
            text=True,
        )
    except OSError as error:
        raise TunnelBoardError(f"could not execute {arguments[0]}") from error
    if result.returncode != 0:
        raise TunnelBoardError(f"command failed with exit code {result.returncode}: {arguments[0]}")


def run_captured(arguments: Sequence[str], *, cwd: Path) -> bytes:
    try:
        result = subprocess.run(
            list(arguments),
            cwd=cwd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        raise TunnelBoardError(f"could not execute {arguments[0]}") from error
    if result.returncode != 0:
        raise TunnelBoardError(
            f"command failed with exit code {result.returncode}: {arguments[0]}"
        )
    return result.stdout


def remove_linux_bundle_rpaths(bundle: Path, target: DesktopTarget) -> int:
    """Remove build-host search paths from ELF files in a Linux release bundle."""
    if target.system != "Linux":
        return 0
    patchelf = shutil.which("patchelf")
    if patchelf is None:
        raise TunnelBoardError("patchelf is required for Linux desktop packaging")
    readelf = shutil.which("readelf")
    if readelf is None:
        raise TunnelBoardError("readelf is required for Linux desktop packaging")
    changed = 0
    for candidate in sorted(bundle.rglob("*")):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            with candidate.open("rb") as stream:
                is_elf = stream.read(4) == b"\x7fELF"
        except OSError as error:
            raise TunnelBoardError(
                f"could not inspect bundled Linux file: {candidate.name}"
            ) from error
        if not is_elf:
            continue
        dynamic = run_captured([readelf, "--dynamic", str(candidate)], cwd=bundle)
        if b"(RPATH)" not in dynamic and b"(RUNPATH)" not in dynamic:
            continue
        current = run_captured(
            [patchelf, "--print-rpath", str(candidate)], cwd=bundle
        ).decode("utf-8").strip()
        search_paths = current.split(":") if current else []
        retained = [path for path in search_paths if path.startswith("$ORIGIN")]
        if retained == search_paths:
            continue
        if retained:
            run_checked(
                [patchelf, "--set-rpath", ":".join(retained), str(candidate)],
                cwd=bundle,
            )
        else:
            run_checked([patchelf, "--remove-rpath", str(candidate)], cwd=bundle)
        remaining = run_captured(
            [patchelf, "--print-rpath", str(candidate)], cwd=bundle
        ).decode("utf-8").strip()
        if any(
            not path.startswith("$ORIGIN")
            for path in remaining.split(":")
            if path
        ):
            raise TunnelBoardError(
                f"bundled Linux file retains a build-host search path: {candidate.name}"
            )
        changed += 1
    return changed


# The libraries the interface loads from the system. The native packages depend on
# them, so everything they pull in is already on the machine.
LINUX_SYSTEM_GUI_LIBRARIES = (
    "libgtk-3.so.0",
    "libwebkit2gtk-4.1.so.0",
    "libayatana-appindicator3.so.1",
)
# GTK plug-ins and data PyInstaller collects beside those libraries, with the start-up
# hooks that point GTK at them.
LINUX_SYSTEM_GUI_DATA = ("etc/", "gio_modules/", "lib/gdk-pixbuf/", "share/")
LINUX_SYSTEM_GUI_HOOKS = frozenset(
    {"pyi_rth_gdkpixbuf", "pyi_rth_gio", "pyi_rth_glib", "pyi_rth_gtk"}
)
# Python's own TLS module needs these whether or not a GTK plug-in also does.
LINUX_PYTHON_LIBRARIES = frozenset({"libcrypto.so.3", "libssl.so.3"})
_LDD_ENTRY_RE = re.compile(r"^\s*(?P<name>\S+) => (?P<path>/\S+) \(0x[0-9a-f]+\)$")
_LDCONFIG_ENTRY_RE = re.compile(r"^\s*(?P<name>\S+) \(.*\) => (?P<path>/\S+)$")


def linux_system_library_names(
    entries: Iterable[tuple[str, str, str]],
    runner: Callable[..., bytes] = run_captured,
) -> frozenset[str]:
    """Every library the system's GTK and WebKit load, by the name they load it with.

    `entries` are the collected binaries; the GTK plug-ins among them are not bundled
    either, so neither is what only they need.

    WebKitGTK cannot be bundled, because it starts helper programs from fixed system
    paths. A bundled copy of a library it shares, built on an older distribution, then
    replaces the newer one it was linked against and the interface does not open.
    """
    ldconfig = shutil.which("ldconfig", path=f"{os.environ.get('PATH', '')}:/usr/sbin:/sbin")
    ldd = shutil.which("ldd")
    if ldconfig is None or ldd is None:
        raise TunnelBoardError("ldconfig and ldd are required for Linux desktop packaging")
    root = Path("/")
    known: dict[str, str] = {}
    for line in runner([ldconfig, "-p"], cwd=root).decode("utf-8").splitlines():
        entry = _LDCONFIG_ENTRY_RE.match(line)
        if entry is not None:
            known.setdefault(entry["name"], entry["path"])

    def needed_by(path: str) -> set[str]:
        lines = runner([ldd, path], cwd=root).decode("utf-8").splitlines()
        return {entry["name"] for line in lines if (entry := _LDD_ENTRY_RE.match(line))}

    names: set[str] = set()
    for destination, source, _kind in entries:
        if destination.startswith(LINUX_SYSTEM_GUI_DATA):
            names |= needed_by(source)
    names -= LINUX_PYTHON_LIBRARIES
    for library in LINUX_SYSTEM_GUI_LIBRARIES:
        if library not in known:
            raise TunnelBoardError(f"{library} is required for Linux desktop packaging")
        names |= {library, *needed_by(known[library])}
    return frozenset(names)


def bundled_linux_entries(
    entries: Iterable[tuple[str, str, str]], system_libraries: frozenset[str]
) -> list[tuple[str, str, str]]:
    """Drop collected files that belong to the system's GTK and WebKit."""
    return [
        entry
        for entry in entries
        if entry[0] not in system_libraries
        and not entry[0].startswith(LINUX_SYSTEM_GUI_DATA)
        and entry[0] not in LINUX_SYSTEM_GUI_HOOKS
    ]


def prepare_native_routing_resources(
    *,
    root: Path,
    output_directory: Path,
    target: DesktopTarget,
    commit: str,
    sing_box_version: str,
    fetcher: Fetcher = url_fetcher,
) -> dict[str, object]:
    """Build the target service and stage one verified official sing-box binary."""
    try:
        goos, goarch, release_system, release_machine = NATIVE_RESOURCE_TARGETS[target.name]
    except KeyError as error:
        raise TunnelBoardError(f"unsupported native routing target: {target.name}") from error
    if output_directory.exists():
        raise TunnelBoardError("native routing resource output already exists")
    output_directory.mkdir(parents=True, mode=0o700)
    service_name = (
        "tunnelboard-routing-service.exe"
        if target.system == "Windows"
        else "tunnelboard-routing-service"
    )
    sing_box_name = "sing-box.exe" if target.system == "Windows" else "sing-box"
    service_path = output_directory / service_name
    sing_box_path = output_directory / sing_box_name

    asset = release_asset(
        sing_box_version,
        system=release_system,
        machine=release_machine,
    )
    sing_box_binary = extract_binary(asset, fetcher(asset.url))
    sing_box_path.write_bytes(sing_box_binary)
    if target.system != "Windows":
        sing_box_path.chmod(0o755)
    sing_box_sha256 = file_sha256(sing_box_path)

    environment = dict(os.environ)
    environment.update({"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"})
    ldflags = " ".join(
        (
            "-s",
            "-w",
            f"-X github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo.Commit={commit}",
            f"-X github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo.SingBoxVersion={sing_box_version}",
            f"-X github.com/jhenrique09/tunnelboard/routing-service/internal/buildinfo.SingBoxSHA256={sing_box_sha256}",
        )
    )
    run_checked(
        [
            "go",
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags",
            ldflags,
            "-o",
            str(service_path),
            "./cmd/tunnelboard-routing-service",
        ],
        cwd=root / "routing-service",
        environment=environment,
    )
    if not service_path.is_file() or service_path.is_symlink():
        raise TunnelBoardError("the native routing-service build produced no executable")
    if target.system != "Windows":
        service_path.chmod(0o755)

    service_target = f"{goos}/{goarch}"
    catalogue: dict[str, object] = {
        "schema_version": 1,
        "service_protocol_version": SERVICE_PROTOCOL_VERSION,
        "target": service_target,
        "source_commit": commit,
        "routing_service": {
            "name": "TunnelBoard Routing Service",
            "filename": service_name,
            "version": SERVICE_VERSION,
            "target": service_target,
            "size": service_path.stat().st_size,
            "sha256": file_sha256(service_path),
        },
        "sing_box": {
            "name": "sing-box",
            "filename": sing_box_name,
            "version": sing_box_version,
            "target": service_target,
            "size": sing_box_path.stat().st_size,
            "sha256": sing_box_sha256,
            "release_asset": asset.name,
            "release_asset_sha256": asset.sha256,
        },
    }
    write_json(output_directory / "routing-service.manifest.json", catalogue)
    return catalogue


def inventory(directory: Path) -> list[dict[str, object]]:
    result = []
    for item in sorted(directory.rglob("*")):
        if item.is_file() and not item.is_symlink():
            result.append(
                {
                    "path": item.relative_to(directory).as_posix(),
                    "size": item.stat().st_size,
                    "sha256": file_sha256(item),
                }
            )
    return result


def inventory_sha256(entries: Sequence[Mapping[str, object]]) -> str:
    """Digest a bundle inventory in a canonical JSON form."""
    encoded = json.dumps(list(entries), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def native_package_manifest(
    *,
    version: str,
    channel: str,
    commit: str,
    target: str,
    bundle_inventory: Sequence[Mapping[str, object]],
    package: Mapping[str, object],
) -> dict[str, object]:
    """Describe one native package by the bundle it contains.

    Each CI job builds its own bundle, so the portable archive published for a
    target can come from another job than an RPM. The manifest therefore names
    the digest of the packaged bundle inventory, not an archive file.
    """
    return {
        "schema_version": 2,
        "version": version,
        "channel": channel,
        "source_commit": commit,
        "target": target,
        "payload_inventory_sha256": inventory_sha256(bundle_inventory),
        "payload_files": len(bundle_inventory),
        "package": dict(package),
    }


def sbom_document(version: str) -> dict[str, object]:
    components = []
    for name in DESKTOP_COMPONENTS:
        if name == "tunnelboard":
            # The installed distribution keeps the placeholder from
            # pyproject.toml; the release version is the one being built.
            components.append({"type": "library", "name": name, "version": version})
            continue
        try:
            component_version = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            continue
        components.append(
            {"type": "library", "name": name, "version": component_version}
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "TunnelBoard", "version": version}},
        "components": components,
    }


def generate_dmg_background(path: Path, *, mark_path: Path) -> None:
    """Render the restrained Finder background from the reviewed brand mark."""
    from PIL import Image, ImageDraw

    if mark_path.is_symlink() or not mark_path.is_file():
        raise TunnelBoardError("reviewed DMG brand mark is missing or unsafe")
    background = Image.new("RGB", (660, 420), "#E8EEF7")
    draw = ImageDraw.Draw(background)
    draw.rounded_rectangle(
        (24, 24, 636, 396),
        radius=20,
        fill="#F8FAFC",
        outline="#CBD5E1",
        width=2,
    )
    for x in range(48, 636, 32):
        draw.line((x, 48, x, 372), fill="#E2E8F0", width=1)
    for y in range(52, 380, 32):
        draw.line((40, y, 620, y), fill="#E2E8F0", width=1)

    with Image.open(mark_path) as source_mark:
        mark = source_mark.convert("RGBA")
    mark.thumbnail((76, 76), Image.Resampling.LANCZOS)
    watermark = Image.new("RGBA", mark.size)
    watermark.alpha_composite(mark)
    watermark.putalpha(mark.getchannel("A").point(lambda value: value * 44 // 255))
    background.paste(watermark, ((660 - mark.width) // 2, 54), watermark)

    route_y = 222
    draw.line((244, route_y, 416, route_y), fill="#38BDF8", width=5)
    draw.line((330, route_y, 416, route_y), fill="#2DD4BF", width=5)
    draw.polygon(
        ((416, route_y), (396, route_y - 13), (396, route_y + 13)),
        fill="#22C55E",
    )
    draw.ellipse((318, route_y - 8, 334, route_y + 8), fill="#2DD4BF")
    background.save(path, format="PNG", optimize=True)


def _package_zip_directory(source: Path, artifact: Path) -> None:
    ditto = shutil.which("ditto")
    if ditto:
        run_checked(
            [ditto, "-c", "-k", "--sequesterRsrc", "--keepParent", str(source), str(artifact)],
            cwd=source.parent,
        )
        return
    with zipfile.ZipFile(artifact, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(source.rglob("*")):
            if item.is_file():
                archive.write(item, (Path(source.name) / item.relative_to(source)).as_posix())


def _package_macos_dmg(source: Path, artifact: Path, *, root: Path) -> None:
    try:
        from dmgbuild import build_dmg
    except ImportError as error:
        raise TunnelBoardError(
            "the macOS packaging dependency dmgbuild is unavailable"
        ) from error
    with tempfile.TemporaryDirectory(prefix="tunnelboard-dmg-") as temporary:
        staging = Path(temporary)
        background = staging / "TunnelBoard.png"
        generate_dmg_background(
            background,
            mark_path=root / "packaging/icons/source/master-mark-transparent-512.png",
        )
        try:
            build_dmg(
                str(artifact),
                "TunnelBoard",
                settings={
                    "format": "UDZO",
                    "filesystem": "APFS",
                    "files": [str(source)],
                    "symlinks": {"Applications": "/Applications"},
                    "icon": str(root / "packaging/icons/tunnelboard.icns"),
                    "background": str(background),
                    "icon_locations": {
                        "TunnelBoard.app": (170, 222),
                        "Applications": (490, 222),
                    },
                    "window_rect": ((100, 100), (660, 420)),
                    "default_view": "icon-view",
                    "arrange_by": None,
                    "show_icon_preview": False,
                    "show_status_bar": False,
                    "show_tab_view": False,
                    "show_toolbar": False,
                    "show_pathbar": False,
                    "show_sidebar": False,
                    "text_size": 13,
                    "icon_size": 112,
                },
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise TunnelBoardError(
                "dmgbuild could not create the macOS disk image"
            ) from error
        if artifact.is_symlink() or not artifact.is_file():
            raise TunnelBoardError("dmgbuild did not produce the expected disk image")


def package_directory(
    source: Path,
    artifact: Path,
    target: DesktopTarget,
    *,
    root: Path | None = None,
) -> None:
    if target.system == "Linux":
        with tarfile.open(artifact, "w:gz", format=tarfile.PAX_FORMAT) as archive:
            archive.add(source, arcname=source.name, recursive=True)
        return
    if target.system == "Darwin":
        if root is None:
            raise TunnelBoardError("the project root is required to build the macOS DMG")
        _package_macos_dmg(source, artifact, root=root)
        return
    _package_zip_directory(source, artifact)


def add_linux_portable_uninstaller(bundle: Path, target: DesktopTarget) -> Path | None:
    """Add a self-removing helper only to the portable Linux application tree."""
    if target.system != "Linux":
        return None
    uninstaller = bundle / "uninstall-tunnelboard"
    if uninstaller.exists():
        raise TunnelBoardError("portable uninstaller path is already occupied")
    uninstaller.write_text(
        """#!/bin/sh
set -eu

bundle_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
case "$bundle_root" in
  /|/usr|/opt|/home|"${HOME:-/nonexistent}")
    echo "Refusing to remove an unsafe application directory: $bundle_root" >&2
    exit 1
    ;;
esac
if [ "$(basename -- "$bundle_root")" != "TunnelBoard" ] || \
   [ ! -x "$bundle_root/TunnelBoard" ] || \
   [ ! -x "$bundle_root/_internal/native/routing-service/tunnelboard-routing-service" ]; then
  echo "This is not a verified TunnelBoard portable application directory." >&2
  exit 1
fi

"$bundle_root/TunnelBoard" --uninstall-cleanup-runtime
/usr/bin/pkexec \
  "$bundle_root/_internal/native/routing-service/tunnelboard-routing-service" \
  uninstall-package
cd /
rm -rf -- "$bundle_root"
""",
        encoding="utf-8",
        newline="\n",
    )
    uninstaller.chmod(0o755)
    return uninstaller


@dataclass(frozen=True)
class ArchiveInventory:
    """Names and selected file contents read from one pass over an archive."""

    names: list[str]
    file_names: list[str]
    entries: dict[str, bytes]

    def entry(self, name: str) -> bytes:
        try:
            return self.entries[name.replace("\\", "/")]
        except KeyError as error:
            raise TunnelBoardError(f"desktop artifact is missing {Path(name).name}") from error


def _archive_entry_wanted(name: str) -> bool:
    normalized = name.replace("\\", "/").strip("/")
    return (
        normalized.endswith("driver-images.manifest.json")
        or "/native/routing-service/" in f"/{normalized}/"
        or normalized.endswith("TunnelBoard.app/Contents/Info.plist")
    )


def read_archive_inventory(artifact: Path) -> ArchiveInventory:
    """Open the release archive once and keep only the entries verification reads."""
    names: list[str] = []
    file_names: list[str] = []
    entries: dict[str, bytes] = {}
    if artifact.name.endswith(".tar.gz"):
        with tarfile.open(artifact, "r|gz") as archive:
            for member in archive:
                names.append(member.name)
                if not member.isfile():
                    continue
                file_names.append(member.name)
                if _archive_entry_wanted(member.name):
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise TunnelBoardError(
                            f"desktop artifact resource is unreadable: {Path(member.name).name}"
                        )
                    entries[member.name.replace("\\", "/")] = stream.read()
        return ArchiveInventory(names, file_names, entries)
    with zipfile.ZipFile(artifact) as archive:
        for entry in archive.infolist():
            names.append(entry.filename)
            if (
                entry.is_dir()
                or stat.S_ISLNK(entry.external_attr >> 16)
                or Path(entry.filename).name.startswith("._")
            ):
                continue
            file_names.append(entry.filename)
            if _archive_entry_wanted(entry.filename):
                entries[entry.filename.replace("\\", "/")] = archive.read(entry)
    return ArchiveInventory(names, file_names, entries)


def _verify_archive_artifact(
    artifact: Path,
    target: DesktopTarget,
    *,
    expected_sha256: str | None = None,
) -> dict[str, object]:
    if artifact.is_symlink() or not artifact.is_file():
        raise TunnelBoardError("desktop artifact is missing or unsafe")
    inventory = read_archive_inventory(artifact)
    names = inventory.names
    raw_names = [name.replace("\\", "/") for name in names]
    if any(
        name.startswith("/")
        or re.match(r"^[A-Za-z]:", name)
        or ".." in Path(name).parts
        for name in raw_names
    ):
        raise TunnelBoardError("desktop artifact contains an unsafe path")
    normalized = [name.strip("/") for name in raw_names]
    normalized_to_raw = {
        normalized_name: raw_name
        for normalized_name, raw_name in zip(normalized, raw_names)
    }
    lowered_parts = {part.lower() for name in normalized for part in Path(name).parts}
    if lowered_parts.intersection(FORBIDDEN_MODULE_PARTS):
        raise TunnelBoardError("desktop artifact contains an HTTP application framework")
    backend_parts = FORBIDDEN_BACKEND_PARTS[target.name]
    if any(
        part in backend_parts
        or part.startswith("_tkinter.")
        for part in lowered_parts
    ):
        raise TunnelBoardError(
            "desktop artifact contains an unused GUI backend or unapproved backend"
        )
    for name in normalized:
        candidate = Path(name)
        if candidate.suffix.lower() in SENSITIVE_SUFFIXES or candidate.name == "clients.json":
            raise TunnelBoardError(f"desktop artifact contains forbidden mutable data: {candidate.name}")
    required_suffixes = {
        "web/build/index.html",
        "templates/driver-compose.yaml.tmpl",
        "templates/sing-box.json.tmpl",
        "clients.example.json",
        "docs/QUICK_START.md",
        "driver-images.manifest.json",
        "licenses/THIRD_PARTY_NOTICES.txt",
    }
    for suffix in required_suffixes:
        if not any(name.endswith(suffix) for name in normalized):
            raise TunnelBoardError(f"desktop artifact is missing {suffix}")
    driver_manifests = [
        name
        for name in inventory.file_names
        if name.replace("\\", "/").strip("/").endswith("driver-images.manifest.json")
    ]
    if not driver_manifests:
        raise TunnelBoardError("desktop artifact is missing driver-images.manifest.json")
    try:
        driver_catalogue = parse_catalogue(
            json.loads(inventory.entry(driver_manifests[0]))
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("desktop artifact driver image manifest is invalid") from error
    for kind in RELEASE_IMAGE_KINDS:
        if kind not in driver_catalogue:
            raise TunnelBoardError(f"desktop artifact is missing the {kind} image")
    image_archive = catalogue_archive(driver_catalogue)
    if not any(
        name.endswith(f"driver-images/{image_archive.name}") for name in normalized
    ):
        raise TunnelBoardError("desktop artifact is missing the driver image archive")
    expected_service_name = (
        "tunnelboard-routing-service.exe"
        if target.system == "Windows"
        else "tunnelboard-routing-service"
    )
    expected_sing_box_name = "sing-box.exe" if target.system == "Windows" else "sing-box"
    expected_native_names = {
        expected_service_name,
        expected_sing_box_name,
        "routing-service.manifest.json",
    }
    # Normalize first: a backslash inside an f-string expression needs 3.12.
    normalized_names = [
        name.replace("\\", "/").strip("/") for name in inventory.file_names
    ]
    native_entries = [
        name for name in normalized_names if "/native/routing-service/" in f"/{name}/"
    ]
    if len(native_entries) != 3 or {Path(name).name for name in native_entries} != expected_native_names:
        raise TunnelBoardError(
            "desktop artifact must contain exactly one target routing service, sing-box, and catalogue "
            f"(found {len(native_entries)}: {', '.join(sorted(Path(name).name for name in native_entries))})"
        )
    manifest_name = next(
        name for name in native_entries if Path(name).name == "routing-service.manifest.json"
    )
    try:
        native_catalogue = json.loads(
            inventory.entry(normalized_to_raw[manifest_name])
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("desktop artifact routing-service catalogue is invalid") from error
    goos, goarch, _release_system, _release_machine = NATIVE_RESOURCE_TARGETS[target.name]
    expected_native_target = f"{goos}/{goarch}"
    if (
        not isinstance(native_catalogue, dict)
        or native_catalogue.get("schema_version") != 1
        or native_catalogue.get("service_protocol_version") != SERVICE_PROTOCOL_VERSION
        or native_catalogue.get("target") != expected_native_target
    ):
        raise TunnelBoardError("desktop artifact routing-service catalogue does not match the target")
    for key, filename in (
        ("routing_service", expected_service_name),
        ("sing_box", expected_sing_box_name),
    ):
        entry = native_catalogue.get(key)
        resource_name = next(name for name in native_entries if Path(name).name == filename)
        contents = inventory.entry(normalized_to_raw[resource_name])
        if (
            not isinstance(entry, dict)
            or entry.get("filename") != filename
            or entry.get("target") != expected_native_target
            or entry.get("size") != len(contents)
            or entry.get("sha256") != hashlib.sha256(contents).hexdigest()
        ):
            raise TunnelBoardError(f"desktop artifact {key} resource does not match its catalogue")
    if native_catalogue["routing_service"].get("version") != SERVICE_VERSION:
        raise TunnelBoardError("desktop artifact routing-service version is incompatible")
    minimum_system_version = None
    if target.system == "Darwin":
        plist_names = [
            name for name in normalized if name.endswith("TunnelBoard.app/Contents/Info.plist")
        ]
        if len(plist_names) != 1:
            raise TunnelBoardError("desktop artifact must contain one macOS Info.plist")
        try:
            info_plist = plistlib.loads(
                inventory.entry(normalized_to_raw[plist_names[0]])
            )
        except (TunnelBoardError, plistlib.InvalidFileException, ValueError) as error:
            raise TunnelBoardError("desktop artifact contains an invalid macOS Info.plist") from error
        minimum_system_version = info_plist.get("LSMinimumSystemVersion")
        if minimum_system_version != target.minimum_system_version:
            raise TunnelBoardError(
                "desktop artifact macOS minimum version does not match the target"
            )
    executable_suffix = (
        "TunnelBoard.app/Contents/MacOS/TunnelBoard"
        if target.system == "Darwin"
        else "TunnelBoard/TunnelBoard.exe"
        if target.system == "Windows"
        else "TunnelBoard/TunnelBoard"
    )
    if not any(name.endswith(executable_suffix) for name in normalized):
        raise TunnelBoardError("desktop artifact is missing its executable")
    digest = file_sha256(artifact)
    if expected_sha256 is not None and digest != expected_sha256:
        raise TunnelBoardError("desktop artifact SHA-256 does not match the build manifest")
    result = {
        "artifact": artifact.name,
        "target": target.name,
        "size": artifact.stat().st_size,
        "sha256": digest,
        "entries": len(normalized),
    }
    if minimum_system_version is not None:
        result["minimum_system_version"] = minimum_system_version
    return result


@contextmanager
def mounted_dmg(artifact: Path) -> Iterator[Path]:
    hdiutil = shutil.which("hdiutil")
    if hdiutil is None:
        raise TunnelBoardError("hdiutil is required to verify a macOS DMG")
    output = run_captured(
        [
            hdiutil,
            "attach",
            "-plist",
            "-readonly",
            "-nobrowse",
            "-noverify",
            str(artifact),
        ],
        cwd=artifact.parent,
    )
    mount_points: list[str] = []
    devices: list[str] = []
    try:
        document = plistlib.loads(output)
        for entity in document.get("system-entities", []):
            if not isinstance(entity, dict):
                continue
            if entity.get("mount-point"):
                mount_points.append(str(entity["mount-point"]))
            elif entity.get("dev-entry"):
                devices.append(str(entity["dev-entry"]))
    except (AttributeError, plistlib.InvalidFileException, ValueError) as error:
        raise TunnelBoardError("hdiutil returned an invalid DMG mount description") from error
    if len(mount_points) != 1:
        # The image is attached even though its layout is wrong: detach what
        # hdiutil reported so a failed verification does not leave it mounted.
        for attached in mount_points or devices[:1]:
            try:
                run_checked([hdiutil, "detach", attached], cwd=artifact.parent)
            except TunnelBoardError:
                pass
        raise TunnelBoardError("the DMG did not mount at exactly one location")
    mount_point = Path(mount_points[0])
    try:
        yield mount_point
    finally:
        run_checked([hdiutil, "detach", str(mount_point)], cwd=artifact.parent)


def _verify_dmg_artifact(
    artifact: Path,
    target: DesktopTarget,
    *,
    expected_sha256: str | None,
) -> dict[str, object]:
    with mounted_dmg(artifact) as mount_point:
        expected_layout = {
            ".DS_Store",
            ".VolumeIcon.icns",
            ".background.png",
            "Applications",
            "TunnelBoard.app",
        }
        actual_layout = {item.name for item in mount_point.iterdir()}
        if actual_layout != expected_layout:
            raise TunnelBoardError("macOS DMG layout does not match the reviewed inventory")
        applications = mount_point / "Applications"
        if not applications.is_symlink() or os.readlink(applications) != "/Applications":
            raise TunnelBoardError("macOS DMG Applications item is not the expected shortcut")
        app = mount_point / "TunnelBoard.app"
        if app.is_symlink() or not app.is_dir():
            raise TunnelBoardError("macOS DMG application is missing or unsafe")
        background = mount_point / ".background.png"
        if background.is_symlink() or not background.is_file():
            raise TunnelBoardError("macOS DMG branded background is missing or unsafe")
        try:
            from PIL import Image

            with Image.open(background) as image:
                if image.format != "PNG" or image.size != (660, 420):
                    raise TunnelBoardError("macOS DMG branded background is invalid")
        except OSError as error:
            raise TunnelBoardError("macOS DMG branded background is invalid") from error
        try:
            from ds_store import DSStore

            with DSStore.open(str(mount_point / ".DS_Store"), "r") as store:
                finder_entries = {
                    (entry.filename, entry.code): entry.value for entry in store
                }
        except (ImportError, OSError, ValueError) as error:
            raise TunnelBoardError("macOS DMG Finder metadata is invalid") from error
        browser = finder_entries.get((".", b"bwsp"))
        icon_view = finder_entries.get((".", b"icvp"))
        if (
            not isinstance(browser, dict)
            or browser.get("WindowBounds") != "{{100, 100}, {660, 420}}"
            or browser.get("ShowToolbar") is not False
            or browser.get("ShowStatusBar") is not False
            or not isinstance(icon_view, dict)
            or icon_view.get("backgroundType") != 2
            or icon_view.get("iconSize") != 112.0
            or icon_view.get("textSize") != 13.0
            or finder_entries.get(("TunnelBoard.app", b"Iloc")) != (170, 222)
            or finder_entries.get(("Applications", b"Iloc")) != (490, 222)
        ):
            raise TunnelBoardError(
                "macOS DMG Finder layout does not match the reviewed design"
            )
        with tempfile.TemporaryDirectory(prefix="tunnelboard-dmg-verification-") as temporary:
            verification_archive = Path(temporary) / "TunnelBoard.zip"
            _package_zip_directory(app, verification_archive)
            result = _verify_archive_artifact(verification_archive, target)

    digest = file_sha256(artifact)
    if expected_sha256 is not None and digest != expected_sha256:
        raise TunnelBoardError("desktop artifact SHA-256 does not match the build manifest")
    result.update(
        {
            "artifact": artifact.name,
            "size": artifact.stat().st_size,
            "sha256": digest,
            "dmg_layout": sorted(expected_layout),
        }
    )
    return result


def verify_artifact(
    artifact: Path,
    target: DesktopTarget,
    *,
    expected_sha256: str | None = None,
) -> dict[str, object]:
    if artifact.is_symlink() or not artifact.is_file():
        raise TunnelBoardError("desktop artifact is missing or unsafe")
    if target.system == "Darwin":
        if artifact.suffix.lower() != ".dmg":
            raise TunnelBoardError("macOS desktop artifacts must use the DMG format")
        return _verify_dmg_artifact(
            artifact,
            target,
            expected_sha256=expected_sha256,
        )
    return _verify_archive_artifact(
        artifact,
        target,
        expected_sha256=expected_sha256,
    )


def write_checksums(path: Path, entries: Iterable[tuple[str, str]]) -> None:
    """Write a ``sha256sum -c`` file with LF line endings on every build host.

    Text mode on Windows would write CRLF, which ``sha256sum -c`` elsewhere
    reads as part of the file name.
    """
    path.write_bytes(
        "".join(f"{digest}  {name}\n" for digest, name in entries).encode("utf-8")
    )


def write_json(path: Path, document: object) -> None:
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def unique_bundle_files(bundle: Path, filename: str) -> list[Path]:
    root = bundle.resolve()
    matches: dict[Path, Path] = {}
    for candidate in bundle.rglob(filename):
        if not candidate.is_file():
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as error:
            raise TunnelBoardError(f"could not resolve bundled resource: {filename}") from error
        if not resolved.is_relative_to(root):
            raise TunnelBoardError(f"bundled resource resolves outside the application: {filename}")
        matches[resolved] = resolved
    return sorted(matches)


def embedded_native_catalogue(bundle: Path) -> tuple[Path, dict[str, object]]:
    catalogues = unique_bundle_files(bundle, "routing-service.manifest.json")
    if len(catalogues) != 1:
        raise TunnelBoardError(
            "the desktop bundle must contain one routing-service catalogue "
            f"(found {len(catalogues)})"
        )
    try:
        document = json.loads(catalogues[0].read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise TunnelBoardError("the embedded routing-service catalogue is invalid") from error
    if not isinstance(document, dict):
        raise TunnelBoardError("the embedded routing-service catalogue is invalid")
    return catalogues[0], document


def refresh_embedded_native_hashes(
    bundle: Path,
    target: DesktopTarget,
    *,
    authenticode_verified: bool = False,
) -> dict[str, object]:
    """Refresh catalogue metadata after native signing changes executable bytes.

    ``authenticode: verified`` makes the Windows installer require a valid
    signature on the staged service, so it is recorded only after ``signtool
    verify`` accepted it; an unsigned build drops the field.
    """
    catalogue_path, catalogue = embedded_native_catalogue(bundle)
    service_name = "tunnelboard-routing-service.exe" if target.system == "Windows" else "tunnelboard-routing-service"
    sing_box_name = "sing-box.exe" if target.system == "Windows" else "sing-box"
    for key, filename in (("routing_service", service_name), ("sing_box", sing_box_name)):
        matches = unique_bundle_files(bundle, filename)
        if len(matches) != 1:
            raise TunnelBoardError(f"the desktop bundle must contain one {filename}")
        entry = catalogue.get(key)
        if not isinstance(entry, dict):
            raise TunnelBoardError("the embedded routing-service catalogue is invalid")
        entry["size"] = matches[0].stat().st_size
        entry["sha256"] = file_sha256(matches[0])
        if key == "routing_service":
            if target.system == "Windows" and authenticode_verified:
                entry["authenticode"] = "verified"
            else:
                entry.pop("authenticode", None)
    write_json(catalogue_path, catalogue)

    for build_info_path in bundle.rglob("build-info.json"):
        try:
            build_info = json.loads(build_info_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(build_info, dict):
            build_info["routing_service_sha256"] = catalogue["routing_service"]["sha256"]
            build_info["sing_box_sha256"] = catalogue["sing_box"]["sha256"]
            write_json(build_info_path, build_info)
    for sbom_path in bundle.rglob("sbom.json"):
        try:
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(sbom, dict) or not isinstance(sbom.get("components"), list):
            continue
        for component in sbom["components"]:
            if not isinstance(component, dict):
                continue
            key = (
                "routing_service"
                if component.get("name") == "TunnelBoard Routing Service"
                else "sing_box"
                if component.get("name") == "sing-box"
                else None
            )
            if key:
                component["hashes"] = [
                    {"alg": "SHA-256", "content": catalogue[key]["sha256"]}
                ]
        write_json(sbom_path, sbom)
    return catalogue


def sign_bundle(
    bundle: Path,
    target: DesktopTarget,
    *,
    unsigned: bool,
    root: Path,
) -> bool:
    if unsigned or target.system == "Linux":
        return False
    if target.system == "Darwin":
        identity = os.environ.get("TUNNELBOARD_CODESIGN_IDENTITY")
        if not identity:
            raise TunnelBoardError("TUNNELBOARD_CODESIGN_IDENTITY is required for a signed macOS build")
        run_checked(
            [
                "codesign",
                "--force",
                "--deep",
                "--options",
                "runtime",
                "--timestamp",
                "--entitlements",
                str(root / "packaging/macos/tunnelboard.entitlements"),
                "--sign",
                identity,
                str(bundle),
            ],
            cwd=root,
        )
        refresh_embedded_native_hashes(bundle, target)
        run_checked(
            [
                "codesign",
                "--force",
                "--options",
                "runtime",
                "--timestamp",
                "--entitlements",
                str(root / "packaging/macos/tunnelboard.entitlements"),
                "--sign",
                identity,
                str(bundle),
            ],
            cwd=root,
        )
        run_checked(["codesign", "--verify", "--deep", "--strict", str(bundle)], cwd=root)
        return True
    signtool = windows_signtool()
    candidates = sorted(
        path
        for path in bundle.rglob("*")
        if path.is_file() and path.suffix.lower() in {".dll", ".exe"}
    )
    if not candidates or bundle / "TunnelBoard.exe" not in candidates:
        raise TunnelBoardError("the Windows bundle contains no signable executable")
    service_candidates = [candidate for candidate in candidates if candidate.name == "tunnelboard-routing-service.exe"]
    if len(service_candidates) != 1:
        raise TunnelBoardError("the Windows bundle must contain one native routing service")
    ordered_candidates = [service_candidates[0], *[candidate for candidate in candidates if candidate != service_candidates[0] and candidate.name != "sing-box.exe"]]
    for index, candidate in enumerate(ordered_candidates):
        run_checked(
            [
                signtool,
                "sign",
                "/fd",
                "SHA256",
                "/td",
                "SHA256",
                "/tr",
                "http://timestamp.digicert.com",
                "/a",
                str(candidate),
            ],
            cwd=root,
        )
        run_checked([signtool, "verify", "/pa", str(candidate)], cwd=root)
        if index == 0:
            # The service was signed and its signature verified just above.
            refresh_embedded_native_hashes(bundle, target, authenticode_verified=True)
    return True


def windows_signtool() -> str:
    direct = shutil.which("signtool") or shutil.which("signtool.exe")
    if direct is not None:
        return direct
    program_files = os.environ.get("ProgramFiles(x86)")
    if program_files:
        kits = Path(program_files) / "Windows Kits/10/bin"
        candidates = sorted(
            (*kits.glob("*/arm64/signtool.exe"), *kits.glob("*/x64/signtool.exe")),
            reverse=True,
        )
        if candidates:
            return str(candidates[0])
    raise TunnelBoardError("Windows signtool is unavailable")


def sign_macos_disk_image(
    artifact: Path,
    target: DesktopTarget,
    *,
    signed: bool,
    root: Path,
) -> None:
    if target.system != "Darwin" or not signed:
        return
    identity = os.environ.get("TUNNELBOARD_CODESIGN_IDENTITY")
    if not identity:
        raise TunnelBoardError("TUNNELBOARD_CODESIGN_IDENTITY is required for a signed macOS build")
    run_checked(
        ["codesign", "--force", "--timestamp", "--sign", identity, str(artifact)],
        cwd=root,
    )
    run_checked(["codesign", "--verify", "--verbose=2", str(artifact)], cwd=root)


def notarize_artifact(
    artifact: Path,
    target: DesktopTarget,
    *,
    signed: bool,
) -> bool:
    if target.system != "Darwin" or not signed:
        return False
    profile = os.environ.get("TUNNELBOARD_NOTARY_KEYCHAIN_PROFILE")
    key_path_value = os.environ.get("TUNNELBOARD_NOTARY_KEY_PATH")
    key_id = os.environ.get("TUNNELBOARD_NOTARY_KEY_ID")
    issuer = os.environ.get("TUNNELBOARD_NOTARY_ISSUER")
    if profile and any((key_path_value, key_id, issuer)):
        raise TunnelBoardError("configure one macOS notarization authentication method")
    authentication: list[str]
    if profile:
        if NOTARY_PROFILE_RE.fullmatch(profile) is None:
            raise TunnelBoardError("macOS notarization keychain profile is invalid")
        authentication = ["--keychain-profile", profile]
    elif key_path_value and key_id and issuer:
        key_path = Path(key_path_value)
        if key_path.is_symlink() or not key_path.is_file():
            raise TunnelBoardError("macOS notarization key is missing or unsafe")
        key_path = key_path.resolve()
        if key_path.stat().st_mode & 0o077:
            raise TunnelBoardError("macOS notarization key permissions are unsafe")
        if (
            NOTARY_KEY_ID_RE.fullmatch(key_id) is None
            or NOTARY_ISSUER_RE.fullmatch(issuer) is None
        ):
            raise TunnelBoardError("macOS notarization API key metadata is invalid")
        authentication = [
            "--key",
            str(key_path),
            "--key-id",
            key_id,
            "--issuer",
            issuer,
        ]
    else:
        raise TunnelBoardError(
            "macOS notarization requires a keychain profile or protected API key"
        )
    run_checked(
        [
            "xcrun",
            "notarytool",
            "submit",
            str(artifact),
            *authentication,
            "--wait",
            "--no-progress",
        ],
        cwd=artifact.parent,
    )
    run_checked(["xcrun", "stapler", "staple", str(artifact)], cwd=artifact.parent)
    run_checked(["xcrun", "stapler", "validate", str(artifact)], cwd=artifact.parent)
    run_checked(
        [
            "spctl",
            "--assess",
            "--type",
            "open",
            "--context",
            "context:primary-signature",
            "--verbose=2",
            str(artifact),
        ],
        cwd=artifact.parent,
    )
    return True


def publish_desktop_deliverables(
    sources: Sequence[Path],
    output_directory: Path,
    *,
    replace_existing: bool,
) -> None:
    """Publish staged desktop files, optionally replacing local build output."""
    destinations = [output_directory / source.name for source in sources]
    if not replace_existing:
        occupied = next(
            (
                destination
                for destination in destinations
                if destination.exists() or destination.is_symlink()
            ),
            None,
        )
        if occupied is not None:
            raise TunnelBoardError(
                f"refusing to replace an existing release file: {occupied.name}"
            )
    for source, destination in zip(sources, destinations, strict=True):
        os.replace(source, destination)


def split_setup_payloads(
    results: Sequence[Any],
) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    """Separate the packages to publish from the ones Windows Setup installs.

    Setup carries the MSI inside it, so the MSI is published only when it was
    built without Setup.
    """
    setup_built = any(result.format == "setup" for result in results)
    payloads = tuple(
        result for result in results if setup_built and result.format == "msi"
    )
    published = tuple(result for result in results if result not in payloads)
    return published, payloads


def build_desktop_release(
    *,
    root: Path,
    output_directory: Path,
    version: str,
    driver_images_directory: Path | None = None,
    unsigned: bool = False,
    target: DesktopTarget | None = None,
    native_package_formats: Sequence[str] = (),
    webview2_bootstrapper: Path | None = None,
    setup_payload_directory: Path | None = None,
    replace_existing: bool = False,
) -> Path:
    """Build, smoke-test, package and verify one native desktop release.

    Windows Setup installs the MSI, so a build of both publishes Setup only. The
    MSI is kept, for an installation test, only in ``setup_payload_directory``.
    """
    selected_target = target or DesktopTarget.detect()
    detected_target = DesktopTarget.detect()
    if selected_target != detected_target:
        raise TunnelBoardError("desktop target override does not match the native build host")
    from .native_packages import validate_requested_formats

    selected_package_formats = validate_requested_formats(
        selected_target.name, native_package_formats
    )
    native_system_version = validate_native_system_version(selected_target)
    if VERSION_RE.fullmatch(version) is None:
        raise TunnelBoardError("desktop release version is invalid")
    checkout = root.resolve()
    # Artifacts are built only from the hash-locked environment (decision D5).
    from .build_lock import verify_locked_environment

    verify_locked_environment(checkout)
    output = output_directory.resolve()
    output.mkdir(parents=True, exist_ok=True)
    artifact_name = f"tunnelboard-{version}-{selected_target.name}{selected_target.extension}"
    final_artifact = output / artifact_name
    if not replace_existing and (final_artifact.exists() or final_artifact.is_symlink()):
        raise TunnelBoardError(f"refusing to replace an existing desktop artifact: {artifact_name}")
    commit = source_commit(checkout)
    npm = shutil.which("npm.cmd" if selected_target.system == "Windows" else "npm")
    if npm is None:
        raise TunnelBoardError("npm is required for the desktop build")
    try:
        pyinstaller_version = importlib.metadata.version("PyInstaller")
    except importlib.metadata.PackageNotFoundError as error:
        raise TunnelBoardError("the packaging dependency group is not installed") from error
    frontend_environment = dict(os.environ)
    frontend_environment["TUNNELBOARD_FRONTEND_MODE"] = "desktop"
    run_checked(
        [npm, "--prefix", "web", "run", "build"],
        cwd=checkout,
        environment=frontend_environment,
    )
    if not (checkout / "web/build/index.html").is_file():
        raise TunnelBoardError("the frontend build did not produce web/build/index.html")

    with tempfile.TemporaryDirectory(
        prefix="tunnelboard-desktop-build-",
        dir=output,
    ) as temporary:
        staging = Path(temporary)
        source_images = (
            driver_images_directory.resolve()
            if driver_images_directory is not None
            else staging / "driver-images"
        )
        if driver_images_directory is None:
            build_driver_bundles(
                root=checkout,
                output_directory=source_images,
                release_version=version,
                host_target=selected_target.name,
                commit=commit,
            )
        catalogue = read_driver_manifest(source_images, selected_target)
        if catalogue.get("release_version") != version:
            raise TunnelBoardError("driver image release version does not match the desktop build")
        if catalogue.get("source_commit") != commit:
            raise TunnelBoardError("driver images were produced from another source commit")
        images = staging / "bundled-driver-images"
        images.mkdir()
        write_json(images / "driver-images.manifest.json", catalogue)
        archive = catalogue_archive(parse_catalogue(catalogue))
        shutil.copy2(source_images / archive.name, images / archive.name)

        catalogue_modules = staging / "catalogue-modules"
        write_catalogue_module(catalogue_modules, catalogue)
        icon_directory = staging / "icons"
        generate_icons(icon_directory)
        sing_box_version = PINNED_SING_BOX_VERSION
        native_resources = staging / "native-routing-resources"
        native_catalogue = prepare_native_routing_resources(
            root=checkout,
            output_directory=native_resources,
            target=selected_target,
            commit=commit,
            sing_box_version=sing_box_version,
        )
        metadata_directory = staging / "metadata"
        metadata_directory.mkdir()
        build_info = {
            "schema_version": 1,
            "version": version,
            "channel": desktop_build_channel(version),
            "target": selected_target.name,
            "system": selected_target.system,
            "machine": selected_target.machine,
            "minimum_system_version": selected_target.minimum_system_version,
            "native_system_version": native_system_version,
            "image_platform": selected_target.image_platform,
            "source_commit": commit,
            "python_version": platform.python_version(),
            "pyinstaller_version": pyinstaller_version,
            "driver_manifest_sha256": file_sha256(
                images / "driver-images.manifest.json"
            ),
            "routing_service_version": SERVICE_VERSION,
            "routing_service_protocol_version": SERVICE_PROTOCOL_VERSION,
            "routing_service_target": native_catalogue["target"],
            "routing_service_sha256": native_catalogue["routing_service"]["sha256"],
            "sing_box_version": sing_box_version,
            "sing_box_sha256": native_catalogue["sing_box"]["sha256"],
        }
        write_json(metadata_directory / "build-info.json", build_info)
        windows_version_file = metadata_directory / "windows-version-info.txt"
        if selected_target.system == "Windows":
            write_windows_version_file(windows_version_file, version)
        sbom = sbom_document(version)
        sbom["components"].extend(
            [
                {
                    "type": "application",
                    "name": "TunnelBoard Routing Service",
                    "version": SERVICE_VERSION,
                    "hashes": [{"alg": "SHA-256", "content": native_catalogue["routing_service"]["sha256"]}],
                },
                {
                    "type": "application",
                    "name": "sing-box",
                    "version": sing_box_version,
                    "hashes": [{"alg": "SHA-256", "content": native_catalogue["sing_box"]["sha256"]}],
                },
            ]
        )
        write_json(metadata_directory / "sbom.json", sbom)

        environment = dict(os.environ)
        environment.update(
            {
                "TUNNELBOARD_BUILD_ROOT": str(checkout),
                "TUNNELBOARD_BUILD_TARGET": selected_target.name,
                "TUNNELBOARD_BUILD_VERSION": version,
                "TUNNELBOARD_BUILD_DRIVER_IMAGES": str(images),
                "TUNNELBOARD_BUILD_CATALOGUE_MODULES": str(catalogue_modules),
                "TUNNELBOARD_BUILD_ICONS": str(icon_directory),
                "TUNNELBOARD_BUILD_METADATA": str(metadata_directory),
                "TUNNELBOARD_BUILD_NATIVE_RESOURCES": str(native_resources),
            }
        )
        if selected_target.system == "Windows":
            environment["TUNNELBOARD_BUILD_WINDOWS_VERSION_FILE"] = str(
                windows_version_file
            )
        if selected_target.minimum_system_version is not None:
            environment["TUNNELBOARD_BUILD_MINIMUM_SYSTEM_VERSION"] = (
                selected_target.minimum_system_version
            )
            environment["MACOSX_DEPLOYMENT_TARGET"] = (
                selected_target.minimum_system_version
            )
        dist = staging / "dist"
        work = staging / "work"
        run_checked(
            [
                sys.executable,
                "-m",
                "PyInstaller",
                "--noconfirm",
                "--clean",
                "--distpath",
                str(dist),
                "--workpath",
                str(work),
                str(checkout / "packaging/tunnelboard-desktop.spec"),
            ],
            cwd=checkout,
            environment=environment,
        )
        bundle = (
            dist / "TunnelBoard.app"
            if selected_target.system == "Darwin"
            else dist / "TunnelBoard"
        )
        if not bundle.is_dir():
            raise TunnelBoardError("PyInstaller did not produce the expected onedir bundle")
        add_linux_portable_uninstaller(bundle, selected_target)
        remove_linux_bundle_rpaths(bundle, selected_target)
        macos_compatibility = verify_macos_binary_compatibility(
            bundle,
            selected_target,
        )
        signed = sign_bundle(
            bundle,
            selected_target,
            unsigned=unsigned,
            root=checkout,
        )
        if not signed:
            refresh_embedded_native_hashes(bundle, selected_target)
            if selected_target.system == "Darwin":
                # PyInstaller ad-hoc signs Mach-O files even for an unsigned build.
                # Refreshing the catalogue changes the bundle resource envelope, so
                # restore only the outer ad-hoc signature without touching the now
                # catalogued nested executables again.
                run_checked(
                    ["codesign", "--force", "--sign", "-", str(bundle)],
                    cwd=checkout,
                )
                run_checked(
                    ["codesign", "--verify", "--deep", "--strict", str(bundle)],
                    cwd=checkout,
                )
        _embedded_catalogue_path, native_catalogue = embedded_native_catalogue(bundle)
        build_info["routing_service_sha256"] = native_catalogue["routing_service"]["sha256"]
        build_info["sing_box_sha256"] = native_catalogue["sing_box"]["sha256"]
        for component in sbom["components"]:
            if component.get("name") == "TunnelBoard Routing Service":
                component["hashes"] = [{"alg": "SHA-256", "content": build_info["routing_service_sha256"]}]
            elif component.get("name") == "sing-box":
                component["hashes"] = [{"alg": "SHA-256", "content": build_info["sing_box_sha256"]}]
        diagnostic = staging / "frozen-diagnostic.json"
        executable = (
            bundle / "Contents/MacOS/TunnelBoard"
            if selected_target.system == "Darwin"
            else bundle / "TunnelBoard.exe"
            if selected_target.system == "Windows"
            else bundle / "TunnelBoard"
        )
        run_checked(
            [str(executable), "--diagnose", "--diagnostic-output", str(diagnostic)],
            cwd=staging,
        )
        try:
            diagnostic_result = json.loads(diagnostic.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise TunnelBoardError("frozen diagnostic did not produce valid JSON") from error
        if diagnostic_result.get("ok") is not True:
            raise TunnelBoardError("frozen desktop diagnostic failed")

        staged_artifact = staging / artifact_name
        package_directory(bundle, staged_artifact, selected_target, root=checkout)
        sign_macos_disk_image(
            staged_artifact,
            selected_target,
            signed=signed,
            root=checkout,
        )
        notarized = notarize_artifact(
            staged_artifact,
            selected_target,
            signed=signed,
        )
        verification = verify_artifact(staged_artifact, selected_target)
        bundle_inventory = inventory(bundle)
        native_results = ()
        native_package_manifests: list[Path] = []
        native_package_checksums: list[Path] = []
        if selected_package_formats:
            from .native_packages import build_native_packages

            native_output = staging / "native-packages"
            native_output.mkdir()
            native_results = build_native_packages(
                root=checkout,
                bundle=bundle,
                output_directory=native_output,
                version=version,
                target=selected_target.name,
                source_commit=commit,
                expected_inventory=bundle_inventory,
                formats=selected_package_formats,
                unsigned=unsigned,
                webview2_bootstrapper=(
                    webview2_bootstrapper.resolve()
                    if webview2_bootstrapper is not None
                    else None
                ),
            )
        published_results, setup_payloads = split_setup_payloads(native_results)
        build_manifest = {
            **build_info,
            "signed": signed,
            "notarized": notarized,
            "macos_compatibility": macos_compatibility,
            "artifact": artifact_name,
            "artifact_size": staged_artifact.stat().st_size,
            "artifact_sha256": verification["sha256"],
            "artifact_entries": verification["entries"],
            "bundle_inventory": bundle_inventory,
            "frozen_diagnostic": diagnostic_result,
            "native_packages": [
                result.manifest_entry() for result in published_results
            ],
        }
        manifest_name = f"tunnelboard-{version}-{selected_target.name}.build-manifest.json"
        sbom_name = f"tunnelboard-{version}-{selected_target.name}.sbom.json"
        notices_name = f"tunnelboard-{version}-{selected_target.name}.notices.txt"
        checksums_name = f"tunnelboard-{version}-{selected_target.name}.SHA256SUMS"
        staged_manifest = staging / manifest_name
        write_json(staged_manifest, build_manifest)
        for result in published_results:
            package_manifest = staging / (
                f"tunnelboard-{version}-{selected_target.name}-"
                f"{result.format}.package-manifest.json"
            )
            write_json(
                package_manifest,
                native_package_manifest(
                    version=version,
                    channel=str(build_info["channel"]),
                    commit=commit,
                    target=selected_target.name,
                    bundle_inventory=bundle_inventory,
                    package=result.manifest_entry(),
                ),
            )
            native_package_manifests.append(package_manifest)
            package_checksum = staging / (
                f"tunnelboard-{version}-{selected_target.name}-"
                f"{result.format}.SHA256SUMS"
            )
            write_checksums(
                package_checksum,
                ((file_sha256(result.artifact), result.artifact.name),),
            )
            native_package_checksums.append(package_checksum)
        staged_sbom = staging / sbom_name
        write_json(staged_sbom, sbom)
        staged_notices = staging / notices_name
        shutil.copy2(
            checkout / "packaging/licenses/THIRD_PARTY_NOTICES.txt",
            staged_notices,
        )
        staged_checksums = staging / checksums_name
        write_checksums(
            staged_checksums,
            (
                (verification["sha256"], artifact_name),
                *(
                    (file_sha256(result.artifact), result.artifact.name)
                    for result in published_results
                ),
            ),
        )
        sidecars = (
            staged_manifest,
            staged_sbom,
            staged_notices,
            staged_checksums,
            *native_package_manifests,
            *native_package_checksums,
        )
        publish_desktop_deliverables(
            (
                *sidecars,
                *(result.artifact for result in published_results),
                staged_artifact,
            ),
            output,
            replace_existing=replace_existing,
        )
        if setup_payload_directory is not None and setup_payloads:
            payload_output = setup_payload_directory.resolve()
            payload_output.mkdir(parents=True, exist_ok=True)
            for result in setup_payloads:
                # The directory may be on another volume, where a rename fails.
                destination = payload_output / result.artifact.name
                destination.unlink(missing_ok=True)
                shutil.move(result.artifact, destination)
    return output / f"tunnelboard-{version}-{selected_target.name}.build-manifest.json"
