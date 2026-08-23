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
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from .app_paths import ApplicationPaths, RuntimeEnvironment
from .driver_bundles import build_driver_bundles, file_sha256, source_commit
from .drivers import SUPPORTED_DRIVERS
from .embedded_images import parse_catalogue, verify_archive_file
from .errors import TunnelBoardError
from .routing_service import SERVICE_PROTOCOL_VERSION, SERVICE_VERSION
from .singbox import Fetcher, extract_binary, release_asset, url_fetcher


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
    "native_resources.pyc",
    "singbox.pyc",
    "starlette",
    "uvicorn",
}
FORBIDDEN_BACKEND_PARTS = {
    "macos-arm64": {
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
    "cffi",
    "pycparser",
    "backports.tarfile",
    "importlib-metadata",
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
    "linux-x86_64": ("linux", "amd64", "Linux", "x86_64"),
    "windows-x86_64": ("windows", "amd64", "Windows", "x86_64"),
}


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
                ".zip",
                MACOS_MINIMUM_VERSION,
            ),
            ("Linux", "x86_64"): cls(
                "linux-x86_64", "Linux", "x86_64", "linux/amd64", ".tar.gz"
            ),
            ("Windows", "x86_64"): cls(
                "windows-x86_64", "Windows", "x86_64", "linux/amd64", ".zip"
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
    if target.name != "macos-arm64":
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
    if set(entries) != set(SUPPORTED_DRIVERS):
        raise TunnelBoardError("driver image input must contain every registered driver")
    for entry in entries.values():
        verify_archive_file(directory / entry.archive_name, entry)
    normalized = dict(document)
    normalized["host_target"] = target.name
    return normalized


def write_catalogue_module(directory: Path, catalogue: Mapping[str, object]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "_tunnelboard_embedded_catalogue.py"
    target.write_text(
        "\"\"\"Generated immutable desktop driver image trust root.\"\"\"\n\n"
        "SCHEMA_VERSION = 1\n"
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
        if target.name == "windows-x86_64"
        else "tunnelboard-routing-service"
    )
    sing_box_name = "sing-box.exe" if target.name == "windows-x86_64" else "sing-box"
    service_path = output_directory / service_name
    sing_box_path = output_directory / sing_box_name

    asset = release_asset(
        sing_box_version,
        fetcher=fetcher,
        system=release_system,
        machine=release_machine,
    )
    sing_box_binary = extract_binary(asset, fetcher(asset.url))
    sing_box_path.write_bytes(sing_box_binary)
    if target.name != "windows-x86_64":
        sing_box_path.chmod(0o755)
    sing_box_sha256 = file_sha256(sing_box_path)

    environment = dict(os.environ)
    environment.update({"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"})
    ldflags = " ".join(
        (
            "-s",
            "-w",
            f"-X github.com/tunnelboard/tunnelboard/routing-service/internal/buildinfo.Commit={commit}",
            f"-X github.com/tunnelboard/tunnelboard/routing-service/internal/buildinfo.SingBoxVersion={sing_box_version}",
            f"-X github.com/tunnelboard/tunnelboard/routing-service/internal/buildinfo.SingBoxSHA256={sing_box_sha256}",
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
    if target.name != "windows-x86_64":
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


def sbom_document(version: str) -> dict[str, object]:
    components = []
    for name in DESKTOP_COMPONENTS:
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


def package_directory(source: Path, artifact: Path, target: DesktopTarget) -> None:
    if target.name == "linux-x86_64":
        with tarfile.open(artifact, "w:gz", format=tarfile.PAX_FORMAT) as archive:
            archive.add(source, arcname=source.name, recursive=True)
        return
    if target.name == "macos-arm64" and shutil.which("ditto"):
        run_checked(
            ["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(source), str(artifact)],
            cwd=source.parent,
        )
        return
    with zipfile.ZipFile(artifact, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(source.rglob("*")):
            if item.is_file():
                archive.write(item, (Path(source.name) / item.relative_to(source)).as_posix())


def archive_names(artifact: Path) -> list[str]:
    if artifact.name.endswith(".tar.gz"):
        with tarfile.open(artifact, "r:gz") as archive:
            return [member.name for member in archive.getmembers()]
    with zipfile.ZipFile(artifact) as archive:
        return archive.namelist()


def archive_file_names(artifact: Path) -> list[str]:
    if artifact.name.endswith(".tar.gz"):
        with tarfile.open(artifact, "r:gz") as archive:
            return [member.name for member in archive.getmembers() if member.isfile()]
    with zipfile.ZipFile(artifact) as archive:
        return [
            entry.filename
            for entry in archive.infolist()
            if not entry.is_dir()
            and not stat.S_ISLNK(entry.external_attr >> 16)
            and not Path(entry.filename).name.startswith("._")
        ]


def archive_entry(artifact: Path, name: str) -> bytes:
    if artifact.name.endswith(".tar.gz"):
        with tarfile.open(artifact, "r:gz") as archive:
            try:
                member = archive.getmember(name)
            except KeyError as error:
                raise TunnelBoardError(f"desktop artifact is missing {Path(name).name}") from error
            if not member.isfile():
                raise TunnelBoardError(f"desktop artifact resource is not a regular file: {Path(name).name}")
            stream = archive.extractfile(member)
            if stream is None:
                raise TunnelBoardError(f"desktop artifact resource is unreadable: {Path(name).name}")
            return stream.read()
    with zipfile.ZipFile(artifact) as archive:
        try:
            return archive.read(name)
        except KeyError as error:
            raise TunnelBoardError(f"desktop artifact is missing {Path(name).name}") from error


def verify_artifact(
    artifact: Path,
    target: DesktopTarget,
    *,
    expected_sha256: str | None = None,
) -> dict[str, object]:
    if artifact.is_symlink() or not artifact.is_file():
        raise TunnelBoardError("desktop artifact is missing or unsafe")
    names = archive_names(artifact)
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
    for kind in SUPPORTED_DRIVERS:
        if not any(
            f"driver-images/{kind}-linux-" in name and name.endswith(".tar.gz")
            for name in normalized
        ):
            raise TunnelBoardError(f"desktop artifact is missing the {kind} image")
    expected_service_name = (
        "tunnelboard-routing-service.exe"
        if target.name == "windows-x86_64"
        else "tunnelboard-routing-service"
    )
    expected_sing_box_name = "sing-box.exe" if target.name == "windows-x86_64" else "sing-box"
    expected_native_names = {
        expected_service_name,
        expected_sing_box_name,
        "routing-service.manifest.json",
    }
    native_entries = [
        name.replace("\\", "/").strip("/")
        for name in archive_file_names(artifact)
        if "/native/routing-service/"
        in f"/{name.replace('\\', '/').strip('/')}/"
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
            archive_entry(artifact, normalized_to_raw[manifest_name])
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError("desktop artifact routing-service catalogue is invalid") from error
    expected_native_target = {
        "macos-arm64": "darwin/arm64",
        "linux-x86_64": "linux/amd64",
        "windows-x86_64": "windows/amd64",
    }[target.name]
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
        contents = archive_entry(artifact, normalized_to_raw[resource_name])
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
    if target.name == "macos-arm64":
        plist_names = [
            name for name in normalized if name.endswith("TunnelBoard.app/Contents/Info.plist")
        ]
        if len(plist_names) != 1:
            raise TunnelBoardError("desktop artifact must contain one macOS Info.plist")
        try:
            with zipfile.ZipFile(artifact) as archive:
                info_plist = plistlib.loads(archive.read(plist_names[0]))
        except (KeyError, plistlib.InvalidFileException, ValueError) as error:
            raise TunnelBoardError("desktop artifact contains an invalid macOS Info.plist") from error
        minimum_system_version = info_plist.get("LSMinimumSystemVersion")
        if minimum_system_version != target.minimum_system_version:
            raise TunnelBoardError(
                "desktop artifact macOS minimum version does not match the target"
            )
    executable_suffix = (
        "TunnelBoard.app/Contents/MacOS/TunnelBoard"
        if target.name == "macos-arm64"
        else "TunnelBoard/TunnelBoard.exe"
        if target.name == "windows-x86_64"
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


def refresh_embedded_native_hashes(bundle: Path, target: DesktopTarget) -> dict[str, object]:
    """Refresh catalogue metadata after native signing changes executable bytes."""
    catalogue_path, catalogue = embedded_native_catalogue(bundle)
    service_name = "tunnelboard-routing-service.exe" if target.name == "windows-x86_64" else "tunnelboard-routing-service"
    sing_box_name = "sing-box.exe" if target.name == "windows-x86_64" else "sing-box"
    for key, filename in (("routing_service", service_name), ("sing_box", sing_box_name)):
        matches = unique_bundle_files(bundle, filename)
        if len(matches) != 1:
            raise TunnelBoardError(f"the desktop bundle must contain one {filename}")
        entry = catalogue.get(key)
        if not isinstance(entry, dict):
            raise TunnelBoardError("the embedded routing-service catalogue is invalid")
        entry["size"] = matches[0].stat().st_size
        entry["sha256"] = file_sha256(matches[0])
        if key == "routing_service" and target.name == "windows-x86_64":
            entry["authenticode"] = "verified"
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
    if unsigned or target.name == "linux-x86_64":
        return False
    if target.name == "macos-arm64":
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
            refresh_embedded_native_hashes(bundle, target)
    return True


def windows_signtool() -> str:
    direct = shutil.which("signtool") or shutil.which("signtool.exe")
    if direct is not None:
        return direct
    program_files = os.environ.get("ProgramFiles(x86)")
    if program_files:
        kits = Path(program_files) / "Windows Kits/10/bin"
        candidates = sorted(kits.glob("*/x64/signtool.exe"), reverse=True)
        if candidates:
            return str(candidates[0])
    raise TunnelBoardError("Windows signtool is unavailable")


def notarize_bundle(
    bundle: Path,
    target: DesktopTarget,
    *,
    signed: bool,
    staging: Path,
) -> bool:
    if target.name != "macos-arm64" or not signed:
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
    submission = staging / "tunnelboard-notarization.zip"
    package_directory(bundle, submission, target)
    run_checked(
        [
            "xcrun",
            "notarytool",
            "submit",
            str(submission),
            *authentication,
            "--wait",
            "--no-progress",
        ],
        cwd=staging,
    )
    submission.unlink(missing_ok=True)
    run_checked(["xcrun", "stapler", "staple", str(bundle)], cwd=staging)
    run_checked(["xcrun", "stapler", "validate", str(bundle)], cwd=staging)
    run_checked(
        ["spctl", "--assess", "--type", "execute", "--verbose=2", str(bundle)],
        cwd=staging,
    )
    return True


def build_desktop_release(
    *,
    root: Path,
    output_directory: Path,
    version: str,
    driver_images_directory: Path | None = None,
    unsigned: bool = False,
    target: DesktopTarget | None = None,
) -> Path:
    """Build, smoke-test, package and verify one native desktop release."""
    selected_target = target or DesktopTarget.detect()
    detected_target = DesktopTarget.detect()
    if selected_target != detected_target:
        raise TunnelBoardError("desktop target override does not match the native build host")
    native_system_version = validate_native_system_version(selected_target)
    if VERSION_RE.fullmatch(version) is None:
        raise TunnelBoardError("desktop release version is invalid")
    checkout = root.resolve()
    output = output_directory.resolve()
    output.mkdir(parents=True, exist_ok=True)
    artifact_name = f"tunnelboard-{version}-{selected_target.name}{selected_target.extension}"
    final_artifact = output / artifact_name
    if final_artifact.exists():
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
        for entry in parse_catalogue(catalogue).values():
            shutil.copy2(
                source_images / entry.archive_name,
                images / entry.archive_name,
            )

        catalogue_modules = staging / "catalogue-modules"
        write_catalogue_module(catalogue_modules, catalogue)
        icon_directory = staging / "icons"
        generate_icons(icon_directory)
        try:
            example_configuration = json.loads(
                (checkout / "clients.example.json").read_text(encoding="utf-8")
            )
            sing_box_version = example_configuration["sing_box"]["version"]
        except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
            raise TunnelBoardError(
                "clients.example.json does not declare the bundled sing-box version"
            ) from error
        if not isinstance(sing_box_version, str) or VERSION_RE.fullmatch(sing_box_version) is None:
            raise TunnelBoardError("the bundled sing-box version is invalid")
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
            if selected_target.name == "macos-arm64"
            else dist / "TunnelBoard"
        )
        if not bundle.is_dir():
            raise TunnelBoardError("PyInstaller did not produce the expected onedir bundle")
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
            if selected_target.name == "macos-arm64":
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
        notarized = notarize_bundle(
            bundle,
            selected_target,
            signed=signed,
            staging=staging,
        )
        diagnostic = staging / "frozen-diagnostic.json"
        executable = (
            bundle / "Contents/MacOS/TunnelBoard"
            if selected_target.name == "macos-arm64"
            else bundle / "TunnelBoard.exe"
            if selected_target.name == "windows-x86_64"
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
        package_directory(bundle, staged_artifact, selected_target)
        verification = verify_artifact(staged_artifact, selected_target)
        bundle_inventory = inventory(bundle)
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
        }
        manifest_name = f"tunnelboard-{version}-{selected_target.name}.build-manifest.json"
        sbom_name = f"tunnelboard-{version}-{selected_target.name}.sbom.json"
        notices_name = f"tunnelboard-{version}-{selected_target.name}.notices.txt"
        checksums_name = f"tunnelboard-{version}-{selected_target.name}.SHA256SUMS"
        staged_manifest = staging / manifest_name
        write_json(staged_manifest, build_manifest)
        staged_sbom = staging / sbom_name
        write_json(staged_sbom, sbom)
        staged_notices = staging / notices_name
        shutil.copy2(
            checkout / "packaging/licenses/THIRD_PARTY_NOTICES.txt",
            staged_notices,
        )
        staged_checksums = staging / checksums_name
        staged_checksums.write_text(
            f"{verification['sha256']}  {artifact_name}\n",
            encoding="utf-8",
        )
        for sidecar in (
            staged_manifest,
            staged_sbom,
            staged_notices,
            staged_checksums,
        ):
            shutil.copy2(sidecar, output / sidecar.name)
        os.replace(staged_artifact, final_artifact)
    return output / f"tunnelboard-{version}-{selected_target.name}.build-manifest.json"
