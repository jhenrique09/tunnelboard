"""Native desktop target detection, resource preparation and artifact metadata."""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import plistlib
import pprint
import re
import shutil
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
from .errors import VpnHubError


VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
MACOS_MINIMUM_VERSION = "14.0"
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
FORBIDDEN_MODULE_PARTS = {"fastapi", "uvicorn", "starlette"}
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
    "vpnhub-local",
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
    "png": "vpnhub.png",
    "ico": "vpnhub.ico",
    "icns": "vpnhub.icns",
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
            raise VpnHubError(
                f"unsupported desktop build host: {detected_system} {detected_machine}"
            ) from error


def _version_tuple(value: str) -> tuple[int, ...]:
    try:
        parts = tuple(int(part) for part in value.split("."))
    except ValueError as error:
        raise VpnHubError(f"invalid system version: {value!r}") from error
    if not parts or any(part < 0 for part in parts):
        raise VpnHubError(f"invalid system version: {value!r}")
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
        raise VpnHubError("could not determine the native macOS build host version")
    if _version_tuple(detected) < _version_tuple(minimum):
        raise VpnHubError(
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
        raise VpnHubError("the macOS target has no minimum system version")
    otool = shutil.which("otool")
    if otool is None:
        raise VpnHubError("otool is required to verify the macOS desktop bundle")
    checked: list[dict[str, object]] = []
    resolved_paths: set[Path] = set()
    resolved_bundle = bundle.resolve()
    for item in sorted(bundle.rglob("*")):
        if not item.is_file():
            continue
        try:
            resolved = item.resolve(strict=True)
            if not resolved.is_relative_to(resolved_bundle):
                raise VpnHubError(
                    f"bundled file resolves outside the application: {item.name}"
                )
            if resolved in resolved_paths:
                continue
            resolved_paths.add(resolved)
            with resolved.open("rb") as stream:
                magic = stream.read(4)
        except OSError as error:
            raise VpnHubError(f"could not inspect bundled file: {item.name}") from error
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
            raise VpnHubError("could not execute otool") from error
        if result.returncode != 0:
            raise VpnHubError(f"otool could not inspect bundled Mach-O file: {item.name}")
        versions = _macho_minimum_versions(result.stdout)
        if not versions:
            raise VpnHubError(
                f"bundled Mach-O file has no macOS deployment target: {item.name}"
            )
        incompatible = [
            version
            for version in versions
            if _version_tuple(version) > _version_tuple(minimum)
        ]
        if incompatible:
            raise VpnHubError(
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
        raise VpnHubError("the macOS desktop bundle contains no Mach-O files")
    return {
        "declared_minimum": minimum,
        "mach_o_files": checked,
    }


def read_driver_manifest(directory: Path, target: DesktopTarget) -> dict[str, object]:
    if directory.is_symlink() or not directory.is_dir():
        raise VpnHubError("driver image input directory is missing or unsafe")
    manifest_path = directory / "driver-images.manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise VpnHubError("driver image input manifest is missing or unsafe")
    try:
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VpnHubError("driver image input manifest is invalid") from error
    entries = parse_catalogue(document)
    if any(entry.image_platform != target.image_platform for entry in entries.values()):
        raise VpnHubError("driver images were built for another desktop architecture")
    if set(entries) != set(SUPPORTED_DRIVERS):
        raise VpnHubError("driver image input must contain every registered driver")
    for entry in entries.values():
        verify_archive_file(directory / entry.archive_name, entry)
    normalized = dict(document)
    normalized["host_target"] = target.name
    return normalized


def write_catalogue_module(directory: Path, catalogue: Mapping[str, object]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "_vpnhub_embedded_catalogue.py"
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
        raise VpnHubError("desktop icon source directory is missing or unsafe")
    directory.mkdir(parents=True, exist_ok=True)
    staged: dict[str, Path] = {}
    for key, name in DESKTOP_ICON_ASSETS.items():
        asset = source / name
        if asset.is_symlink() or not asset.is_file():
            raise VpnHubError(f"desktop icon asset is missing or unsafe: {name}")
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
        raise VpnHubError(f"could not execute {arguments[0]}") from error
    if result.returncode != 0:
        raise VpnHubError(f"command failed with exit code {result.returncode}: {arguments[0]}")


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
        "metadata": {"component": {"type": "application", "name": "VPN Hub", "version": version}},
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


def verify_artifact(
    artifact: Path,
    target: DesktopTarget,
    *,
    expected_sha256: str | None = None,
) -> dict[str, object]:
    if artifact.is_symlink() or not artifact.is_file():
        raise VpnHubError("desktop artifact is missing or unsafe")
    names = archive_names(artifact)
    raw_names = [name.replace("\\", "/") for name in names]
    if any(
        name.startswith("/")
        or re.match(r"^[A-Za-z]:", name)
        or ".." in Path(name).parts
        for name in raw_names
    ):
        raise VpnHubError("desktop artifact contains an unsafe path")
    normalized = [name.strip("/") for name in raw_names]
    lowered_parts = {part.lower() for name in normalized for part in Path(name).parts}
    if lowered_parts.intersection(FORBIDDEN_MODULE_PARTS):
        raise VpnHubError("desktop artifact contains an HTTP application framework")
    backend_parts = FORBIDDEN_BACKEND_PARTS[target.name]
    if any(
        part in backend_parts
        or part.startswith("_tkinter.")
        for part in lowered_parts
    ):
        raise VpnHubError(
            "desktop artifact contains an unused GUI backend or unapproved backend"
        )
    for name in normalized:
        candidate = Path(name)
        if candidate.suffix.lower() in SENSITIVE_SUFFIXES or candidate.name == "clients.json":
            raise VpnHubError(f"desktop artifact contains forbidden mutable data: {candidate.name}")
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
            raise VpnHubError(f"desktop artifact is missing {suffix}")
    for kind in SUPPORTED_DRIVERS:
        if not any(
            f"driver-images/{kind}-linux-" in name and name.endswith(".tar.gz")
            for name in normalized
        ):
            raise VpnHubError(f"desktop artifact is missing the {kind} image")
    minimum_system_version = None
    if target.name == "macos-arm64":
        plist_names = [
            name for name in normalized if name.endswith("VPN Hub.app/Contents/Info.plist")
        ]
        if len(plist_names) != 1:
            raise VpnHubError("desktop artifact must contain one macOS Info.plist")
        try:
            with zipfile.ZipFile(artifact) as archive:
                info_plist = plistlib.loads(archive.read(plist_names[0]))
        except (KeyError, plistlib.InvalidFileException, ValueError) as error:
            raise VpnHubError("desktop artifact contains an invalid macOS Info.plist") from error
        minimum_system_version = info_plist.get("LSMinimumSystemVersion")
        if minimum_system_version != target.minimum_system_version:
            raise VpnHubError(
                "desktop artifact macOS minimum version does not match the target"
            )
    executable_suffix = (
        "VPN Hub.app/Contents/MacOS/VPN Hub"
        if target.name == "macos-arm64"
        else "VPN Hub/VPN Hub.exe"
        if target.name == "windows-x86_64"
        else "VPN Hub/VPN Hub"
    )
    if not any(name.endswith(executable_suffix) for name in normalized):
        raise VpnHubError("desktop artifact is missing its executable")
    digest = file_sha256(artifact)
    if expected_sha256 is not None and digest != expected_sha256:
        raise VpnHubError("desktop artifact SHA-256 does not match the build manifest")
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
        identity = os.environ.get("VPNHUB_CODESIGN_IDENTITY")
        if not identity:
            raise VpnHubError("VPNHUB_CODESIGN_IDENTITY is required for a signed macOS build")
        run_checked(
            [
                "codesign",
                "--force",
                "--deep",
                "--options",
                "runtime",
                "--timestamp",
                "--entitlements",
                str(root / "packaging/macos/vpnhub.entitlements"),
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
    if not candidates or bundle / "VPN Hub.exe" not in candidates:
        raise VpnHubError("the Windows bundle contains no signable executable")
    for candidate in candidates:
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
    raise VpnHubError("Windows signtool is unavailable")


def notarize_bundle(
    bundle: Path,
    target: DesktopTarget,
    *,
    signed: bool,
    staging: Path,
) -> bool:
    if target.name != "macos-arm64" or not signed:
        return False
    profile = os.environ.get("VPNHUB_NOTARY_KEYCHAIN_PROFILE")
    key_path_value = os.environ.get("VPNHUB_NOTARY_KEY_PATH")
    key_id = os.environ.get("VPNHUB_NOTARY_KEY_ID")
    issuer = os.environ.get("VPNHUB_NOTARY_ISSUER")
    if profile and any((key_path_value, key_id, issuer)):
        raise VpnHubError("configure one macOS notarization authentication method")
    authentication: list[str]
    if profile:
        if NOTARY_PROFILE_RE.fullmatch(profile) is None:
            raise VpnHubError("macOS notarization keychain profile is invalid")
        authentication = ["--keychain-profile", profile]
    elif key_path_value and key_id and issuer:
        key_path = Path(key_path_value)
        if key_path.is_symlink() or not key_path.is_file():
            raise VpnHubError("macOS notarization key is missing or unsafe")
        key_path = key_path.resolve()
        if key_path.stat().st_mode & 0o077:
            raise VpnHubError("macOS notarization key permissions are unsafe")
        if (
            NOTARY_KEY_ID_RE.fullmatch(key_id) is None
            or NOTARY_ISSUER_RE.fullmatch(issuer) is None
        ):
            raise VpnHubError("macOS notarization API key metadata is invalid")
        authentication = [
            "--key",
            str(key_path),
            "--key-id",
            key_id,
            "--issuer",
            issuer,
        ]
    else:
        raise VpnHubError(
            "macOS notarization requires a keychain profile or protected API key"
        )
    submission = staging / "vpnhub-notarization.zip"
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
        raise VpnHubError("desktop target override does not match the native build host")
    native_system_version = validate_native_system_version(selected_target)
    if VERSION_RE.fullmatch(version) is None:
        raise VpnHubError("desktop release version is invalid")
    checkout = root.resolve()
    output = output_directory.resolve()
    output.mkdir(parents=True, exist_ok=True)
    artifact_name = f"vpnhub-{version}-{selected_target.name}{selected_target.extension}"
    final_artifact = output / artifact_name
    if final_artifact.exists():
        raise VpnHubError(f"refusing to replace an existing desktop artifact: {artifact_name}")
    commit = source_commit(checkout)
    npm = shutil.which("npm.cmd" if selected_target.system == "Windows" else "npm")
    if npm is None:
        raise VpnHubError("npm is required for the desktop build")
    try:
        pyinstaller_version = importlib.metadata.version("PyInstaller")
    except importlib.metadata.PackageNotFoundError as error:
        raise VpnHubError("the packaging dependency group is not installed") from error
    frontend_environment = dict(os.environ)
    frontend_environment["VPNHUB_FRONTEND_MODE"] = "desktop"
    run_checked(
        [npm, "--prefix", "web", "run", "build"],
        cwd=checkout,
        environment=frontend_environment,
    )
    if not (checkout / "web/build/index.html").is_file():
        raise VpnHubError("the frontend build did not produce web/build/index.html")

    with tempfile.TemporaryDirectory(
        prefix="vpnhub-desktop-build-",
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
            raise VpnHubError("driver image release version does not match the desktop build")
        if catalogue.get("source_commit") != commit:
            raise VpnHubError("driver images were produced from another source commit")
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
        }
        write_json(metadata_directory / "build-info.json", build_info)
        sbom = sbom_document(version)
        write_json(metadata_directory / "sbom.json", sbom)

        environment = dict(os.environ)
        environment.update(
            {
                "VPNHUB_BUILD_ROOT": str(checkout),
                "VPNHUB_BUILD_TARGET": selected_target.name,
                "VPNHUB_BUILD_VERSION": version,
                "VPNHUB_BUILD_DRIVER_IMAGES": str(images),
                "VPNHUB_BUILD_CATALOGUE_MODULES": str(catalogue_modules),
                "VPNHUB_BUILD_ICONS": str(icon_directory),
                "VPNHUB_BUILD_METADATA": str(metadata_directory),
            }
        )
        if selected_target.minimum_system_version is not None:
            environment["VPNHUB_BUILD_MINIMUM_SYSTEM_VERSION"] = (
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
                str(checkout / "packaging/vpnhub-desktop.spec"),
            ],
            cwd=checkout,
            environment=environment,
        )
        bundle = (
            dist / "VPN Hub.app"
            if selected_target.name == "macos-arm64"
            else dist / "VPN Hub"
        )
        if not bundle.is_dir():
            raise VpnHubError("PyInstaller did not produce the expected onedir bundle")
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
        notarized = notarize_bundle(
            bundle,
            selected_target,
            signed=signed,
            staging=staging,
        )
        diagnostic = staging / "frozen-diagnostic.json"
        executable = (
            bundle / "Contents/MacOS/VPN Hub"
            if selected_target.name == "macos-arm64"
            else bundle / "VPN Hub.exe"
            if selected_target.name == "windows-x86_64"
            else bundle / "VPN Hub"
        )
        run_checked(
            [str(executable), "--diagnose", "--diagnostic-output", str(diagnostic)],
            cwd=staging,
        )
        try:
            diagnostic_result = json.loads(diagnostic.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise VpnHubError("frozen diagnostic did not produce valid JSON") from error
        if diagnostic_result.get("ok") is not True:
            raise VpnHubError("frozen desktop diagnostic failed")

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
        manifest_name = f"vpnhub-{version}-{selected_target.name}.build-manifest.json"
        sbom_name = f"vpnhub-{version}-{selected_target.name}.sbom.json"
        notices_name = f"vpnhub-{version}-{selected_target.name}.notices.txt"
        checksums_name = f"vpnhub-{version}-{selected_target.name}.SHA256SUMS"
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
    return output / f"vpnhub-{version}-{selected_target.name}.build-manifest.json"
