# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build native application packages from one verified PyInstaller payload."""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

from .errors import TunnelBoardError
from .hashing import file_sha256


PACKAGE_INFO_FILENAME = "native-package.json"
PACKAGE_FORMATS = frozenset({"deb", "rpm", "msi", "setup"})
PRODUCT_ORIGIN = "https://tunnelboard.app"
RELEASE_CONTACT = "releases@tunnelboard.app"
SEMVER_RE = re.compile(
    r"(?P<major>0|[1-9][0-9]*)\."
    r"(?P<minor>0|[1-9][0-9]*)\."
    r"(?P<patch>0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
)
LINUX_TARGETS = frozenset({"linux-x86_64", "linux-arm64"})
DEBIAN_DEPENDENCIES = (
    "libc6",
    "ca-certificates",
    "gir1.2-ayatanaappindicator3-0.1",
    "gir1.2-gtk-3.0",
    "gir1.2-webkit2-4.1",
    "gnome-keyring",
    "libnss3-tools",
    "pkexec",
    "polkitd",
    "systemd",
)
DEBIAN_RECOMMENDATIONS = ("systemd-resolved",)
RPM_DEPENDENCIES = (
    "ca-certificates",
    "gtk3",
    "webkit2gtk4.1",
    # Holds the D-Bus introspection data the tray icon needs; nothing else is sure to
    # install it on Fedora.
    "gobject-introspection",
    "libayatana-appindicator-gtk3",
    "gnome-keyring",
    "nss-tools",
    "polkit",
    "systemd",
    "systemd-resolved",
    "util-linux",
)
FORBIDDEN_PACKAGE_ACTIONS = (
    "<serviceinstall",
    "<servicecontrol",
    "install-routing-service",
    "sc.exe",
    "systemctl",
    "%systemd_",
    " docker system prune",
    " podman system prune",
)


@dataclass(frozen=True)
class NativePackageResult:
    """One independently verified outer package."""

    format: str
    artifact: Path
    architecture: str
    package_version: str
    signed: bool
    toolchain: str
    inventory: tuple[str, ...]

    def manifest_entry(self) -> dict[str, object]:
        return {
            "format": self.format,
            "artifact": self.artifact.name,
            "architecture": self.architecture,
            "package_version": self.package_version,
            "size": self.artifact.stat().st_size,
            "sha256": file_sha256(self.artifact),
            "signed": self.signed,
            "toolchain": self.toolchain,
            "service_install_actions": False,
            "uninstall_cleanup": True,
            "inventory": list(self.inventory),
        }


def write_json(path: Path, document: object) -> None:
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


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
        raise TunnelBoardError(
            f"command failed with exit code {result.returncode}: {arguments[0]}"
        )


def run_captured(arguments: Sequence[str], *, cwd: Path) -> str:
    try:
        result = subprocess.run(
            list(arguments),
            cwd=cwd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as error:
        raise TunnelBoardError(f"could not execute {arguments[0]}") from error
    if result.returncode != 0:
        raise TunnelBoardError(
            f"command failed with exit code {result.returncode}: {arguments[0]}"
        )
    return result.stdout


def semantic_version(value: str) -> re.Match[str]:
    match = SEMVER_RE.fullmatch(value)
    if match is None:
        raise TunnelBoardError("native package version must be semantic MAJOR.MINOR.PATCH")
    return match


def linux_package_version(value: str) -> str:
    """Map a semantic version onto a version valid for both dpkg and RPM.

    ``~`` sorts a prerelease before its release in both. Neither an RPM
    Version nor a Debian upstream version without a revision may contain
    ``-``, which semantic identifiers allow, so it becomes ``.``.
    """
    match = semantic_version(value)
    result = ".".join(match.group(name) for name in ("major", "minor", "patch"))
    if match.group("prerelease"):
        result += "~" + match.group("prerelease").replace("-", ".")
    if match.group("build"):
        result += "+" + match.group("build").replace("-", ".")
    return result


def debian_package_version(value: str) -> str:
    return linux_package_version(value)


def rpm_package_version(value: str) -> str:
    return linux_package_version(value)


def windows_package_version(value: str, *, unsigned: bool) -> str:
    match = semantic_version(value)
    if (match.group("prerelease") or match.group("build")) and not unsigned:
        raise TunnelBoardError(
            "signed Windows installers require a stable semantic version"
        )
    return ".".join(match.group(name) for name in ("major", "minor", "patch"))


def package_architecture(target: str, package_format: str) -> str:
    values = {
        ("linux-x86_64", "deb"): "amd64",
        ("linux-arm64", "deb"): "arm64",
        ("linux-x86_64", "rpm"): "x86_64",
        ("linux-arm64", "rpm"): "aarch64",
        ("windows-x86_64", "msi"): "x86_64",
        ("windows-x86_64", "setup"): "x86_64",
        ("windows-arm64", "msi"): "arm64",
        ("windows-arm64", "setup"): "arm64",
    }
    try:
        return values[(target, package_format)]
    except KeyError as error:
        raise TunnelBoardError(
            f"{package_format} packaging is unsupported for {target}"
        ) from error


def validate_requested_formats(target: str, formats: Sequence[str]) -> tuple[str, ...]:
    requested = tuple(dict.fromkeys(formats))
    selected = tuple(
        package_format
        for package_format in ("deb", "rpm", "msi", "setup")
        if package_format in requested
    )
    if any(value not in PACKAGE_FORMATS for value in requested):
        raise TunnelBoardError("unsupported native package format")
    for value in selected:
        package_architecture(target, value)
    if "setup" in selected and "msi" not in selected:
        raise TunnelBoardError("Windows setup requires the MSI package")
    return selected


def validate_package_sources(root: Path) -> None:
    for relative in (
        "packaging/windows/package.wxs",
        "packaging/windows/bundle.wxs",
        "packaging/windows/messages/en.wxl",
        "packaging/windows/messages/pt-BR.wxl",
        "packaging/linux/app.tunnelboard.desktop",
        "packaging/linux/app.tunnelboard.desktop.metainfo.xml",
        "packaging/linux/LICENSE.txt",
        "packaging/linux/tunnelboard.rpmlintrc",
        "scripts/check-rpm.py",
    ):
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise TunnelBoardError(f"native package metadata is missing or unsafe: {relative}")
        lowered = path.read_text(encoding="utf-8").lower()
        forbidden = next(
            (token for token in FORBIDDEN_PACKAGE_ACTIONS if token in lowered),
            None,
        )
        if forbidden is not None:
            raise TunnelBoardError(
                f"native package metadata contains a forbidden service action: {forbidden}"
            )


def payload_inventory(bundle: Path) -> tuple[dict[str, object], ...]:
    root = bundle.resolve()
    if bundle.is_symlink() or not bundle.is_dir():
        raise TunnelBoardError("native package payload is missing or unsafe")
    result: list[dict[str, object]] = []
    for item in sorted(bundle.rglob("*")):
        relative = item.relative_to(bundle).as_posix()
        if item.is_symlink():
            try:
                resolved = item.resolve(strict=True)
            except OSError as error:
                raise TunnelBoardError(
                    f"native package payload has a broken symlink: {relative}"
                ) from error
            if not resolved.is_relative_to(root):
                raise TunnelBoardError(
                    f"native package payload symlink escapes its root: {relative}"
                )
        elif item.is_file():
            result.append(
                {
                    "path": relative,
                    "size": item.stat().st_size,
                    "sha256": file_sha256(item),
                }
            )
        elif not item.is_dir():
            raise TunnelBoardError(
                f"native package payload contains an unsupported file: {relative}"
            )
    return tuple(result)


def validate_payload_inventory(
    bundle: Path, expected: Sequence[Mapping[str, object]]
) -> tuple[dict[str, object], ...]:
    actual = payload_inventory(bundle)
    normalized = tuple(dict(entry) for entry in expected)
    if actual != normalized:
        raise TunnelBoardError(
            "native package payload does not match the verified bundle inventory"
        )
    return actual


def package_info_document(
    *, package_format: str, version: str, target: str, source_commit: str
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "format": package_format,
        "version": version,
        "target": target,
        "source_commit": source_commit,
    }


def _write_linux_metainfo(source: Path, destination: Path, package_format: str) -> None:
    tree = ElementTree.parse(source)
    component = tree.getroot()
    if package_format == "deb":
        developer = component.find("developer")
        name = developer.find("name") if developer is not None else None
        if developer is None or name is None or not name.text:
            raise TunnelBoardError("native package developer metadata is missing")
        legacy = ElementTree.Element("developer_name")
        legacy.text = name.text
        legacy.tail = developer.tail
        position = list(component).index(developer)
        component.remove(developer)
        component.insert(position, legacy)
    ElementTree.indent(tree, space="  ")
    tree.write(destination, encoding="utf-8", xml_declaration=True)


def _deduplicate_regular_files(root: Path) -> None:
    groups: dict[tuple[int, int], list[Path]] = {}
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file() or candidate.is_symlink():
            continue
        metadata = candidate.stat()
        if metadata.st_size == 0:
            continue
        signature = (metadata.st_size, metadata.st_mode & 0o7777)
        groups.setdefault(signature, []).append(candidate)
    for candidates in groups.values():
        if len(candidates) < 2:
            continue
        originals: dict[str, Path] = {}
        for candidate in candidates:
            digest = file_sha256(candidate)
            original = originals.setdefault(digest, candidate)
            if original == candidate:
                continue
            temporary = candidate.with_name(f".{candidate.name}.tunnelboard-link")
            if os.path.lexists(temporary):
                raise TunnelBoardError("RPM payload hardlink staging is unsafe")
            try:
                os.link(original, temporary)
                os.replace(temporary, candidate)
            except OSError as error:
                if os.path.lexists(temporary):
                    temporary.unlink()
                raise TunnelBoardError(
                    "could not deduplicate the RPM payload"
                ) from error


def _is_executable_content(path: Path) -> bool:
    with path.open("rb") as stream:
        magic = stream.read(4)
    return magic == b"\x7fELF" or magic.startswith(b"#!")


def stage_linux_tree(
    *,
    root: Path,
    bundle: Path,
    destination: Path,
    package_format: str,
    version: str,
    target: str,
    source_commit: str,
) -> tuple[str, ...]:
    if destination.exists():
        raise TunnelBoardError("native Linux package staging already exists")
    library_directory = "lib64" if package_format == "rpm" else "lib"
    app = destination / f"usr/{library_directory}/tunnelboard"
    app.parent.mkdir(parents=True)
    shutil.copytree(bundle, app, symlinks=True)
    loaders_cache = app / "_internal/lib/gdk-pixbuf/loaders.cache"
    if loaders_cache.exists():
        if loaders_cache.is_symlink() or not loaders_cache.is_file():
            raise TunnelBoardError("the GdkPixbuf loader cache is unsafe")
        if loaders_cache.stat().st_size == 0:
            loaders_cache.write_text(
                "# No external GdkPixbuf loaders were collected.\n",
                encoding="utf-8",
                newline="\n",
            )
    if package_format == "deb":
        for candidate in app.rglob("*"):
            if not candidate.is_file() or candidate.is_symlink():
                continue
            if candidate.suffix == ".so" or ".so." in candidate.name:
                candidate.chmod(0o644)
                continue
            mode = candidate.stat().st_mode & 0o7777
            if mode & 0o111 and not _is_executable_content(candidate):
                # Collected data such as icon themes can arrive executable; the
                # kernel can run only an ELF image or a script anyway.
                candidate.chmod(mode & ~0o111)
    write_json(
        app / PACKAGE_INFO_FILENAME,
        package_info_document(
            package_format=package_format,
            version=version,
            target=target,
            source_commit=source_commit,
        ),
    )
    launcher = destination / "usr/bin/tunnelboard"
    launcher.parent.mkdir(parents=True)
    launcher.symlink_to(f"../{library_directory}/tunnelboard/TunnelBoard")

    applications = destination / "usr/share/applications"
    applications.mkdir(parents=True)
    shutil.copy2(
        root / "packaging/linux/app.tunnelboard.desktop",
        applications / "app.tunnelboard.desktop",
    )
    metainfo = destination / "usr/share/metainfo"
    metainfo.mkdir(parents=True)
    _write_linux_metainfo(
        root / "packaging/linux/app.tunnelboard.desktop.metainfo.xml",
        metainfo / "app.tunnelboard.desktop.metainfo.xml",
        package_format,
    )
    icons = destination / "usr/share/icons/hicolor/512x512/apps"
    icons.mkdir(parents=True)
    shutil.copy2(
        root / "packaging/icons/tunnelboard.png",
        icons / "app.tunnelboard.desktop.png",
    )
    if package_format == "deb":
        documentation = destination / "usr/share/doc/tunnelboard"
        documentation.mkdir(parents=True)
        for relative in BUNDLED_NOTICES:
            notice = app / "_internal" / relative
            if notice.is_symlink() or not notice.is_file():
                raise TunnelBoardError(f"the desktop bundle is missing {relative}")
        (documentation / "copyright").write_text(
            debian_copyright(
                (root / "packaging/linux/LICENSE.txt").read_text(encoding="utf-8"),
                library_directory=library_directory,
            ),
            encoding="utf-8",
            newline="\n",
        )
        changelog = (
            f"tunnelboard ({debian_package_version(version)}) stable; urgency=medium\n\n"
            "  * Publish the native TunnelBoard desktop package.\n\n"
            f" -- TunnelBoard Release Engineering <{RELEASE_CONTACT}>  "
            "Mon, 24 Aug 2026 00:00:00 +0000\n"
        ).encode()
        (documentation / "changelog.gz").write_bytes(gzip.compress(changelog, mtime=0))
        overrides = destination / "usr/share/lintian/overrides"
        overrides.mkdir(parents=True)
        (overrides / "tunnelboard").write_text(
            "# TunnelBoard is a self-contained PyInstaller application. Its reviewed\n"
            "# native libraries cannot be replaced by ABI-unstable system copies.\n"
            "tunnelboard binary: embedded-library\n"
            "tunnelboard binary: library-not-linked-against-libc\n"
            "# PyInstaller wheels retain upstream symbols for actionable crash reports.\n"
            "tunnelboard binary: unstripped-binary-or-object\n"
            "# The privileged routing service is a deliberately static Go executable.\n"
            "tunnelboard binary: statically-linked-binary\n",
            encoding="utf-8",
            newline="\n",
        )
    else:
        licenses = destination / "usr/share/licenses/tunnelboard"
        licenses.mkdir(parents=True)
        shutil.copy2(root / "packaging/linux/LICENSE.txt", licenses / "LICENSE.txt")
        _deduplicate_regular_files(app)
    return tuple(
        "/" + item.relative_to(destination).as_posix()
        for item in sorted(destination.rglob("*"))
        if item.is_file() or item.is_symlink()
    )


def debian_control(*, version: str, architecture: str) -> str:
    return (
        "Package: tunnelboard\n"
        f"Version: {debian_package_version(version)}\n"
        "Section: net\n"
        "Priority: optional\n"
        f"Architecture: {architecture}\n"
        f"Maintainer: TunnelBoard Release Engineering <{RELEASE_CONTACT}>\n"
        f"Depends: {', '.join(DEBIAN_DEPENDENCIES)}\n"
        f"Recommends: {', '.join(DEBIAN_RECOMMENDATIONS)}\n"
        f"Homepage: {PRODUCT_ORIGIN}\n"
        "Description: Multi-VPN desktop control center\n"
        " TunnelBoard runs isolated VPN connections and applies selective routing.\n"
    )


GPL_TEXT_MARKER = "The complete text of the GNU General Public License version 3 follows."
GPL_LATER_GRANT = (
    "either version 3 of the License, or (at your option) any later version"
)
BUNDLED_NOTICES = ("licenses/THIRD_PARTY_NOTICES.txt", "sbom.json")


def _dep5_text(paragraphs: Sequence[str]) -> str:
    """Indent a multi-paragraph field body, with " ." for each blank line."""
    lines: list[str] = []
    for index, paragraph in enumerate(paragraphs):
        if index:
            lines.append(" .")
        lines.extend(f" {line}" if line else " ." for line in paragraph.splitlines())
    return "\n".join(lines)


def debian_copyright(license_text: str, *, library_directory: str = "lib") -> str:
    """Render the DEP-5 copyright file of the DEB package.

    The notice comes from packaging/linux/LICENSE.txt, the one source of the
    project's license statement, without the full GPL text that follows it:
    Debian ships that text once, in /usr/share/common-licenses, and a package must
    reference it there rather than repeat it. The third-party notices stay in the
    application payload, and the file names where.
    """
    header, marker, _full_text = license_text.partition(GPL_TEXT_MARKER)
    if not marker:
        raise TunnelBoardError("the Linux license file does not mark the GPL text")
    paragraphs = [paragraph.strip() for paragraph in header.strip().split("\n\n")]
    name, _separator, copyright_line = paragraphs[0].partition("\n")
    holder = copyright_line.removeprefix("Copyright (C) ").strip()
    if name.strip() != "TunnelBoard" or holder == copyright_line.strip() or not holder:
        raise TunnelBoardError("the Linux license file does not state its copyright")
    notice = [p for p in paragraphs[1:] if not p.startswith("Third-party components")]
    third_party = [p for p in paragraphs[1:] if p.startswith("Third-party components")]
    if GPL_LATER_GRANT not in " ".join(" ".join(notice).split()) or len(third_party) != 1:
        raise TunnelBoardError("the Linux license file is not the reviewed GPL-3+ notice")
    application = f"/usr/{library_directory}/tunnelboard/_internal"
    locations = "\n".join(
        f"{application}/{relative}" for relative in BUNDLED_NOTICES
    )
    comment = [third_party[0], f"They are installed as:\n{locations}"]
    common_license = (
        "On Debian systems, the complete text of the GNU General Public License\n"
        'version 3 can be found in "/usr/share/common-licenses/GPL-3".'
    )
    return (
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
        "Upstream-Name: TunnelBoard\n"
        f"Upstream-Contact: TunnelBoard Release Engineering <{RELEASE_CONTACT}>\n"
        f"Source: {PRODUCT_ORIGIN}\n"
        f"Comment:\n{_dep5_text(comment)}\n"
        "\n"
        "Files: *\n"
        f"Copyright: {holder}\n"
        "License: GPL-3+\n"
        "\n"
        "License: GPL-3+\n"
        f"{_dep5_text([*notice, common_license])}\n"
    )


def linux_uninstall_script(*, library_directory: str, prefix: str = "/usr") -> str:
    """Clean each local user's proven runtime resources, then the native service.

    ``prefix`` exists so tests can execute the script against stub binaries.
    """
    application = f"{prefix}/{library_directory}/tunnelboard/TunnelBoard"
    service = (
        f"{prefix}/{library_directory}/tunnelboard/_internal/native/routing-service/"
        "tunnelboard-routing-service"
    )
    # Per-user cleanup is best effort: a stopped container runtime or an invalid
    # clients.json for one user must neither skip the other users nor abort the
    # package removal before the routing service is uninstalled, so its failure
    # is caught by the ``if``. Everything else stops on error, and the service
    # uninstall decides the script's exit status.
    return f"""#!/bin/sh
set -eu

case "${{1:-}}" in
  remove|0)
    getent passwd | while IFS=: read -r user _ uid _ _ home shell; do
      case "$uid:$shell" in
        0:*|[1-9][0-9][0-9][0-9]*:*) ;;
        *) continue ;;
      esac
      case "$shell" in
        */nologin|*/false) continue ;;
      esac
      config="$home/.local/share/tunnelboard/clients.json"
      if [ -f "$config" ]; then
        if ! runuser -u "$user" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$uid" \
          timeout 300 "{application}" --config "$config" --uninstall-cleanup-runtime; then
          echo "TunnelBoard: container cleanup for $user did not complete;" \
            "remove its TunnelBoard containers and images manually." >&2
        fi
      fi
    done
    "{service}" uninstall-package
    ;;
esac
"""


def bundled_library_names(rootfs: Path) -> tuple[str, ...]:
    """The shared libraries the staged payload carries for its own use."""
    application = rootfs / "usr/lib64/tunnelboard"
    return tuple(sorted({path.name for path in application.rglob("lib*.so*")}))


def rpm_private_requires(libraries: Sequence[str]) -> str:
    """Match every generated requirement on a library the payload carries.

    The names become an RPM macro body, so punctuation is quoted with brackets
    instead of backslashes.
    """
    names = "|".join(re.sub(r"([.+])", r"[\1]", name) for name in libraries)
    return f"^({names})[(].*$"


def rpm_spec(
    *,
    version: str,
    architecture: str,
    source_name: str,
    bundled_libraries: Sequence[str],
) -> str:
    requires = "\n".join(f"Requires:       {name}" for name in RPM_DEPENDENCIES)
    uninstall = linux_uninstall_script(library_directory="lib64").splitlines()
    uninstall_body = "\n".join(uninstall[1:])
    return f"""# The verified PyInstaller payload must remain byte-for-byte unchanged.
%global __os_install_post %{{nil}}
%global debug_package %{{nil}}
%global _build_id_links none
# The bundled libraries are private: advertising them would let the package manager
# satisfy other packages with copies that only this application can load.
%global __provides_exclude_from ^%{{_libdir}}/tunnelboard/.*$
%global __requires_exclude {rpm_private_requires(bundled_libraries)}

Name:           tunnelboard
Version:        {rpm_package_version(version)}
Release:        1%{{?dist}}
Summary:        Multi-VPN desktop control center
License:        GPL-3.0-or-later
URL:            {PRODUCT_ORIGIN}
Source0:        {source_name}
BuildArch:      {architecture}
{requires}

%description
TunnelBoard runs isolated VPN connections and applies selective routing.

%prep
%setup -q

%build

%install
mkdir -p %{{buildroot}}
cp -a usr %{{buildroot}}/

%files
/usr/bin/tunnelboard
%{{_libdir}}/tunnelboard/
/usr/share/applications/app.tunnelboard.desktop
/usr/share/icons/hicolor/512x512/apps/app.tunnelboard.desktop.png
/usr/share/metainfo/app.tunnelboard.desktop.metainfo.xml
%license /usr/share/licenses/tunnelboard/LICENSE.txt

%preun
{uninstall_body}

%changelog
* Mon Aug 24 2026 TunnelBoard Release Engineering <{RELEASE_CONTACT}> - {rpm_package_version(version)}-1
- Publish the native TunnelBoard desktop package.
"""


def validate_rpm_payload_digests(staged: Path, query_output: str) -> None:
    """Ensure every regular staged file has the same SHA-256 in the RPM."""

    packaged: dict[str, str] = {}
    for line in query_output.splitlines():
        name, separator, digest = line.partition("\t")
        if not separator or not name or name in packaged:
            raise TunnelBoardError("RPM file digest inventory is malformed")
        packaged[name] = digest
    for item in staged.rglob("*"):
        if not item.is_file() or item.is_symlink():
            continue
        name = "/" + item.relative_to(staged).as_posix()
        if packaged.get(name) != file_sha256(item):
            raise TunnelBoardError(f"RPM modified its verified payload: {name}")


def _linux_metadata_checks(root: Path, staged: Path) -> None:
    desktop_file = staged / "usr/share/applications/app.tunnelboard.desktop"
    metainfo = staged / "usr/share/metainfo/app.tunnelboard.desktop.metainfo.xml"
    desktop_validator = shutil.which("desktop-file-validate")
    if desktop_validator is None:
        raise TunnelBoardError("desktop-file-validate is required for Linux packages")
    run_checked([desktop_validator, str(desktop_file)], cwd=root)
    appstream = shutil.which("appstreamcli")
    if appstream is None:
        raise TunnelBoardError("appstreamcli is required for Linux packages")
    run_checked([appstream, "validate", "--no-net", str(metainfo)], cwd=root)


def build_deb(
    *,
    root: Path,
    bundle: Path,
    output_directory: Path,
    version: str,
    target: str,
    source_commit: str,
) -> NativePackageResult:
    architecture = package_architecture(target, "deb")
    dpkg_deb = shutil.which("dpkg-deb")
    if dpkg_deb is None:
        raise TunnelBoardError("dpkg-deb is required for DEB packaging")
    with tempfile.TemporaryDirectory(prefix="tunnelboard-deb-", dir=output_directory) as temporary:
        staging = Path(temporary) / "root"
        inventory = stage_linux_tree(
            root=root,
            bundle=bundle,
            destination=staging,
            package_format="deb",
            version=version,
            target=target,
            source_commit=source_commit,
        )
        control = staging / "DEBIAN/control"
        control.parent.mkdir(parents=True)
        control.write_text(
            debian_control(version=version, architecture=architecture),
            encoding="utf-8",
            newline="\n",
        )
        prerm = staging / "DEBIAN/prerm"
        prerm.write_text(
            linux_uninstall_script(library_directory="lib"),
            encoding="utf-8",
            newline="\n",
        )
        prerm.chmod(0o755)
        _linux_metadata_checks(root, staging)
        name = f"tunnelboard_{debian_package_version(version)}_{architecture}.deb"
        staged_artifact = Path(temporary) / name
        run_checked(
            [dpkg_deb, "--root-owner-group", "--build", str(staging), str(staged_artifact)],
            cwd=root,
        )
        scripts = run_captured([dpkg_deb, "--info", str(staged_artifact)], cwd=root)
        if any(token in scripts for token in ("preinst", "postinst", "postrm")):
            raise TunnelBoardError("DEB contains an unexpected maintainer script")
        extracted_control = Path(temporary) / "control"
        run_checked([dpkg_deb, "--control", str(staged_artifact), str(extracted_control)], cwd=root)
        packaged_prerm = extracted_control / "prerm"
        if (
            packaged_prerm.is_symlink()
            or not packaged_prerm.is_file()
            or packaged_prerm.read_text(encoding="utf-8")
            != linux_uninstall_script(library_directory="lib")
        ):
            raise TunnelBoardError("DEB uninstall cleanup does not match its reviewed source")
        artifact = output_directory / name
        shutil.copy2(staged_artifact, artifact)
    return NativePackageResult(
        "deb",
        artifact,
        architecture,
        debian_package_version(version),
        False,
        run_captured([dpkg_deb, "--version"], cwd=root).splitlines()[0],
        inventory,
    )


def _source_archive(source: Path, staged: Path, version: str) -> Path:
    directory_name = f"tunnelboard-{rpm_package_version(version)}"
    archive = staged / f"{directory_name}.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as output:
        output.add(source, arcname=directory_name, recursive=True)
    return archive


RPM_KEY_ID_RE = re.compile(r"Key ID ([0-9A-Fa-f]{8,40})")


def verify_rpm_signature(
    *,
    rpm: str,
    artifact: Path,
    signer: str,
    root: Path,
    gpg: str | None = None,
    runner: Callable[..., str] = run_captured,
) -> str:
    """Verify an RPM signature against the signer's key alone.

    A plain ``rpm -K`` checks digests and whatever keys the build host's RPM
    database happens to trust, so it proves nothing about who signed. The
    signer's public key is imported into a private, temporary database, the
    signature must verify there, and its key ID must belong to that key.
    Returns the primary key fingerprint.
    """
    gpg = gpg or shutil.which("gpg")
    if gpg is None:
        raise TunnelBoardError("gpg is required to verify the RPM signature")
    listing = runner([gpg, "--batch", "--with-colons", "--fingerprint", signer], cwd=root)
    keys: list[list[str]] = []
    expect_fingerprint = False
    for line in listing.splitlines():
        fields = line.split(":")
        if fields[0] in {"pub", "sub"}:
            if fields[0] == "pub":
                keys.append([])
            expect_fingerprint = bool(keys)
        elif fields[0] == "fpr" and expect_fingerprint and len(fields) > 9:
            keys[-1].append(fields[9].lower())
            expect_fingerprint = False
    if len(keys) != 1 or not keys[0]:
        raise TunnelBoardError("the RPM signer must name exactly one signing key")
    fingerprints = keys[0]
    with tempfile.TemporaryDirectory(prefix="tunnelboard-rpmdb-") as database:
        key_file = Path(database) / "signer.asc"
        key_file.write_text(
            runner([gpg, "--batch", "--armor", "--export", fingerprints[0]], cwd=root),
            encoding="utf-8",
        )
        runner([rpm, "--dbpath", database, "--import", str(key_file)], cwd=root)
        checked = runner([rpm, "--dbpath", database, "-K", str(artifact)], cwd=root)
    if "signatures ok" not in checked.lower() or "not ok" in checked.lower():
        raise TunnelBoardError("the RPM signature did not verify against the signing key")
    described = runner(
        [rpm, "-qp", "--queryformat", "%{RSAHEADER:pgpsig}\n", str(artifact)], cwd=root
    )
    match = RPM_KEY_ID_RE.search(described)
    if match is None or not any(
        fingerprint.endswith(match.group(1).lower()) for fingerprint in fingerprints
    ):
        raise TunnelBoardError("the RPM is not signed by the expected key")
    return fingerprints[0]


def build_rpm(
    *,
    root: Path,
    bundle: Path,
    output_directory: Path,
    version: str,
    target: str,
    source_commit: str,
    unsigned: bool,
) -> NativePackageResult:
    architecture = package_architecture(target, "rpm")
    rpmbuild = shutil.which("rpmbuild")
    rpm = shutil.which("rpm")
    if rpmbuild is None or rpm is None:
        raise TunnelBoardError("rpmbuild and rpm are required for RPM packaging")
    with tempfile.TemporaryDirectory(prefix="tunnelboard-rpm-", dir=output_directory) as temporary:
        staging = Path(temporary)
        rootfs = staging / "payload"
        inventory = stage_linux_tree(
            root=root,
            bundle=bundle,
            destination=rootfs,
            package_format="rpm",
            version=version,
            target=target,
            source_commit=source_commit,
        )
        _linux_metadata_checks(root, rootfs)
        top = staging / "rpmbuild"
        for name in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (top / name).mkdir(parents=True)
        source = _source_archive(rootfs, top / "SOURCES", version)
        libraries = bundled_library_names(rootfs)
        if not libraries:
            raise TunnelBoardError("the RPM payload carries no bundled libraries")
        spec = top / "SPECS/tunnelboard.spec"
        spec.write_text(
            rpm_spec(
                version=version,
                architecture=architecture,
                source_name=source.name,
                bundled_libraries=libraries,
            ),
            encoding="utf-8",
            newline="\n",
        )
        lowered = spec.read_text(encoding="utf-8").lower()
        if any(token in lowered for token in ("%pre\n", "%post\n", "%postun\n")):
            raise TunnelBoardError("RPM spec contains an unexpected scriptlet")
        run_checked(
            [rpmbuild, "-bb", "--define", f"_topdir {top}", str(spec)],
            cwd=root,
        )
        built = sorted((top / "RPMS").rglob("tunnelboard-*.rpm"))
        if len(built) != 1:
            raise TunnelBoardError("RPM build did not produce exactly one binary package")
        # Validate and sign the package where rpmbuild left it; only a package
        # that passed every check is moved to its published name.
        artifact = built[0]
        published = output_directory / (
            f"tunnelboard-{rpm_package_version(version)}-1.{architecture}.rpm"
        )
        digest_inventory = run_captured(
            [
                rpm,
                "-qp",
                "--queryformat",
                "[%{FILENAMES}\t%{FILEDIGESTS}\n]",
                str(artifact),
            ],
            cwd=root,
        )
        validate_rpm_payload_digests(rootfs, digest_inventory)
        private = re.compile(rpm_private_requires(libraries))
        for query in ("--requires", "--provides"):
            entries = run_captured([rpm, "-qp", query, str(artifact)], cwd=root)
            if any(private.match(entry) for entry in entries.splitlines()):
                raise TunnelBoardError(
                    f"RPM exposes a private bundled library through {query}"
                )
        signed = False
        if not unsigned:
            signer = os.environ.get("TUNNELBOARD_RPM_GPG_NAME")
            rpmsign = shutil.which("rpmsign")
            if not signer or rpmsign is None:
                raise TunnelBoardError(
                    "signed RPM packaging requires TUNNELBOARD_RPM_GPG_NAME and rpmsign"
                )
            run_checked(
                [rpmsign, "--define", f"_gpg_name {signer}", "--addsign", str(artifact)],
                cwd=root,
            )
            signed = True
        scripts = run_captured([rpm, "-qp", "--scripts", str(artifact)], cwd=root)
        for required in ("--uninstall-cleanup-runtime", "uninstall-package"):
            if required not in scripts:
                raise TunnelBoardError("RPM is missing its reviewed uninstall cleanup")
        if any(token in scripts.lower() for token in FORBIDDEN_PACKAGE_ACTIONS):
            raise TunnelBoardError("RPM uninstall cleanup contains an unsafe action")
        run_checked([rpm, "-K", str(artifact)], cwd=root)
        if signed:
            verify_rpm_signature(rpm=rpm, artifact=artifact, signer=signer, root=root)
        os.replace(artifact, published)
    return NativePackageResult(
        "rpm",
        published,
        architecture,
        rpm_package_version(version),
        signed,
        run_captured([rpmbuild, "--version"], cwd=root).strip(),
        inventory,
    )


def _windows_signtool() -> str:
    from .desktop_packaging import windows_signtool

    return windows_signtool()


def _sign_windows_file(path: Path, *, root: Path) -> None:
    signtool = _windows_signtool()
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
            str(path),
        ],
        cwd=root,
    )
    run_checked([signtool, "verify", "/pa", str(path)], cwd=root)


def _wix() -> str:
    executable = shutil.which("wix") or shutil.which("wix.exe")
    if executable is None:
        raise TunnelBoardError("WiX is required for Windows installer packaging")
    return executable


def _windows_payload(
    *,
    bundle: Path,
    destination: Path,
    package_format: str,
    version: str,
    target: str,
    source_commit: str,
) -> tuple[Path, tuple[str, ...]]:
    payload = destination / "TunnelBoard"
    shutil.copytree(bundle, payload, symlinks=True)
    write_json(
        payload / PACKAGE_INFO_FILENAME,
        package_info_document(
            package_format=package_format,
            version=version,
            target=target,
            source_commit=source_commit,
        ),
    )
    inventory = tuple(
        item.relative_to(payload).as_posix()
        for item in sorted(payload.rglob("*"))
        if item.is_file()
    )
    return payload, inventory


def build_windows_msi(
    *,
    root: Path,
    bundle: Path,
    output_directory: Path,
    version: str,
    target: str,
    source_commit: str,
    unsigned: bool,
) -> NativePackageResult:
    architecture = package_architecture(target, "msi")
    package_version = windows_package_version(version, unsigned=unsigned)
    wix = _wix()
    with tempfile.TemporaryDirectory(prefix="tunnelboard-msi-", dir=output_directory) as temporary:
        staging = Path(temporary)
        payload, inventory = _windows_payload(
            bundle=bundle,
            destination=staging,
            package_format="msi",
            version=version,
            target=target,
            source_commit=source_commit,
        )
        name = f"tunnelboard-{version}-{target}.msi"
        staged_artifact = staging / name
        run_checked(
            [
                wix,
                "build",
                "-acceptEula",
                "wix7",
                str(root / "packaging/windows/package.wxs"),
                "-arch",
                "arm64" if architecture == "arm64" else "x64",
                "-d",
                f"Version={package_version}",
                "-d",
                f"PayloadDir={payload}",
                "-d",
                f"IconPath={root / 'packaging/icons/tunnelboard.ico'}",
                "-o",
                str(staged_artifact),
            ],
            cwd=root,
        )
        if not unsigned:
            _sign_windows_file(staged_artifact, root=root)
        artifact = output_directory / name
        shutil.copy2(staged_artifact, artifact)
    return NativePackageResult(
        "msi",
        artifact,
        architecture,
        package_version,
        not unsigned,
        run_captured([wix, "--version"], cwd=root).strip(),
        inventory,
    )


def verify_microsoft_bootstrapper(path: Path, *, root: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise TunnelBoardError("the WebView2 Evergreen bootstrapper is missing or unsafe")
    signtool = _windows_signtool()
    verification = run_captured(
        [signtool, "verify", "/pa", "/v", str(path)],
        cwd=root,
    )
    if "microsoft corporation" not in verification.lower():
        raise TunnelBoardError(
            "the WebView2 Evergreen bootstrapper is not signed by Microsoft Corporation"
        )


def build_windows_setup(
    *,
    root: Path,
    msi: Path,
    webview2_bootstrapper: Path,
    output_directory: Path,
    version: str,
    target: str,
    unsigned: bool,
) -> NativePackageResult:
    architecture = package_architecture(target, "setup")
    package_version = windows_package_version(version, unsigned=unsigned)
    verify_microsoft_bootstrapper(webview2_bootstrapper, root=root)
    wix = _wix()
    with tempfile.TemporaryDirectory(prefix="tunnelboard-setup-", dir=output_directory) as temporary:
        staging = Path(temporary)
        name = f"tunnelboard-{version}-{target}-setup.exe"
        unsigned_bundle = staging / f"unsigned-{name}"
        run_checked(
            [
                wix,
                "build",
                "-acceptEula",
                "wix7",
                str(root / "packaging/windows/bundle.wxs"),
                "-arch",
                "arm64" if architecture == "arm64" else "x64",
                "-ext",
                "WixToolset.BootstrapperApplications.wixext",
                "-ext",
                "WixToolset.Util.wixext",
                "-d",
                f"Version={package_version}",
                "-d",
                f"MsiPath={msi}",
                "-d",
                f"WebView2Bootstrapper={webview2_bootstrapper}",
                "-d",
                f"IconPath={root / 'packaging/icons/tunnelboard.ico'}",
                "-d",
                f"LogoPath={root / 'packaging/icons/tunnelboard.png'}",
                "-o",
                str(unsigned_bundle),
            ],
            cwd=root,
        )
        final_bundle = unsigned_bundle
        if not unsigned:
            engine = staging / "burn-engine.exe"
            reattached = staging / name
            run_checked(
                [wix, "burn", "detach", str(unsigned_bundle), "-engine", str(engine)],
                cwd=root,
            )
            _sign_windows_file(engine, root=root)
            run_checked(
                [
                    wix,
                    "burn",
                    "reattach",
                    str(unsigned_bundle),
                    "-engine",
                    str(engine),
                    "-o",
                    str(reattached),
                ],
                cwd=root,
            )
            _sign_windows_file(reattached, root=root)
            final_bundle = reattached
        artifact = output_directory / name
        shutil.copy2(final_bundle, artifact)
    return NativePackageResult(
        "setup",
        artifact,
        architecture,
        package_version,
        not unsigned,
        run_captured([wix, "--version"], cwd=root).strip(),
        (msi.name, webview2_bootstrapper.name),
    )


def build_native_packages(
    *,
    root: Path,
    bundle: Path,
    output_directory: Path,
    version: str,
    target: str,
    source_commit: str,
    expected_inventory: Sequence[Mapping[str, object]],
    formats: Sequence[str],
    unsigned: bool,
    webview2_bootstrapper: Path | None = None,
) -> tuple[NativePackageResult, ...]:
    selected = validate_requested_formats(target, formats)
    if not selected:
        return ()
    validate_package_sources(root)
    validate_payload_inventory(bundle, expected_inventory)
    output_directory.mkdir(parents=True, exist_ok=True)
    results: list[NativePackageResult] = []
    msi: Path | None = None
    for package_format in selected:
        if package_format == "deb":
            result = build_deb(
                root=root,
                bundle=bundle,
                output_directory=output_directory,
                version=version,
                target=target,
                source_commit=source_commit,
            )
        elif package_format == "rpm":
            result = build_rpm(
                root=root,
                bundle=bundle,
                output_directory=output_directory,
                version=version,
                target=target,
                source_commit=source_commit,
                unsigned=unsigned,
            )
        elif package_format == "msi":
            result = build_windows_msi(
                root=root,
                bundle=bundle,
                output_directory=output_directory,
                version=version,
                target=target,
                source_commit=source_commit,
                unsigned=unsigned,
            )
            msi = result.artifact
        else:
            if msi is None or webview2_bootstrapper is None:
                raise TunnelBoardError(
                    "Windows setup requires its built MSI and WebView2 bootstrapper"
                )
            result = build_windows_setup(
                root=root,
                msi=msi,
                webview2_bootstrapper=webview2_bootstrapper,
                output_directory=output_directory,
                version=version,
                target=target,
                unsigned=unsigned,
            )
        results.append(result)
    return tuple(results)
