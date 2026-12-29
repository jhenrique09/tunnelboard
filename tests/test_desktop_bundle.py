# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import importlib.util
import json
import plistlib
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from os import environ
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.desktop_packaging import (
    LINUX_SYSTEM_GUI_LIBRARIES,
    MACOS_MINIMUM_VERSION,
    DesktopTarget,
    _verify_archive_artifact,
    add_linux_portable_uninstaller,
    bundled_linux_entries,
    desktop_build_channel,
    generate_dmg_background,
    generate_icons,
    linux_system_library_names,
    notarize_artifact,
    package_directory,
    prepare_native_routing_resources,
    publish_desktop_deliverables,
    read_driver_manifest,
    remove_linux_bundle_rpaths,
    sbom_document,
    validate_native_system_version,
    verify_artifact,
    verify_macos_binary_compatibility,
    windows_file_version,
    write_catalogue_module,
    write_windows_version_file,
)
from tunnelboard.drivers import RELEASE_IMAGE_KINDS, SUPPORTED_DRIVERS
from tunnelboard.errors import TunnelBoardError
from tunnelboard.singbox import ReleaseAsset
from tunnelboard_tunnel_contract import CONTRACT_VERSION


class DesktopTargetTestCase(unittest.TestCase):
    def test_build_versions_expose_channel_and_windows_resource_metadata(self):
        self.assertEqual(desktop_build_channel("0.0.0-ci.184"), "development")
        self.assertEqual(desktop_build_channel("1.2.3"), "release")
        self.assertEqual(windows_file_version("0.0.0-ci.184"), (0, 0, 0, 184))
        self.assertEqual(windows_file_version("1.2.3-beta.1"), (1, 2, 3, 0))
        with tempfile.TemporaryDirectory() as temporary:
            resource = Path(temporary) / "windows-version-info.txt"
            write_windows_version_file(resource, "1.2.3")
            document = resource.read_text(encoding="utf-8")
        self.assertIn("filevers=(1, 2, 3, 0)", document)
        self.assertIn("StringStruct('ProductVersion', '1.2.3')", document)
        self.assertIn("StringStruct('OriginalFilename', 'TunnelBoard.exe')", document)

    def test_native_resource_assembly_uses_current_service_version_and_offline_catalogue(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "routing-service").mkdir()
            output = root / "native"
            commands = []

            def build(arguments, *, cwd, environment=None):
                commands.append((arguments, cwd, environment))
                Path(arguments[arguments.index("-o") + 1]).write_bytes(b"service-v1")

            asset = ReleaseAsset("sing-box.tar.gz", "https://example.invalid/sing-box", "a" * 64, 7)
            with (
                patch("tunnelboard.desktop_packaging.release_asset", return_value=asset),
                patch("tunnelboard.desktop_packaging.extract_binary", return_value=b"sing-box"),
                patch("tunnelboard.desktop_packaging.run_checked", side_effect=build),
            ):
                catalogue = prepare_native_routing_resources(
                    root=root,
                    output_directory=output,
                    target=DesktopTarget.detect(system="Darwin", machine="arm64"),
                    commit="a" * 40,
                    sing_box_version="1.14.10",
                    fetcher=lambda _url: b"archive",
                )

        self.assertEqual(catalogue["routing_service"]["version"], "25")
        self.assertEqual(catalogue["service_protocol_version"], 1)
        self.assertEqual(catalogue["target"], "darwin/arm64")
        self.assertIn("-trimpath", commands[0][0])
        self.assertEqual(commands[0][2]["CGO_ENABLED"], "0")

    def test_windows_arm64_native_resources_are_built_for_the_native_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "routing-service").mkdir()
            output = root / "native"
            commands = []

            def build(arguments, *, cwd, environment=None):
                commands.append((arguments, environment))
                Path(arguments[arguments.index("-o") + 1]).write_bytes(b"service")

            asset = ReleaseAsset(
                "sing-box-1.14.10-windows-arm64.zip",
                "https://example.invalid/sing-box",
                "a" * 64,
                7,
            )
            with (
                patch("tunnelboard.desktop_packaging.release_asset", return_value=asset),
                patch("tunnelboard.desktop_packaging.extract_binary", return_value=b"sing-box"),
                patch("tunnelboard.desktop_packaging.run_checked", side_effect=build),
            ):
                catalogue = prepare_native_routing_resources(
                    root=root,
                    output_directory=output,
                    target=DesktopTarget.detect(system="Windows", machine="ARM64"),
                    commit="a" * 40,
                    sing_box_version="1.14.10",
                    fetcher=lambda _url: b"archive",
                )

        self.assertEqual(catalogue["target"], "windows/arm64")
        self.assertEqual(commands[0][1]["GOOS"], "windows")
        self.assertEqual(commands[0][1]["GOARCH"], "arm64")
        self.assertEqual(
            catalogue["routing_service"]["filename"],
            "tunnelboard-routing-service.exe",
        )
        self.assertEqual(catalogue["sing_box"]["filename"], "sing-box.exe")

    def test_supported_native_targets_are_normalized_strictly(self):
        self.assertEqual(
            DesktopTarget.detect(system="Darwin", machine="aarch64").name,
            "macos-arm64",
        )
        self.assertEqual(
            DesktopTarget.detect(
                system="Darwin", machine="aarch64"
            ).minimum_system_version,
            "26.0",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Linux", machine="AMD64").name,
            "linux-x86_64",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Linux", machine="aarch64").name,
            "linux-arm64",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Darwin", machine="x86_64").name,
            "macos-x86_64",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Darwin", machine="x86_64").extension,
            ".dmg",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Windows", machine="x86_64").image_platform,
            "linux/amd64",
        )
        windows_arm64 = DesktopTarget.detect(system="Windows", machine="ARM64")
        self.assertEqual(windows_arm64.name, "windows-arm64")
        self.assertEqual(windows_arm64.image_platform, "linux/arm64")

    def test_cross_and_unsupported_targets_are_refused(self):
        for system, machine in (
            ("Darwin", "i386"),
            ("Linux", "ppc64le"),
            ("Windows", "i686"),
            ("FreeBSD", "x86_64"),
        ):
            with self.subTest(system=system, machine=machine), self.assertRaises(TunnelBoardError):
                DesktopTarget.detect(system=system, machine=machine)

    def test_macos_build_host_must_meet_the_compatibility_floor(self):
        target = DesktopTarget.detect(system="Darwin", machine="arm64")

        self.assertEqual(
            validate_native_system_version(target, system_version="26.0"),
            "26.0",
        )
        with self.assertRaisesRegex(TunnelBoardError, "macOS 26.0 or newer"):
            validate_native_system_version(target, system_version="25.6.9")

    def test_macos_binary_verification_rejects_a_newer_deployment_target(self):
        target = DesktopTarget.detect(system="Darwin", machine="arm64")
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / "TunnelBoard.app"
            executable = bundle / "Contents/MacOS/TunnelBoard"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"\xcf\xfa\xed\xfecontent")
            output = """
Load command 9
      cmd LC_BUILD_VERSION
  cmdsize 32
 platform 1
    minos 27.0
      sdk 27.0
"""
            with (
                patch("tunnelboard.desktop_packaging.shutil.which", return_value="otool"),
                patch(
                    "tunnelboard.desktop_packaging.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        ["otool"], 0, stdout=output, stderr=""
                    ),
                ),
                self.assertRaisesRegex(TunnelBoardError, "requires macOS 27.0"),
            ):
                verify_macos_binary_compatibility(bundle, target)

    def test_macos_binary_verification_records_compatible_slices(self):
        target = DesktopTarget.detect(system="Darwin", machine="arm64")
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / "TunnelBoard.app"
            executable = bundle / "Contents/MacOS/TunnelBoard"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"\xcf\xfa\xed\xfecontent")
            output = """
Load command 9
      cmd LC_BUILD_VERSION
  cmdsize 32
 platform 1
    minos 11.0
      sdk 15.2
"""
            with (
                patch("tunnelboard.desktop_packaging.shutil.which", return_value="otool"),
                patch(
                    "tunnelboard.desktop_packaging.subprocess.run",
                    return_value=subprocess.CompletedProcess(
                        ["otool"], 0, stdout=output, stderr=""
                    ),
                ),
            ):
                result = verify_macos_binary_compatibility(bundle, target)

        self.assertEqual(result["declared_minimum"], "26.0")
        self.assertEqual(result["mach_o_files"][0]["minimum_versions"], ["11.0"])

    def test_spec_declares_the_contract_source_and_modules(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('drivers/contract/src', source)
        self.assertIn('"tunnelboard_tunnel_contract.models"', source)
        self.assertIn('"tunnelboard_tunnel_contract.protocol"', source)

    def test_frozen_entrypoint_is_separate_from_checkout_build_tooling(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/desktop_entry.py").read_text(encoding="utf-8")
        spec = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn("from tunnelboard.desktop import main", source)
        self.assertNotIn("native_resources", source)
        self.assertIn('root / "packaging/desktop_entry.py"', spec)
        self.assertNotIn('root / "scripts/run-desktop.py"', spec)
        self.assertIn('(str(native_resources / name), "native/routing-service")', spec)
        self.assertIn('"routing-service.manifest.json"', spec)

    def test_spec_collects_the_offline_localization_catalogues(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn(
            'collect_data_files("tunnelboard", includes=["localization/catalogues/*.json"])',
            source,
        )

    def test_spec_excludes_unused_gui_backends_for_each_target(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('excluded_by_target = {', source)
        self.assertIn('"_tkinter"', source)
        self.assertIn('"webview.platforms.qt"', source)

    def test_spec_excludes_cryptography_outside_linux(self):
        root = Path(__file__).resolve().parent.parent
        namespace = {}
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")
        block = source[source.index("excluded_by_target = {") : source.index("if target not in")]
        exec(block, namespace)
        excluded = namespace["excluded_by_target"]

        for target in ("macos-arm64", "macos-x86_64", "windows-x86_64", "windows-arm64"):
            with self.subTest(target=target):
                self.assertIn("cryptography", excluded[target])
        for target in ("linux-x86_64", "linux-arm64"):
            with self.subTest(target=target):
                self.assertNotIn("cryptography", excluded[target])

    def test_spec_collects_only_explicit_native_credential_backends(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('"keyring.backends.macOS"', source)
        self.assertIn('"keyring.backends.SecretService"', source)
        self.assertIn('"keyring.backends.Windows"', source)
        self.assertIn('"keyring.backends.file"', source)
        self.assertIn('"keyrings"', source)

    def test_the_sbom_records_the_release_version_of_tunnelboard(self):
        with patch(
            "tunnelboard.desktop_packaging.importlib.metadata.version",
            return_value="0.dev0",
        ):
            document = sbom_document("1.4.2")

        application = next(
            component for component in document["components"]
            if component["name"] == "tunnelboard"
        )
        self.assertEqual(application["version"], "1.4.2")
        self.assertEqual(document["metadata"]["component"]["version"], "1.4.2")

    def test_credential_dependencies_are_in_the_sbom_inventory(self):
        with patch(
            "tunnelboard.desktop_packaging.importlib.metadata.version",
            side_effect=lambda name: "25.7.0" if name == "keyring" else "1.0.0",
        ):
            components = sbom_document("1.0")["components"]

        names = {component["name"] for component in components}
        self.assertIn("keyring", names)
        self.assertIn("cryptography", names)
        self.assertIn("pycryptodomex", names)
        self.assertIn("SecretStorage", names)
        self.assertIn("pywin32-ctypes", names)
        self.assertIn("backports.tarfile", names)
        self.assertIn("lazy-importer", names)

    def test_desktop_packaging_builds_the_frontend_in_pywebview_mode(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "tunnelboard/desktop_packaging.py").read_text(encoding="utf-8")

        self.assertIn(
            'frontend_environment["TUNNELBOARD_FRONTEND_MODE"] = "desktop"', source
        )
        self.assertIn('"native_packages.pyc"', source)
        self.assertIn("add_linux_portable_uninstaller(bundle, selected_target)", source)
        self.assertIn("remove_linux_bundle_rpaths(bundle, selected_target)", source)

    def test_linux_bundle_removes_rpaths_from_every_elf_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            executable = bundle / "TunnelBoard"
            executable.write_bytes(b"\x7fELFpayload")
            (bundle / "metadata.json").write_text("{}", encoding="utf-8")
            target = DesktopTarget.detect(system="Linux", machine="aarch64")

            with (
                patch(
                    "tunnelboard.desktop_packaging.shutil.which",
                    side_effect=lambda name: name,
                ),
                patch("tunnelboard.desktop_packaging.run_checked") as checked,
                patch(
                    "tunnelboard.desktop_packaging.run_captured",
                    side_effect=[
                        b" 0x0 (RUNPATH) Library runpath: [/runner/python]",
                        b"/runner/python\n",
                        b"",
                    ],
                ) as captured,
            ):
                changed = remove_linux_bundle_rpaths(bundle, target)

            self.assertEqual(changed, 1)
            checked.assert_called_once_with(
                ["patchelf", "--remove-rpath", str(executable)], cwd=bundle
            )
            self.assertEqual(captured.call_count, 3)
            captured.assert_any_call(
                ["readelf", "--dynamic", str(executable)], cwd=bundle
            )

    def test_linux_bundle_preserves_origin_relative_search_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            executable = bundle / "TunnelBoard"
            executable.write_bytes(b"\x7fELFpayload")
            target = DesktopTarget.detect(system="Linux", machine="x86_64")

            with (
                patch(
                    "tunnelboard.desktop_packaging.shutil.which",
                    side_effect=lambda name: name,
                ),
                patch("tunnelboard.desktop_packaging.run_checked") as checked,
                patch(
                    "tunnelboard.desktop_packaging.run_captured",
                    side_effect=[
                        b" 0x0 (RUNPATH) Library runpath: [$ORIGIN:/runner/python]",
                        b"$ORIGIN:/runner/python\n",
                        b"$ORIGIN\n",
                    ],
                ),
            ):
                changed = remove_linux_bundle_rpaths(bundle, target)

            self.assertEqual(changed, 1)
            checked.assert_called_once_with(
                ["patchelf", "--set-rpath", "$ORIGIN", str(executable)],
                cwd=bundle,
            )

    def test_linux_portable_uninstaller_has_bounded_self_removal(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "tunnelboard/desktop_packaging.py").read_text(
            encoding="utf-8"
        )

        self.assertIn('basename -- "$bundle_root"', source)
        self.assertIn('[ ! -x "$bundle_root/TunnelBoard" ]', source)
        self.assertIn("--uninstall-cleanup-runtime", source)
        self.assertIn("uninstall-package", source)
        self.assertIn('rm -rf -- "$bundle_root"', source)

    def test_linux_portable_uninstaller_is_executable_and_platform_specific(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / "TunnelBoard"
            service = bundle / "_internal/native/routing-service/tunnelboard-routing-service"
            service.parent.mkdir(parents=True)
            (bundle / "TunnelBoard").write_bytes(b"application")
            service.write_bytes(b"service")

            result = add_linux_portable_uninstaller(
                bundle,
                DesktopTarget.detect(system="Linux", machine="x86_64"),
            )

            self.assertEqual(result, bundle / "uninstall-tunnelboard")
            self.assertTrue(result.stat().st_mode & stat.S_IXUSR)
            document = result.read_text(encoding="utf-8")
            self.assertIn("uninstall-package", document)
            self.assertIn('rm -rf -- "$bundle_root"', document)

            mac_bundle = Path(temporary) / "TunnelBoard.app"
            mac_bundle.mkdir()
            self.assertIsNone(
                add_linux_portable_uninstaller(
                    mac_bundle,
                    DesktopTarget.detect(system="Darwin", machine="arm64"),
                )
            )
            self.assertFalse((mac_bundle / "uninstall-tunnelboard").exists())

    def test_macos_bundle_does_not_hide_the_dock_icon_unconditionally(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertNotIn('"LSUIElement"', source)

    def test_spec_reads_the_macos_minimum_version_from_the_generator(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('os.environ.get("TUNNELBOARD_BUILD_MINIMUM_SYSTEM_VERSION")', source)
        self.assertIn('"LSMinimumSystemVersion": minimum_system_version', source)

    def test_spec_declares_the_supported_macos_localizations(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(
            encoding="utf-8"
        )

        self.assertIn('"CFBundleDevelopmentRegion": "en"', source)
        self.assertIn('"CFBundleLocalizations": ["en", "pt-BR"]', source)

    def test_spec_embeds_the_windows_file_version_resource(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(
            encoding="utf-8"
        )

        self.assertIn('os.environ.get("TUNNELBOARD_BUILD_WINDOWS_VERSION_FILE")', source)
        self.assertIn("version=str(windows_version_file)", source)

    def test_release_workflow_matrix_covers_all_supported_architectures(self):
        root = Path(__file__).resolve().parent.parent
        build = runpy.run_path(str(root / "scripts/ci/release-matrix.py"))[
            "build_release_matrices"
        ]
        packages = build("workflow_dispatch", "all")["packages"]["include"]
        runners = {entry["host_target"]: entry["runner"] for entry in packages}
        self.assertEqual(
            set(runners),
            {
                "windows-x86_64",
                "windows-arm64",
                "linux-x86_64",
                "linux-arm64",
                "macos-arm64",
                "macos-x86_64",
            },
        )
        self.assertEqual(runners["linux-arm64"], "ubuntu-22.04-arm")
        self.assertEqual(runners["windows-arm64"], "windows-11-arm")
        self.assertEqual(runners["macos-x86_64"], "macos-26-intel")

    def test_release_arm_driver_images_use_the_native_linux_build_target(self):
        root = Path(__file__).resolve().parent.parent
        build = runpy.run_path(str(root / "scripts/ci/release-matrix.py"))[
            "build_release_matrices"
        ]
        for platforms in ("all", "macos"):
            drivers = build("workflow_dispatch", platforms)["drivers"]["include"]
            arm, = [entry for entry in drivers if entry["artifact"].endswith("-arm64")]
            with self.subTest(platforms=platforms):
                self.assertEqual(arm["runner"], "ubuntu-22.04-arm")
                self.assertEqual(arm["host_target"], "linux-arm64")

    def test_linux_workflow_jobs_install_pygobject_build_dependencies(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                # The Debian package job here; validation in desktop-validate.yml.
                self.assertGreaterEqual(source.count("libgirepository1.0-dev"), 1)
                self.assertGreaterEqual(source.count("patchelf"), 2)
        validation = (root / ".github/workflows/desktop-validate.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("libgirepository1.0-dev", validation)

    def test_fedora_package_jobs_use_the_container_python_and_headers(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            rpm_job = source.split("container: fedora:44", 1)[1]
            with self.subTest(workflow=name):
                self.assertIn("python3-devel python3-pip", rpm_job)
                self.assertIn("glibc-langpack-en", rpm_job)
                self.assertIn("python3 -m venv .venv", rpm_job)
                self.assertIn(
                    ".venv/bin/python scripts/install-locked-build-environment.py",
                    rpm_job,
                )
                self.assertIn(
                    "xvfb-run --auto-servernum .venv/bin/python "
                    "scripts/build-desktop.py",
                    rpm_job,
                )
                self.assertNotIn("actions/setup-python", rpm_job)

    def test_fedora_package_jobs_install_git_before_checkout(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            rpm_job = source.split("container: fedora:44", 1)[1]
            with self.subTest(workflow=name):
                self.assertLess(
                    rpm_job.index("Install Fedora native package toolchain"),
                    rpm_job.index("actions/checkout@"),
                )
                self.assertIn(
                    'git config --global --add safe.directory "$GITHUB_WORKSPACE"',
                    rpm_job,
                )

    def test_linux_packages_are_installed_in_pristine_containers(self):
        workflows = Path(__file__).resolve().parent.parent / ".github/workflows"
        reusable = (workflows / "desktop-linux-install.yml").read_text(encoding="utf-8")
        rpm, deb = reusable.split("\n  rpm:\n", 1)[1].split("\n  deb:\n", 1)
        self.assertIn('image: ["fedora:44", "fedora:45"]', rpm)
        self.assertIn(
            'image: ["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04"]', deb
        )
        for body, package, display in (
            (rpm, "./desktop-artifacts/*.rpm", "xorg-x11-server-Xvfb"),
            (deb, "./desktop-artifacts/*.deb", "xauth xvfb"),
        ):
            with self.subTest(package=package):
                self.assertIn("container: ${{ matrix.image }}", body)
                # The display server comes after the package, so a library the
                # package wrongly claims to provide is missing here.
                self.assertLess(body.index(package), body.index(display))
                self.assertIn("/usr/bin/tunnelboard --diagnose", body)
                self.assertIn("remove --", body)
        for name, prefix in (("desktop-build.yml", "desktop-"), ("desktop-release.yml", "release-")):
            source = (workflows / name).read_text(encoding="utf-8")
            desktop = "desktop-" if prefix == "desktop-" else "release-desktop-"
            with self.subTest(workflow=name):
                self.assertIn("uses: ./.github/workflows/desktop-linux-install.yml", source)
                self.assertIn(f"desktop_prefix: {desktop}\n", source)
                self.assertIn(f"rpm_prefix: {prefix}rpm-\n", source)
                self.assertIn(f"name: {desktop}${{{{ matrix.host_target }}}}", source)
                self.assertIn(f"name: {prefix}rpm-${{{{ matrix.host_target }}}}", source)

    def test_linux_bundles_leave_the_system_interface_libraries_out(self):
        entries = [
            ("libgtk-3.so.0", "/lib/libgtk-3.so.0", "BINARY"),
            ("libstdc++.so.6", "/lib/libstdc++.so.6", "BINARY"),
            ("librsvg-2.so.2", "/lib/librsvg-2.so.2", "BINARY"),
            ("libssl.so.3", "/lib/libssl.so.3", "BINARY"),
            ("libpython3.14.so.1.0", "/opt/libpython3.14.so.1.0", "BINARY"),
            ("lib/gdk-pixbuf/loaders/svg.so", "/lib/pixbuf/svg.so", "BINARY"),
            ("gio_modules/libgiognutls.so", "/lib/gio/libgiognutls.so", "BINARY"),
            ("share/locale/de/gtk30.mo", "/usr/share/locale/de/gtk30.mo", "DATA"),
            ("pyi_rth_gtk", "/hooks/pyi_rth_gtk.py", "PYSOURCE"),
            ("pyi_rth_gi", "/hooks/pyi_rth_gi.py", "PYSOURCE"),
        ]
        loaded = {
            "/lib/libwebkit2gtk-4.1.so.0": ("libstdc++.so.6",),
            "/lib/pixbuf/svg.so": ("librsvg-2.so.2",),
            "/lib/gio/libgiognutls.so": ("libssl.so.3",),
        }

        def runner(arguments, *, cwd):
            if arguments[0].endswith("ldconfig"):
                return "".join(
                    f"\t{name} (libc6,AArch64) => /lib/{name}\n"
                    for name in LINUX_SYSTEM_GUI_LIBRARIES
                ).encode()
            return "".join(
                f"\t{name} => /lib/{name} (0x0000ffff)\n"
                for name in loaded.get(arguments[1], ())
            ).encode()

        with patch(
            "tunnelboard.desktop_packaging.shutil.which",
            side_effect=lambda name, **_options: f"/sbin/{name}",
        ):
            names = linux_system_library_names(entries, runner)
            with self.assertRaisesRegex(TunnelBoardError, "libgtk-3.so.0 is required"):
                linux_system_library_names((), lambda *_arguments, **_options: b"")
        self.assertEqual(
            [entry[0] for entry in bundled_linux_entries(entries, names)],
            ["libssl.so.3", "libpython3.14.so.1.0", "pyi_rth_gi"],
        )

    def test_windows_installed_diagnostic_reports_the_native_error(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("tunnelboard-installed-diagnostic.stderr.txt", source)
                self.assertIn("Get-Content -LiteralPath $diagnosticError", source)
                self.assertIn("Installed application diagnostic failed with", source)

    def test_windows_workflows_accept_the_pinned_wix_7_eula(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn('WIX_VERSION: "7.0.1"', source)
                self.assertIn("wix eula accept wix7", source)

    def test_linux_frozen_diagnostics_run_in_a_virtual_display(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("xauth xvfb", source)
                self.assertIn(
                    "if: runner.os == 'Linux'\n"
                    "        env:\n"
                    '          NO_AT_BRIDGE: "1"\n'
                    "        run: xvfb-run --auto-servernum python "
                    "scripts/build-desktop.py",
                    source,
                )
                self.assertIn("if: runner.os == 'macOS'", source)
                self.assertIn("run: python scripts/build-desktop.py", source)

    def test_desktop_workflows_pin_official_actions_to_commits(self):
        root = Path(__file__).resolve().parent.parent
        for name in (
            "desktop-ci.yml",
            "desktop-build.yml",
            "desktop-release.yml",
            "desktop-validate.yml",
            "site.yml",
        ):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            uses = re.findall(r"uses: (actions/[^@\s]+)@([^\s]+)", source)
            self.assertTrue(uses)
            for action, revision in uses:
                with self.subTest(workflow=name, action=action):
                    self.assertRegex(revision, r"^[0-9a-f]{40}$")

    def test_release_workflow_builds_native_installers_and_creates_the_release_tag(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / ".github/workflows/desktop-release.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn('WIX_VERSION: "7.0.1"', source)
        trigger = source.split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", trigger)
        self.assertNotIn("  push:", trigger)
        self.assertIn("wix eula accept wix7", source)
        self.assertIn("--native-package', 'msi'", source)
        self.assertIn("--native-package', 'setup'", source)
        self.assertIn("'--setup-payload-dir', \"$env:RUNNER_TEMP\\tunnelboard-setup-payload\"", source)
        self.assertIn("The MSI must not be among the published files", source)
        self.assertNotIn("Resolve-Path 'desktop-artifacts/*.msi'", source)
        self.assertIn("--native-package deb", source)
        self.assertIn("--native-package rpm", source)
        self.assertIn("desktop-artifacts/tunnelboard_*.deb", source)
        self.assertIn("desktop-artifacts/*.rpm", source)
        self.assertIn('raise SystemExit("manual releases must run from main")', source)
        self.assertIn('gh release create "$RELEASE_TAG"', source)
        self.assertIn('object="$SOURCE_SHA"', source)
        self.assertIn("release version must be semantic MAJOR.MINOR.PATCH", source)
        self.assertIn("0.0.0-ci.* namespace is reserved", source)
        self.assertIn("git merge-base --is-ancestor", source)
        self.assertIn("is already published and immutable", source)
        self.assertIn('gh release edit "$RELEASE_TAG" --draft=false', source)

    def test_desktop_workflows_apply_the_reviewed_rpmlint_policy(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("desktop-build.yml", "desktop-release.yml"):
            source = (root / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn(
                    ".venv/bin/python scripts/check-rpm.py desktop-artifacts/*.rpm",
                    source,
                )
                self.assertIn("LC_ALL: C.UTF-8", source)


class DesktopBundleTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.target = DesktopTarget.detect(system="Darwin", machine="arm64")

    def tearDown(self):
        self.temporary.cleanup()

    def test_local_unsigned_publication_replaces_existing_files(self):
        staging = self.root / "staging"
        output = self.root / "output"
        staging.mkdir()
        output.mkdir()
        sources = [staging / "artifact.zip", staging / "build-manifest.json"]
        for source in sources:
            source.write_text(f"new {source.name}", encoding="utf-8")
            (output / source.name).write_text(f"old {source.name}", encoding="utf-8")

        publish_desktop_deliverables(sources, output, replace_existing=True)

        for source in sources:
            self.assertFalse(source.exists())
            self.assertEqual(
                (output / source.name).read_text(encoding="utf-8"),
                f"new {source.name}",
            )

    def test_release_publication_refuses_existing_files(self):
        staging = self.root / "staging"
        output = self.root / "output"
        staging.mkdir()
        output.mkdir()
        source = staging / "artifact.zip"
        source.write_text("new artifact", encoding="utf-8")
        destination = output / source.name
        destination.write_text("existing artifact", encoding="utf-8")

        with self.assertRaisesRegex(TunnelBoardError, "refusing to replace"):
            publish_desktop_deliverables([source], output, replace_existing=False)

        self.assertEqual(destination.read_text(encoding="utf-8"), "existing artifact")
        self.assertTrue(source.exists())

    def driver_document(self, kinds=RELEASE_IMAGE_KINDS, content=b"multi-image archive"):
        return {
            "schema_version": 2,
            "release_version": "1.0",
            "source_commit": "a" * 40,
            "host_target": "macos-arm64",
            "archive": {
                "name": "tunnelboard-images-linux-arm64.tar.gz",
                "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            },
            "images": [
                {
                    "kind": kind,
                    "contract_version": CONTRACT_VERSION,
                    "image_platform": "linux/arm64",
                    "reference": f"tunnelboard/{kind}:{CONTRACT_VERSION}",
                    "image_id": "sha256:" + f"{index + 1:x}" * 64,
                }
                for index, kind in enumerate(kinds)
            ],
        }

    def driver_input(self):
        directory = self.root / "downloaded-images"
        directory.mkdir()
        content = b"multi-image archive"
        document = self.driver_document(content=content)
        (directory / document["archive"]["name"]).write_bytes(content)
        (directory / "driver-images.manifest.json").write_text(
            json.dumps(document), encoding="utf-8"
        )
        return directory, document

    def test_reviewed_application_and_tray_icons_are_staged_verbatim(self):
        source = self.root / "source-icons"
        destination = self.root / "staged-icons"
        source.mkdir()
        names = (
            "tunnelboard.png",
            "tunnelboard.ico",
            "tunnelboard.icns",
            "tray-dark.png",
            "tray-white.png",
        )
        for index, name in enumerate(names):
            (source / name).write_bytes(f"icon-{index}".encode())

        generated = generate_icons(destination, source_directory=source)

        self.assertEqual(set(generated), {"png", "ico", "icns", "tray_dark", "tray_white"})
        for name in names:
            self.assertEqual((destination / name).read_bytes(), (source / name).read_bytes())

    def test_macos_packaging_uses_reviewed_drag_to_applications_layout(self):
        bundle = self.root / "TunnelBoard.app"
        bundle.mkdir()
        artifact = self.root / "TunnelBoard.dmg"
        project_root = Path(__file__).resolve().parent.parent

        def build_dmg(filename, _volume_name, *, settings):
            Path(filename).write_bytes(b"disk image")
            self.assertEqual(settings["filesystem"], "APFS")
            self.assertEqual(settings["format"], "UDZO")
            # dmgbuild 2 builds with diskutil, ignores compression_level, and warns.
            self.assertNotIn("compression_level", settings)
            self.assertEqual(settings["symlinks"], {"Applications": "/Applications"})
            self.assertEqual(settings["icon_locations"]["TunnelBoard.app"], (170, 222))
            self.assertEqual(settings["icon_locations"]["Applications"], (490, 222))
            self.assertEqual(settings["window_rect"], ((100, 100), (660, 420)))

        dmgbuild = SimpleNamespace(build_dmg=build_dmg)
        with patch.dict(sys.modules, {"dmgbuild": dmgbuild}):
            package_directory(bundle, artifact, self.target, root=project_root)

        self.assertEqual(artifact.read_bytes(), b"disk image")

    def test_dmg_background_keeps_native_finder_labels_on_a_light_surface(self):
        from PIL import Image

        background = self.root / "dmg-background.png"
        project_root = Path(__file__).resolve().parent.parent
        generate_dmg_background(
            background,
            mark_path=project_root / "packaging/icons/source/master-mark-transparent-512.png",
        )

        with Image.open(background) as image:
            self.assertEqual(image.getpixel((0, 0)), (232, 238, 247))
            self.assertEqual(image.getpixel((170, 300)), (248, 250, 252))
            self.assertEqual(image.getpixel((490, 300)), (248, 250, 252))

    def test_downloaded_driver_input_is_validated_independently_of_directory_name(self):
        directory, expected = self.driver_input()

        self.assertEqual(read_driver_manifest(directory, self.target), expected)

    def test_generated_python_catalogue_is_importable_and_exact(self):
        _directory, document = self.driver_input()
        module_path = write_catalogue_module(self.root / "generated", document)
        spec = importlib.util.spec_from_file_location("generated_catalogue", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        self.assertEqual(module.SCHEMA_VERSION, 2)
        self.assertEqual(module.CATALOGUE, document)

    def test_driver_input_needs_its_single_archive_intact(self):
        directory, document = self.driver_input()
        (directory / document["archive"]["name"]).write_bytes(b"tampered archive!!!")

        with self.assertRaisesRegex(TunnelBoardError, "SHA-256"):
            read_driver_manifest(directory, self.target)

    def test_driver_input_must_carry_the_diagnostics_image(self):
        directory, _document = self.driver_input()
        partial = self.driver_document(kinds=SUPPORTED_DRIVERS)
        (directory / "driver-images.manifest.json").write_text(
            json.dumps(partial), encoding="utf-8"
        )

        with self.assertRaisesRegex(TunnelBoardError, "diagnostics image"):
            read_driver_manifest(directory, self.target)

    def test_artifact_manifest_must_list_the_diagnostics_image(self):
        artifact = self.artifact(
            driver_document=self.driver_document(kinds=SUPPORTED_DRIVERS)
        )

        with self.assertRaisesRegex(TunnelBoardError, "missing the diagnostics image"):
            _verify_archive_artifact(artifact, self.target)

    def test_driver_input_must_carry_every_registered_driver(self):
        directory, _document = self.driver_input()
        partial = self.driver_document(kinds=(*SUPPORTED_DRIVERS[:-1], "diagnostics"))
        (directory / "driver-images.manifest.json").write_text(
            json.dumps(partial), encoding="utf-8"
        )

        with self.assertRaisesRegex(TunnelBoardError, "every registered driver"):
            read_driver_manifest(directory, self.target)

    def artifact(
        self,
        *,
        extra=(),
        minimum_system_version=MACOS_MINIMUM_VERSION,
        driver_document=None,
        image_archive="tunnelboard-images-linux-arm64.tar.gz",
    ):
        artifact = self.root / "tunnelboard-1.0-macos-arm64.zip"
        driver_manifest = json.dumps(driver_document or self.driver_document()).encode()
        service = b"native routing service"
        sing_box = b"official sing-box"
        native_manifest = json.dumps(
            {
                "schema_version": 1,
                "service_protocol_version": 1,
                "target": "darwin/arm64",
                "routing_service": {
                    "name": "TunnelBoard Routing Service",
                    "filename": "tunnelboard-routing-service",
                    "version": "25",
                    "target": "darwin/arm64",
                    "size": len(service),
                    "sha256": hashlib.sha256(service).hexdigest(),
                },
                "sing_box": {
                    "name": "sing-box",
                    "filename": "sing-box",
                    "version": "1.14.10",
                    "target": "darwin/arm64",
                    "size": len(sing_box),
                    "sha256": hashlib.sha256(sing_box).hexdigest(),
                },
            }
        ).encode()
        names = [
            "TunnelBoard.app/Contents/MacOS/TunnelBoard",
            "TunnelBoard.app/Contents/Info.plist",
            "TunnelBoard.app/Contents/Frameworks/web/build/index.html",
            "TunnelBoard.app/Contents/Frameworks/templates/driver-compose.yaml.tmpl",
            "TunnelBoard.app/Contents/Frameworks/templates/sing-box.json.tmpl",
            "TunnelBoard.app/Contents/Frameworks/clients.example.json",
            "TunnelBoard.app/Contents/Frameworks/docs/QUICK_START.md",
            "TunnelBoard.app/Contents/Frameworks/driver-images.manifest.json",
            "TunnelBoard.app/Contents/Frameworks/licenses/THIRD_PARTY_NOTICES.txt",
            "TunnelBoard.app/Contents/Frameworks/licenses/CREDENTIAL_DEPENDENCIES.txt",
            "TunnelBoard.app/Contents/Frameworks/native/routing-service/tunnelboard-routing-service",
            "TunnelBoard.app/Contents/Frameworks/native/routing-service/sing-box",
            "TunnelBoard.app/Contents/Frameworks/native/routing-service/routing-service.manifest.json",
            *(
                [f"TunnelBoard.app/Contents/Frameworks/driver-images/{image_archive}"]
                if image_archive
                else []
            ),
            *extra,
        ]
        with zipfile.ZipFile(artifact, "w") as archive:
            for name in names:
                content = (
                    plistlib.dumps(
                        {"LSMinimumSystemVersion": minimum_system_version}
                    )
                    if name.endswith("Info.plist")
                    else service
                    if name.endswith("native/routing-service/tunnelboard-routing-service")
                    else sing_box
                    if name.endswith("native/routing-service/sing-box")
                    else native_manifest
                    if name.endswith("routing-service.manifest.json")
                    else driver_manifest
                    if name.endswith("driver-images.manifest.json")
                    else b"content"
                )
                archive.writestr(name, content)
        return artifact

    def test_artifact_must_carry_the_single_image_archive_its_manifest_names(self):
        artifact = self.artifact(image_archive=None)

        with self.assertRaisesRegex(TunnelBoardError, "driver image archive"):
            _verify_archive_artifact(artifact, self.target)

    def test_artifact_manifest_must_list_every_registered_driver(self):
        artifact = self.artifact(
            driver_document=self.driver_document(
                kinds=(*SUPPORTED_DRIVERS[:-1], "diagnostics")
            )
        )

        with self.assertRaisesRegex(TunnelBoardError, "is missing the"):
            _verify_archive_artifact(artifact, self.target)

    def test_verified_artifact_has_executable_resources_and_all_images(self):
        artifact = self.artifact()

        result = _verify_archive_artifact(artifact, self.target)

        self.assertEqual(result["target"], "macos-arm64")
        self.assertEqual(result["minimum_system_version"], "26.0")
        self.assertEqual(result["sha256"], hashlib.sha256(artifact.read_bytes()).hexdigest())

    def test_artifact_archive_is_opened_once(self):
        artifact = self.artifact()
        opened = []
        original = zipfile.ZipFile

        def counting(*arguments, **options):
            opened.append(arguments[0] if arguments else None)
            return original(*arguments, **options)

        with patch("tunnelboard.desktop_packaging.zipfile.ZipFile", side_effect=counting):
            _verify_archive_artifact(artifact, self.target)

        self.assertEqual(len(opened), 1)

    def test_artifact_refuses_another_macos_minimum_version(self):
        artifact = self.artifact(minimum_system_version="27.0")

        with self.assertRaisesRegex(TunnelBoardError, "minimum version"):
            _verify_archive_artifact(artifact, self.target)

    def test_artifact_refuses_paths_frameworks_and_mutable_data(self):
        for extra, message in (
            (("/absolute",), "unsafe path"),
            (("TunnelBoard.app/Contents/Frameworks/fastapi/__init__.py",), "HTTP application"),
            (("TunnelBoard.app/Contents/Frameworks/clients.json",), "mutable data"),
            (("TunnelBoard.app/Contents/Frameworks/customer-a.ovpn",), "mutable data"),
        ):
            with self.subTest(extra=extra):
                artifact = self.artifact(extra=extra)
                with self.assertRaisesRegex(TunnelBoardError, message):
                    _verify_archive_artifact(artifact, self.target)
                artifact.unlink()

    def test_artifact_refuses_unused_gui_backend(self):
        artifact = self.artifact(
            extra=("TunnelBoard.app/Contents/Resources/_tk_data/tk.tcl",)
        )

        with self.assertRaisesRegex(TunnelBoardError, "unused GUI backend"):
            _verify_archive_artifact(artifact, self.target)

    def test_artifact_refuses_the_linux_only_cryptography_package(self):
        artifact = self.artifact(
            extra=("TunnelBoard.app/Contents/Frameworks/cryptography/__init__.pyc",)
        )

        with self.assertRaisesRegex(TunnelBoardError, "unapproved backend"):
            _verify_archive_artifact(artifact, self.target)

    def test_artifact_refuses_unapproved_credential_backend(self):
        artifact = self.artifact(
            extra=("TunnelBoard.app/Contents/Frameworks/keyring/backends/file.pyc",)
        )

        with self.assertRaisesRegex(TunnelBoardError, "unapproved backend"):
            _verify_archive_artifact(artifact, self.target)

    def test_artifact_refuses_extra_native_routing_resources(self):
        artifact = self.artifact(
            extra=(
                "TunnelBoard.app/Contents/Frameworks/native/routing-service/obsolete-helper",
            )
        )
        with self.assertRaisesRegex(
            TunnelBoardError,
            "exactly one target routing service, sing-box, and catalogue",
        ):
            _verify_archive_artifact(artifact, self.target)

    def test_artifact_ignores_bundle_symlink_aliases_for_native_inventory(self):
        artifact = self.artifact()
        alias = (
            "TunnelBoard.app/Contents/Resources/native/routing-service/"
            "tunnelboard-routing-service"
        )
        with zipfile.ZipFile(artifact, "a") as archive:
            entry = zipfile.ZipInfo(alias)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(entry, b"../../../Frameworks/native/routing-service/tunnelboard-routing-service")

        result = _verify_archive_artifact(artifact, self.target)

        self.assertEqual(result["target"], "macos-arm64")

    def test_artifact_ignores_appledouble_native_metadata(self):
        artifact = self.artifact()
        with zipfile.ZipFile(artifact, "a") as archive:
            archive.writestr(
                "__MACOSX/TunnelBoard.app/Contents/Frameworks/native/"
                "routing-service/._sing-box",
                b"AppleDouble metadata",
            )

        result = _verify_archive_artifact(artifact, self.target)

        self.assertEqual(result["target"], "macos-arm64")

    def test_dmg_is_mounted_and_verifies_the_drag_to_applications_layout(self):
        archive = self.artifact()
        mount = self.root / "mounted"
        mount.mkdir()
        with zipfile.ZipFile(archive) as source:
            source.extractall(mount)
        (mount / "Applications").symlink_to("/Applications", target_is_directory=True)
        (mount / ".DS_Store").write_bytes(b"finder metadata")
        (mount / ".VolumeIcon.icns").write_bytes(b"volume icon")
        background = mount / ".background.png"
        root = Path(__file__).resolve().parent.parent
        generate_dmg_background(
            background,
            mark_path=root / "packaging/icons/source/master-mark-transparent-512.png",
        )
        dmg = self.root / "tunnelboard-1.0-macos-arm64.dmg"
        dmg.write_bytes(b"disk image")

        finder_entries = (
            SimpleNamespace(
                filename=".",
                code=b"bwsp",
                value={
                    "WindowBounds": "{{100, 100}, {660, 420}}",
                    "ShowToolbar": False,
                    "ShowStatusBar": False,
                },
            ),
            SimpleNamespace(
                filename=".",
                code=b"icvp",
                value={"backgroundType": 2, "iconSize": 112.0, "textSize": 13.0},
            ),
            SimpleNamespace(filename="TunnelBoard.app", code=b"Iloc", value=(170, 222)),
            SimpleNamespace(filename="Applications", code=b"Iloc", value=(490, 222)),
        )

        class Store:
            def __enter__(self):
                return finder_entries

            def __exit__(self, *_arguments):
                return False

        ds_store = SimpleNamespace(
            DSStore=SimpleNamespace(open=lambda *_arguments, **_options: Store())
        )
        with patch.dict(sys.modules, {"ds_store": ds_store}), patch(
            "tunnelboard.desktop_packaging.mounted_dmg"
        ) as mounted:
            mounted.return_value.__enter__.return_value = mount
            result = verify_artifact(dmg, self.target)

        self.assertEqual(result["target"], "macos-arm64")
        self.assertEqual(result["minimum_system_version"], "26.0")
        self.assertIn("Applications", result["dmg_layout"])
        self.assertEqual(result["sha256"], hashlib.sha256(dmg.read_bytes()).hexdigest())

    def test_signed_macos_dmg_is_notarized_and_stapled(self):
        artifact = self.root / "TunnelBoard.dmg"
        artifact.write_bytes(b"signed disk image")
        commands = []

        with patch.dict(
            environ,
            {"TUNNELBOARD_NOTARY_KEYCHAIN_PROFILE": "tunnelboard-release"},
            clear=True,
        ), patch(
            "tunnelboard.desktop_packaging.run_checked",
            side_effect=lambda arguments, **_kwargs: commands.append(arguments),
        ):
            result = notarize_artifact(
                artifact,
                self.target,
                signed=True,
            )

        self.assertTrue(result)
        self.assertIn("notarytool", commands[0])
        self.assertIn(str(artifact), commands[0])
        self.assertIn("--keychain-profile", commands[0])
        self.assertEqual(commands[1][1:3], ["stapler", "staple"])
        self.assertEqual(commands[2][1:3], ["stapler", "validate"])
        self.assertEqual(commands[3][0], "spctl")

    def test_signed_macos_bundle_requires_notarization_credentials(self):
        artifact = self.root / "TunnelBoard.dmg"
        artifact.write_bytes(b"signed disk image")

        with patch.dict(environ, {}, clear=True), self.assertRaisesRegex(
            TunnelBoardError, "notarization requires"
        ):
            notarize_artifact(
                artifact,
                self.target,
                signed=True,
            )


class EmbeddedNativeHashTestCase(unittest.TestCase):
    def bundle(self, root):
        from tunnelboard.desktop_packaging import write_json

        native = root / "TunnelBoard/_internal/native/routing-service"
        native.mkdir(parents=True)
        (native / "tunnelboard-routing-service.exe").write_bytes(b"service")
        (native / "sing-box.exe").write_bytes(b"sing-box")
        write_json(
            native / "routing-service.manifest.json",
            {"routing_service": {"authenticode": "verified"}, "sing_box": {}},
        )
        return root / "TunnelBoard", native / "routing-service.manifest.json"

    def test_unsigned_windows_build_does_not_claim_a_verified_signature(self):
        from tunnelboard.desktop_packaging import refresh_embedded_native_hashes

        target = DesktopTarget.detect(system="Windows", machine="x86_64")
        with tempfile.TemporaryDirectory() as temporary:
            bundle, manifest = self.bundle(Path(temporary))

            refresh_embedded_native_hashes(bundle, target)
            unsigned = json.loads(manifest.read_text(encoding="utf-8"))
            refresh_embedded_native_hashes(bundle, target, authenticode_verified=True)
            signed = json.loads(manifest.read_text(encoding="utf-8"))

        self.assertNotIn("authenticode", unsigned["routing_service"])
        self.assertEqual(unsigned["routing_service"]["size"], len(b"service"))
        self.assertEqual(signed["routing_service"]["authenticode"], "verified")


class ArchiveInventoryTestCase(unittest.TestCase):
    def test_tar_inventory_reads_names_and_selected_entries_in_one_pass(self):
        import io
        import tarfile

        from tunnelboard.desktop_packaging import read_archive_inventory

        with tempfile.TemporaryDirectory() as temporary:
            artifact = Path(temporary) / "TunnelBoard-linux.tar.gz"
            with tarfile.open(artifact, "w:gz") as archive:
                directory = tarfile.TarInfo("TunnelBoard/_internal")
                directory.type = tarfile.DIRTYPE
                archive.addfile(directory)
                for name, contents in (
                    ("TunnelBoard/_internal/native/routing-service/sing-box", b"binary"),
                    ("TunnelBoard/_internal/driver-images.manifest.json", b"{}"),
                    ("TunnelBoard/_internal/web/build/index.html", b"<html>"),
                ):
                    info = tarfile.TarInfo(name)
                    info.size = len(contents)
                    archive.addfile(info, io.BytesIO(contents))

            inventory = read_archive_inventory(artifact)

        self.assertEqual(len(inventory.names), 4)
        self.assertEqual(len(inventory.file_names), 3)
        self.assertEqual(
            set(inventory.entries),
            {
                "TunnelBoard/_internal/native/routing-service/sing-box",
                "TunnelBoard/_internal/driver-images.manifest.json",
            },
        )
        self.assertEqual(
            inventory.entry("TunnelBoard/_internal/native/routing-service/sing-box"), b"binary"
        )
        with self.assertRaisesRegex(TunnelBoardError, "missing index.html"):
            inventory.entry("TunnelBoard/_internal/web/build/index.html")


class MountedDmgTestCase(unittest.TestCase):
    def mount(self, document: bytes) -> list[list[str]]:
        from tunnelboard.desktop_packaging import mounted_dmg

        commands = []

        def captured(arguments, **_options):
            commands.append(list(arguments))
            return document

        def checked(arguments, **_options):
            commands.append(list(arguments))

        with tempfile.TemporaryDirectory() as temporary:
            artifact = Path(temporary) / "TunnelBoard.dmg"
            artifact.write_bytes(b"disk image")
            with patch(
                "tunnelboard.desktop_packaging.shutil.which", return_value="/usr/bin/hdiutil"
            ), patch(
                "tunnelboard.desktop_packaging.run_captured", side_effect=captured
            ), patch(
                "tunnelboard.desktop_packaging.run_checked", side_effect=checked
            ):
                with self.assertRaises(TunnelBoardError):
                    with mounted_dmg(artifact):
                        self.fail("an unexpected mount layout must not be yielded")
        return commands

    def test_every_mount_point_is_detached_when_more_than_one_appears(self):
        document = plistlib.dumps(
            {
                "system-entities": [
                    {"dev-entry": "/dev/disk9", "mount-point": "/Volumes/One"},
                    {"dev-entry": "/dev/disk9s1", "mount-point": "/Volumes/Two"},
                ]
            }
        )

        commands = self.mount(document)

        detached = [command[2] for command in commands if command[1] == "detach"]
        self.assertEqual(detached, ["/Volumes/One", "/Volumes/Two"])

    def test_attached_device_is_detached_when_no_mount_point_appears(self):
        document = plistlib.dumps({"system-entities": [{"dev-entry": "/dev/disk9"}]})

        commands = self.mount(document)

        detached = [command[2] for command in commands if command[1] == "detach"]
        self.assertEqual(detached, ["/dev/disk9"])


class ChecksumFileTestCase(unittest.TestCase):
    def test_checksums_use_lf_line_endings_on_every_host(self):
        from unittest.mock import patch as patched

        from tunnelboard.desktop_packaging import write_checksums

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "tunnelboard.SHA256SUMS"
            # Simulate a Windows text-mode default: any newline translation
            # would have to come through open()/write_text, which is not used.
            with patched("os.linesep", "\r\n"):
                write_checksums(path, (("a" * 64, "one.zip"), ("b" * 64, "two.msi")))

            self.assertEqual(
                path.read_bytes(),
                f"{'a' * 64}  one.zip\n{'b' * 64}  two.msi\n".encode(),
            )


class SetupPayloadTestCase(unittest.TestCase):
    def test_setup_publishes_without_the_msi_it_installs(self):
        from types import SimpleNamespace

        from tunnelboard.desktop_packaging import split_setup_payloads

        msi = SimpleNamespace(format="msi")
        setup = SimpleNamespace(format="setup")
        deb = SimpleNamespace(format="deb")

        self.assertEqual(split_setup_payloads((msi, setup)), ((setup,), (msi,)))
        self.assertEqual(split_setup_payloads((msi,)), ((msi,), ()))
        self.assertEqual(split_setup_payloads((deb,)), ((deb,), ()))
        self.assertEqual(split_setup_payloads(()), ((), ()))


class NativePackageManifestTestCase(unittest.TestCase):
    def test_a_package_manifest_names_its_bundle_not_another_jobs_archive(self):
        from tunnelboard.desktop_packaging import inventory_sha256, native_package_manifest

        entries = [{"path": "TunnelBoard", "size": 3, "sha256": "c" * 64}]
        manifest = native_package_manifest(
            version="1.2.3",
            channel="release",
            commit="0" * 40,
            target="linux-x86_64",
            bundle_inventory=entries,
            package={"format": "rpm", "signed": True},
        )

        self.assertNotIn("payload_artifact", manifest)
        self.assertNotIn("payload_sha256", manifest)
        self.assertEqual(manifest["payload_inventory_sha256"], inventory_sha256(entries))
        self.assertEqual(manifest["payload_files"], 1)
        self.assertEqual(manifest["package"]["format"], "rpm")
        self.assertNotEqual(
            inventory_sha256(entries),
            inventory_sha256([{**entries[0], "size": 4}]),
        )
