import hashlib
import importlib.util
import json
import plistlib
import subprocess
import tempfile
import unittest
import zipfile
from os import environ
from pathlib import Path
from unittest.mock import patch

from tunnelboard.desktop_packaging import (
    DesktopTarget,
    MACOS_MINIMUM_VERSION,
    generate_icons,
    notarize_bundle,
    read_driver_manifest,
    sbom_document,
    validate_native_system_version,
    verify_artifact,
    verify_macos_binary_compatibility,
    write_catalogue_module,
)
from tunnelboard.drivers import SUPPORTED_DRIVERS
from tunnelboard.errors import TunnelBoardError
from tunnelboard_tunnel_contract import CONTRACT_VERSION


class DesktopTargetTestCase(unittest.TestCase):
    def test_supported_native_targets_are_normalized_strictly(self):
        self.assertEqual(
            DesktopTarget.detect(system="Darwin", machine="aarch64").name,
            "macos-arm64",
        )
        self.assertEqual(
            DesktopTarget.detect(
                system="Darwin", machine="aarch64"
            ).minimum_system_version,
            "14.0",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Linux", machine="AMD64").name,
            "linux-x86_64",
        )
        self.assertEqual(
            DesktopTarget.detect(system="Windows", machine="x86_64").image_platform,
            "linux/amd64",
        )

    def test_cross_and_unsupported_targets_are_refused(self):
        for system, machine in (
            ("Darwin", "x86_64"),
            ("Linux", "arm64"),
            ("Windows", "arm64"),
            ("FreeBSD", "x86_64"),
        ):
            with self.subTest(system=system, machine=machine), self.assertRaises(TunnelBoardError):
                DesktopTarget.detect(system=system, machine=machine)

    def test_macos_build_host_must_meet_the_compatibility_floor(self):
        target = DesktopTarget.detect(system="Darwin", machine="arm64")

        self.assertEqual(
            validate_native_system_version(target, system_version="14.0"),
            "14.0",
        )
        with self.assertRaisesRegex(TunnelBoardError, "macOS 14.0 or newer"):
            validate_native_system_version(target, system_version="13.6.9")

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
    minos 15.0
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
                self.assertRaisesRegex(TunnelBoardError, "requires macOS 15.0"),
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

        self.assertEqual(result["declared_minimum"], "14.0")
        self.assertEqual(result["mach_o_files"][0]["minimum_versions"], ["11.0"])

    def test_spec_declares_the_contract_source_and_modules(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('drivers/contract/src', source)
        self.assertIn('"tunnelboard_tunnel_contract.models"', source)
        self.assertIn('"tunnelboard_tunnel_contract.protocol"', source)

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

    def test_spec_collects_only_explicit_native_credential_backends(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('"keyring.backends.macOS"', source)
        self.assertIn('"keyring.backends.SecretService"', source)
        self.assertIn('"keyring.backends.Windows"', source)
        self.assertIn('"keyring.backends.file"', source)
        self.assertIn('"keyrings"', source)

    def test_credential_dependencies_are_in_the_sbom_inventory(self):
        with patch(
            "tunnelboard.desktop_packaging.importlib.metadata.version",
            side_effect=lambda name: "25.7.0" if name == "keyring" else "1.0.0",
        ):
            components = sbom_document("1.0")["components"]

        names = {component["name"] for component in components}
        self.assertIn("keyring", names)
        self.assertIn("SecretStorage", names)
        self.assertIn("pywin32-ctypes", names)
        self.assertIn("backports.tarfile", names)

    def test_desktop_packaging_builds_the_frontend_in_pywebview_mode(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "tunnelboard/desktop_packaging.py").read_text(encoding="utf-8")

        self.assertIn(
            'frontend_environment["TUNNELBOARD_FRONTEND_MODE"] = "desktop"', source
        )

    def test_macos_bundle_does_not_hide_the_dock_icon_unconditionally(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertNotIn('"LSUIElement"', source)

    def test_spec_reads_the_macos_minimum_version_from_the_generator(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "packaging/tunnelboard-desktop.spec").read_text(encoding="utf-8")

        self.assertIn('os.environ.get("TUNNELBOARD_BUILD_MINIMUM_SYSTEM_VERSION")', source)
        self.assertIn('"LSMinimumSystemVersion": minimum_system_version', source)


class DesktopBundleTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.target = DesktopTarget.detect(system="Darwin", machine="arm64")

    def tearDown(self):
        self.temporary.cleanup()

    def driver_input(self):
        directory = self.root / "downloaded-images"
        directory.mkdir()
        images = []
        for index, kind in enumerate(SUPPORTED_DRIVERS):
            content = f"archive-{kind}".encode()
            name = f"{kind}-linux-arm64.tar.gz"
            (directory / name).write_bytes(content)
            images.append(
                {
                    "kind": kind,
                    "contract_version": CONTRACT_VERSION,
                    "image_platform": "linux/arm64",
                    "reference": f"tunnelboard/{kind}:{CONTRACT_VERSION}",
                    "archive_name": name,
                    "archive_size": len(content),
                    "archive_sha256": hashlib.sha256(content).hexdigest(),
                    "image_id": "sha256:" + f"{index + 1:x}" * 64,
                }
            )
        document = {
            "schema_version": 1,
            "release_version": "1.0",
            "source_commit": "a" * 40,
            "host_target": "macos-arm64",
            "images": images,
        }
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

    def test_downloaded_driver_input_is_validated_independently_of_directory_name(self):
        directory, expected = self.driver_input()

        self.assertEqual(read_driver_manifest(directory, self.target), expected)

    def test_generated_python_catalogue_is_importable_and_exact(self):
        _directory, document = self.driver_input()
        module_path = write_catalogue_module(self.root / "generated", document)
        spec = importlib.util.spec_from_file_location("generated_catalogue", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        self.assertEqual(module.SCHEMA_VERSION, 1)
        self.assertEqual(module.CATALOGUE, document)

    def artifact(self, *, extra=(), minimum_system_version=MACOS_MINIMUM_VERSION):
        artifact = self.root / "tunnelboard-1.0-macos-arm64.zip"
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
            *[
                f"TunnelBoard.app/Contents/Frameworks/driver-images/{kind}-linux-arm64.tar.gz"
                for kind in SUPPORTED_DRIVERS
            ],
            *extra,
        ]
        with zipfile.ZipFile(artifact, "w") as archive:
            for name in names:
                content = (
                    plistlib.dumps(
                        {"LSMinimumSystemVersion": minimum_system_version}
                    )
                    if name.endswith("Info.plist")
                    else b"content"
                )
                archive.writestr(name, content)
        return artifact

    def test_verified_artifact_has_executable_resources_and_all_images(self):
        artifact = self.artifact()

        result = verify_artifact(artifact, self.target)

        self.assertEqual(result["target"], "macos-arm64")
        self.assertEqual(result["minimum_system_version"], "14.0")
        self.assertEqual(result["sha256"], hashlib.sha256(artifact.read_bytes()).hexdigest())

    def test_artifact_refuses_another_macos_minimum_version(self):
        artifact = self.artifact(minimum_system_version="15.0")

        with self.assertRaisesRegex(TunnelBoardError, "minimum version"):
            verify_artifact(artifact, self.target)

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
                    verify_artifact(artifact, self.target)
                artifact.unlink()

    def test_artifact_refuses_unused_gui_backend(self):
        artifact = self.artifact(
            extra=("TunnelBoard.app/Contents/Resources/_tk_data/tk.tcl",)
        )

        with self.assertRaisesRegex(TunnelBoardError, "unused GUI backend"):
            verify_artifact(artifact, self.target)

    def test_artifact_refuses_unapproved_credential_backend(self):
        artifact = self.artifact(
            extra=("TunnelBoard.app/Contents/Frameworks/keyring/backends/file.pyc",)
        )

        with self.assertRaisesRegex(TunnelBoardError, "unapproved backend"):
            verify_artifact(artifact, self.target)

    def test_signed_macos_bundle_is_notarized_and_stapled(self):
        bundle = self.root / "TunnelBoard.app"
        bundle.mkdir()
        commands = []

        with patch.dict(
            environ,
            {"TUNNELBOARD_NOTARY_KEYCHAIN_PROFILE": "tunnelboard-release"},
            clear=True,
        ), patch(
            "tunnelboard.desktop_packaging.run_checked",
            side_effect=lambda arguments, **_kwargs: commands.append(arguments),
        ), patch("tunnelboard.desktop_packaging.package_directory") as package:
            result = notarize_bundle(
                bundle,
                self.target,
                signed=True,
                staging=self.root,
            )

        self.assertTrue(result)
        package.assert_called_once()
        self.assertIn("notarytool", commands[0])
        self.assertIn("--keychain-profile", commands[0])
        self.assertEqual(commands[1][1:3], ["stapler", "staple"])
        self.assertEqual(commands[2][1:3], ["stapler", "validate"])
        self.assertEqual(commands[3][0], "spctl")

    def test_signed_macos_bundle_requires_notarization_credentials(self):
        bundle = self.root / "TunnelBoard.app"
        bundle.mkdir()

        with patch.dict(environ, {}, clear=True), self.assertRaisesRegex(
            TunnelBoardError, "notarization requires"
        ):
            notarize_bundle(
                bundle,
                self.target,
                signed=True,
                staging=self.root,
            )
