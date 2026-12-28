# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import re
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from unittest.mock import patch

from tunnelboard.errors import TunnelBoardError
from tunnelboard.native_packages import (
    PACKAGE_INFO_FILENAME,
    PRODUCT_ORIGIN,
    RELEASE_CONTACT,
    _source_archive,
    build_windows_msi,
    build_windows_setup,
    bundled_library_names,
    debian_control,
    debian_copyright,
    debian_package_version,
    package_architecture,
    package_info_document,
    payload_inventory,
    linux_uninstall_script,
    rpm_package_version,
    rpm_private_requires,
    rpm_spec,
    stage_linux_tree,
    validate_package_sources,
    validate_payload_inventory,
    validate_rpm_payload_digests,
    validate_requested_formats,
    verify_microsoft_bootstrapper,
    windows_package_version,
)


ROOT = Path(__file__).resolve().parent.parent


class NativePackageMetadataTestCase(unittest.TestCase):
    def test_native_versions_preserve_prerelease_ordering(self):
        self.assertEqual(debian_package_version("1.2.0-rc.1"), "1.2.0~rc.1")
        self.assertEqual(rpm_package_version("1.2.0-rc.1"), "1.2.0~rc.1")
        self.assertEqual(debian_package_version("1.2.0+build.7"), "1.2.0+build.7")
        self.assertEqual(windows_package_version("1.2.3", unsigned=False), "1.2.3")
        self.assertEqual(
            windows_package_version("0.0.0-ci.42", unsigned=True), "0.0.0"
        )
        with self.assertRaisesRegex(TunnelBoardError, "stable semantic version"):
            windows_package_version("1.2.3-rc.1", unsigned=False)

    def test_hyphenated_prerelease_and_build_identifiers_are_valid_linux_versions(self):
        for version in ("1.2.0-rc-1", "1.2.0-rc.1+build-7"):
            with self.subTest(version=version):
                rpm = rpm_package_version(version)
                deb = debian_package_version(version)
                self.assertNotIn("-", rpm)
                self.assertNotIn("-", deb)
                self.assertEqual(rpm, deb)
        self.assertEqual(rpm_package_version("1.2.0-rc-1"), "1.2.0~rc.1")

    def test_formats_are_strictly_bound_to_native_targets(self):
        self.assertEqual(package_architecture("linux-x86_64", "deb"), "amd64")
        self.assertEqual(package_architecture("linux-arm64", "rpm"), "aarch64")
        self.assertEqual(package_architecture("windows-arm64", "msi"), "arm64")
        self.assertEqual(
            validate_requested_formats("windows-x86_64", ["msi", "setup"]),
            ("msi", "setup"),
        )
        self.assertEqual(
            validate_requested_formats("windows-x86_64", ["setup", "msi"]),
            ("msi", "setup"),
        )
        self.assertEqual(
            validate_requested_formats("windows-arm64", ["msi", "setup"]),
            ("msi", "setup"),
        )
        with self.assertRaisesRegex(TunnelBoardError, "requires the MSI"):
            validate_requested_formats("windows-x86_64", ["setup"])
        with self.assertRaisesRegex(TunnelBoardError, "unsupported"):
            validate_requested_formats("linux-x86_64", ["msi"])

    def test_debian_control_declares_desktop_dependencies(self):
        control = debian_control(version="1.2.0-rc.1", architecture="amd64")

        self.assertIn("Version: 1.2.0~rc.1", control)
        self.assertIn("Architecture: amd64", control)
        self.assertIn("gir1.2-webkit2-4.1", control)
        self.assertIn("libc6", control)
        self.assertIn("pkexec", control)
        self.assertIn("polkitd", control)
        depends = next(
            line for line in control.splitlines() if line.startswith("Depends: ")
        )
        recommends = next(
            line for line in control.splitlines() if line.startswith("Recommends: ")
        )
        self.assertNotIn("systemd-resolved", depends)
        self.assertEqual(recommends, "Recommends: systemd-resolved")
        self.assertNotIn("policykit-1", control)
        self.assertNotIn("util-linux", control)
        self.assertIn(f"Homepage: {PRODUCT_ORIGIN}", control)
        self.assertIn(
            f"Maintainer: TunnelBoard Release Engineering <{RELEASE_CONTACT}>",
            control,
        )
        self.assertNotIn("systemctl", control)

    def test_rpm_spec_has_only_the_reviewed_uninstall_cleanup(self):
        document = rpm_spec(
            version="1.2.0-rc.1",
            architecture="x86_64",
            source_name="tunnelboard.tar.gz",
            bundled_libraries=("libX11.so.6",),
        )

        self.assertIn("Version:        1.2.0~rc.1", document)
        self.assertIn("BuildArch:      x86_64", document)
        self.assertIn("%global __os_install_post %{nil}", document)
        self.assertIn(
            "verified PyInstaller payload must remain byte-for-byte unchanged",
            document,
        )
        self.assertIn("%global debug_package %{nil}", document)
        self.assertIn("%global _build_id_links none", document)
        self.assertIn(
            "%global __provides_exclude_from ^%{_libdir}/tunnelboard/.*$", document
        )
        self.assertIn(
            "%global __requires_exclude ^(libX11[.]so[.]6)[(].*$", document
        )
        self.assertIn("webkit2gtk4.1", document)
        self.assertIn("Requires:       util-linux", document)
        self.assertIn(f"URL:            {PRODUCT_ORIGIN}", document)
        self.assertIn(
            f"TunnelBoard Release Engineering <{RELEASE_CONTACT}>", document
        )
        self.assertRegex(document, r"(?m)^%preun$")
        self.assertNotRegex(document, r"(?m)^%(?:pre|post|postun)\s*$")
        self.assertIn("--uninstall-cleanup-runtime", document)
        self.assertIn("uninstall-package", document)
        self.assertNotIn("systemctl", document)

    def test_rpm_requires_only_libraries_the_payload_does_not_carry(self):
        with tempfile.TemporaryDirectory() as temporary:
            internal = Path(temporary) / "usr/lib64/tunnelboard/_internal"
            (internal / "pillow.libs").mkdir(parents=True)
            for name in (
                "libX11.so.6",
                "libstdc++.so.6",
                "pillow.libs/libtiff-0c352bdc.so.6.3.0",
                "module.cpython-314-aarch64-linux-gnu.so",
            ):
                (internal / name).write_bytes(b"")
            libraries = bundled_library_names(Path(temporary))
        self.assertEqual(
            libraries, ("libX11.so.6", "libstdc++.so.6", "libtiff-0c352bdc.so.6.3.0")
        )
        pattern = rpm_private_requires(libraries)
        for requirement in (
            "libX11.so.6()(64bit)",
            "libstdc++.so.6(GLIBCXX_3.4)(64bit)",
            "libtiff-0c352bdc.so.6.3.0()(64bit)",
            "libtiff-0c352bdc.so.6.3.0(LIBTIFF_4.1)(64bit)",
        ):
            with self.subTest(requirement=requirement):
                self.assertRegex(requirement, pattern)
        for requirement in (
            "libc.so.6(GLIBC_2.17)(64bit)",
            "libX11.so.60()(64bit)",
            "libX11-xcb.so.1()(64bit)",
            "webkit2gtk4.1",
        ):
            with self.subTest(requirement=requirement):
                self.assertNotRegex(requirement, pattern)

    def test_rpm_payload_digest_validation_rejects_build_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            staged = Path(temporary)
            payload = staged / "usr/lib64/tunnelboard/TunnelBoard"
            payload.parent.mkdir(parents=True)
            payload.write_bytes(b"verified application")
            digest = hashlib.sha256(payload.read_bytes()).hexdigest()
            inventory = f"/usr/lib64/tunnelboard/TunnelBoard\t{digest}\n"

            validate_rpm_payload_digests(staged, inventory)

            with self.assertRaisesRegex(
                TunnelBoardError, "modified its verified payload"
            ):
                validate_rpm_payload_digests(
                    staged,
                    "/usr/lib64/tunnelboard/TunnelBoard\t" + "0" * 64 + "\n",
                )

    def test_rpmlint_filters_only_reviewed_frozen_payload_findings(self):
        configuration = (
            ROOT / "packaging/linux/tunnelboard.rpmlintrc"
        ).read_text(encoding="utf-8")

        patterns = []
        exec(
            compile(configuration, "tunnelboard.rpmlintrc", "exec"),
            {"__builtins__": {}, "addFilter": patterns.append},
        )

        self.assertEqual(len(patterns), 2)
        expected = (
            "E: uncompressed-zip /usr/lib64/tunnelboard/_internal/base_library.zip",
            "E: explicit-lib-dependency libayatana-appindicator-gtk3",
        )
        for finding in expected:
            output = f"tunnelboard.aarch64: {finding}"
            self.assertTrue(
                any(re.search(pattern, output) for pattern in patterns),
                finding,
            )
        self.assertFalse(
            any(
                re.search(
                    pattern,
                    "tunnelboard.aarch64: E: zero-length /usr/bin/tunnelboard",
                )
                for pattern in patterns
            )
        )

    def test_linux_uninstall_cleanup_runs_only_for_final_removal(self):
        script = linux_uninstall_script(library_directory="lib64")

        # lintian: maintainer-script-ignores-errors without set -e.
        self.assertTrue(script.startswith("#!/bin/sh\nset -eu\n"))
        self.assertIn('case "${1:-}" in\n  remove|0)', script)
        self.assertIn("getent passwd", script)
        self.assertIn("runuser", script)
        self.assertIn("--uninstall-cleanup-runtime", script)
        self.assertIn("uninstall-package", script)
        self.assertNotIn("system prune", script)
        self.assertNotIn("systemctl", script)

    def test_reviewed_package_sources_are_well_formed_and_service_blind(self):
        validate_package_sources(ROOT)
        for relative in (
            "packaging/linux/app.tunnelboard.desktop.metainfo.xml",
            "packaging/windows/package.wxs",
            "packaging/windows/bundle.wxs",
        ):
            ElementTree.parse(ROOT / relative)
        metainfo = ElementTree.parse(
            ROOT / "packaging/linux/app.tunnelboard.desktop.metainfo.xml"
        )
        self.assertEqual(
            metainfo.findtext("url[@type='homepage']"),
            PRODUCT_ORIGIN,
        )
        self.assertEqual(
            metainfo.find("content_rating").attrib,
            {"type": "oars-1.1"},
        )
        package = (ROOT / "packaging/windows/package.wxs").read_text(encoding="utf-8")
        bundle = (ROOT / "packaging/windows/bundle.wxs").read_text(encoding="utf-8")
        self.assertIn("<Files Include=", package)
        self.assertIn("<MajorUpgrade", package)
        self.assertIn("F3017226-FE2A-4295-8BDF-00C3A9A7E4C5", package)
        self.assertIn("<ExePackage", bundle)
        self.assertIn("<MsiPackage", bundle)
        self.assertIn('Id="CleanupTunnelBoardRuntime"', package)
        document = ElementTree.parse(ROOT / "packaging/windows/package.wxs").getroot()
        wix = "{http://wixtoolset.org/schemas/v4/wxs}"
        actions = {
            action.get("Id"): action for action in document.iter(f"{wix}CustomAction")
        }
        # Builds that share a version replace each other, and a replaced package
        # keeps the operator's containers, images and routing service.
        upgrade = next(document.iter(f"{wix}MajorUpgrade"))
        self.assertEqual(upgrade.get("AllowSameVersionUpgrades"), "yes")
        cleanups = {
            custom.get("Action"): custom.get("Condition")
            for custom in document.iter(f"{wix}Custom")
        }
        for name in ("CleanupTunnelBoardRuntime", "CleanupTunnelBoardRoutingService"):
            self.assertIn("NOT UPGRADINGPRODUCTCODE", cleanups[name])
        # Owner decision D13: runtime cleanup never aborts the removal; the
        # routing service uninstall still does.
        self.assertEqual(actions["CleanupTunnelBoardRuntime"].get("Return"), "ignore")
        self.assertEqual(actions["CleanupTunnelBoardRoutingService"].get("Return"), "check")
        # Owner decision D16: Windows 10 is refused with a clear message.
        search = next(
            item
            for item in document.iter(f"{wix}RegistrySearch")
            if item.get("Id") == "WindowsBuildNumberSearch"
        )
        self.assertEqual(search.get("Key"), r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        self.assertEqual(search.get("Name"), "CurrentBuildNumber")
        launches = {
            launch.get("Condition"): launch.get("Message")
            for launch in document.iter(f"{wix}Launch")
        }
        self.assertIn("Installed OR WINDOWS_BUILD_NUMBER >= 22000", launches)
        self.assertIn("Windows 10 is not supported", launches["Installed OR WINDOWS_BUILD_NUMBER >= 22000"])
        # The Setup bundle refuses Windows 10 itself, before WebView2 installs, and
        # mirrors the MSI check so the two cannot drift apart.
        bundle_document = ElementTree.parse(ROOT / "packaging/windows/bundle.wxs").getroot()
        util = "{http://wixtoolset.org/schemas/v4/wxs/util}"
        bal = "{http://wixtoolset.org/schemas/v4/wxs/bal}"
        bundle_search = next(
            item
            for item in bundle_document.iter(f"{util}RegistrySearch")
            if item.get("Id") == "WindowsBuildNumberSearch"
        )
        self.assertEqual(bundle_search.get("Root"), search.get("Root"))
        self.assertEqual(bundle_search.get("Key"), search.get("Key"))
        self.assertEqual(bundle_search.get("Value"), search.get("Name"))
        self.assertEqual(bundle_search.get("Bitness"), search.get("Bitness"))
        self.assertEqual(bundle_search.get("Result"), "value")
        self.assertEqual(bundle_search.get("Variable"), "WINDOWS_BUILD_NUMBER")
        bundle_root = bundle_document.find(f"{wix}Bundle")
        conditions = {
            condition.get("Condition"): condition.get("Message")
            for condition in bundle_root.findall(f"{bal}Condition")
        }
        msi_condition = "Installed OR WINDOWS_BUILD_NUMBER >= 22000"
        bundle_condition = "WixBundleInstalled OR WINDOWS_BUILD_NUMBER >= 22000"
        self.assertEqual(
            bundle_condition, msi_condition.replace("Installed", "WixBundleInstalled", 1)
        )
        self.assertIn(bundle_condition, conditions)
        self.assertEqual(conditions[bundle_condition], launches[msi_condition])
        self.assertIn('Id="CleanupTunnelBoardRoutingService"', package)
        self.assertIn("--uninstall-cleanup-runtime", package)
        self.assertIn("uninstall-package", package)
        for source in (package, bundle):
            self.assertNotIn("ServiceInstall", source)
            self.assertNotIn("ServiceControl", source)
            self.assertNotIn("install-routing-service", source)

    def test_setup_speaks_every_application_language(self):
        wix = "{http://wixtoolset.org/schemas/v4/wxs}"
        bal = "{http://wixtoolset.org/schemas/v4/wxs/bal}"
        windows = ROOT / "packaging/windows"
        languages = {path.stem for path in (ROOT / "web/messages").glob("*.json")}
        catalogues = {
            path.stem: ElementTree.parse(path).getroot()
            for path in (windows / "messages").glob("*.wxl")
        }
        self.assertEqual(set(catalogues), languages)
        texts = {}
        for language, root in catalogues.items():
            identifiers = [item.get("Id") for item in root]
            self.assertEqual(len(identifiers), len(set(identifiers)), language)
            texts[language] = {item.get("Id"): item.get("Value") for item in root}
        placeholders = re.compile(r"\[[^\]]*\]|<[^>]*>")
        for language, text in texts.items():
            self.assertEqual(text.keys(), texts["en"].keys(), language)
            for identifier, value in text.items():
                self.assertTrue(value.strip(), f"{language}: {identifier}")
                self.assertEqual(
                    sorted(placeholders.findall(value)),
                    sorted(placeholders.findall(texts["en"][identifier])),
                    f"{language}: {identifier}",
                )

        bundle = ElementTree.parse(windows / "bundle.wxs").getroot().find(f"{wix}Bundle")
        application = bundle.find(f"{wix}BootstrapperApplication")
        prefix = "$(sys.SOURCEFILEDIR)messages\\"
        theme = application.find(f"{bal}WixStandardBootstrapperApplication")
        self.assertEqual(theme.get("LocalizationFile"), f"{prefix}en.wxl")
        payloads = {
            payload.get("Name"): payload.get("SourceFile")
            for payload in application.findall(f"{wix}Payload")
        }
        for language, root in catalogues.items():
            self.assertEqual(
                payloads.get(f"{root.get('Language')}\\thm.wxl"),
                f"{prefix}{language}.wxl",
            )

        # Each translated refusal fails only in its own language and precedes the
        # English one, which refuses every remaining computer.
        conditions = [
            condition.get("Condition") for condition in bundle.findall(f"{bal}Condition")
        ]
        refusal = "WixBundleInstalled OR WINDOWS_BUILD_NUMBER >= 22000"
        translated = [
            f"{refusal} OR NOT (WixStdBALanguageId = {root.get('Language')})"
            for language, root in catalogues.items()
            if language != "en"
        ]
        self.assertCountEqual(conditions, [*translated, refusal])
        self.assertEqual(conditions[-1], refusal)

    def test_metadata_validation_rejects_service_actions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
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
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("safe", encoding="utf-8")
            (root / "packaging/windows/package.wxs").write_text(
                "<ServiceInstall />", encoding="utf-8"
            )

            with self.assertRaisesRegex(TunnelBoardError, "forbidden service action"):
                validate_package_sources(root)


class NativePackagePayloadTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "TunnelBoard"
        internal = self.bundle / "_internal"
        internal.mkdir(parents=True)
        executable = self.bundle / "TunnelBoard"
        executable.write_bytes(b"application")
        executable.chmod(0o755)
        (internal / "resource.txt").write_text("resource", encoding="utf-8")
        (internal / "licenses").mkdir()
        (internal / "licenses/THIRD_PARTY_NOTICES.txt").write_text("notices", encoding="utf-8")
        (internal / "sbom.json").write_text("{}", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def test_debian_copyright_references_the_common_gpl_and_bundled_notices(self):
        destination = self.root / "deb-rootfs"
        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="deb",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        copyright_file = (destination / "usr/share/doc/tunnelboard/copyright").read_text(
            encoding="utf-8"
        )
        header, files, license_paragraph = copyright_file.rstrip("\n").split("\n\n")
        self.assertTrue(
            header.startswith(
                "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
            )
        )
        self.assertIn("Upstream-Name: TunnelBoard\n", header)
        for relative in ("licenses/THIRD_PARTY_NOTICES.txt", "sbom.json"):
            self.assertIn(f" /usr/lib/tunnelboard/_internal/{relative}\n", header + "\n")
            self.assertTrue((destination / "usr/lib/tunnelboard/_internal" / relative).is_file())
        self.assertRegex(files, r"^Files: \*\nCopyright: 2026 \S.*\nLicense: GPL-3\+$")
        self.assertTrue(license_paragraph.startswith("License: GPL-3+\n"))
        self.assertIn('"/usr/share/common-licenses/GPL-3"', license_paragraph)
        self.assertIn("(at your option) any later version", license_paragraph)
        # Every continuation line is indented, and blank lines are " ." (DEP-5).
        for line in copyright_file.splitlines():
            if line and ":" not in line.split(" ", 1)[0]:
                self.assertTrue(line.startswith(" "), line)
        # Debian ships the GPL once; the package must not repeat its full text.
        for phrase in ("TERMS AND CONDITIONS", "Preamble", "END OF TERMS"):
            self.assertNotIn(phrase, copyright_file)
        self.assertFalse((destination / "usr/share/licenses").exists())

    def test_debian_copyright_refuses_an_unreviewed_license_file(self):
        license_text = (ROOT / "packaging/linux/LICENSE.txt").read_text(encoding="utf-8")
        debian_copyright(license_text)
        for changed in (
            license_text.replace("The complete text of the GNU", "The GNU", 1),
            license_text.replace("Copyright (C) ", "", 1),
            license_text.replace("(at your option) any later version", "only", 1),
            license_text.replace("Third-party components", "Other components", 1),
        ):
            with self.subTest(changed=changed[:80]):
                with self.assertRaises(TunnelBoardError):
                    debian_copyright(changed)

    def test_debian_staging_requires_the_bundled_third_party_notices(self):
        (self.bundle / "_internal/licenses/THIRD_PARTY_NOTICES.txt").unlink()

        with self.assertRaisesRegex(TunnelBoardError, "THIRD_PARTY_NOTICES"):
            stage_linux_tree(
                root=ROOT,
                bundle=self.bundle,
                destination=self.root / "deb-rootfs",
                package_format="deb",
                version="1.2.3",
                target="linux-x86_64",
                source_commit="a" * 40,
            )

    def test_payload_inventory_is_exact_and_rejects_changes(self):
        expected = payload_inventory(self.bundle)
        self.assertEqual(validate_payload_inventory(self.bundle, expected), expected)

        (self.bundle / "unexpected").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(TunnelBoardError, "does not match"):
            validate_payload_inventory(self.bundle, expected)

    def test_linux_staging_adds_native_desktop_integration_only(self):
        destination = self.root / "rootfs"
        inventory = stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="deb",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        marker = json.loads(
            (
                destination
                / "usr/lib/tunnelboard"
                / PACKAGE_INFO_FILENAME
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(
            marker,
            package_info_document(
                package_format="deb",
                version="1.2.3",
                target="linux-x86_64",
                source_commit="a" * 40,
            ),
        )
        self.assertEqual(
            (destination / "usr/bin/tunnelboard").readlink(),
            Path("../lib/tunnelboard/TunnelBoard"),
        )
        self.assertIn(
            "/usr/share/applications/app.tunnelboard.desktop", inventory
        )
        self.assertIn(
            "/usr/share/icons/hicolor/512x512/apps/app.tunnelboard.desktop.png",
            inventory,
        )
        metainfo = ElementTree.parse(
            destination / "usr/share/metainfo/app.tunnelboard.desktop.metainfo.xml"
        )
        self.assertEqual(metainfo.findtext("developer_name"), "TunnelBoard")
        self.assertIsNone(metainfo.find("developer"))
        self.assertFalse((destination / "etc/systemd").exists())
        self.assertFalse((destination / "DEBIAN/postinst").exists())
        overrides = destination / "usr/share/lintian/overrides/tunnelboard"
        self.assertIn("embedded-library", overrides.read_text(encoding="utf-8"))

    def test_debian_staging_removes_execute_bits_from_shared_libraries(self):
        library = self.bundle / "_internal/libexample.so.1"
        library.write_bytes(b"shared library")
        library.chmod(0o755)
        destination = self.root / "deb-rootfs"

        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="deb",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        packaged = destination / "usr/lib/tunnelboard/_internal/libexample.so.1"
        self.assertEqual(packaged.stat().st_mode & 0o777, 0o644)

    def test_debian_staging_keeps_execute_bits_only_on_programs(self):
        internal = self.bundle / "_internal"
        files = {
            "share/icons/example/scalable/example.svg": (b"<svg/>", 0o755, 0o644),
            "share/icons/example/AUTHORS": (b"authors", 0o775, 0o664),
            "helper.sh": (b"#!/bin/sh\nexit 0\n", 0o755, 0o755),
            "helper": (b"\x7fELF\x02\x01\x01", 0o755, 0o755),
            "data.bin": (b"\x7fEL", 0o644, 0o644),
        }
        for relative, (content, mode, _expected) in files.items():
            path = internal / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(mode)
        destination = self.root / "deb-rootfs"

        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="deb",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        packaged = destination / "usr/lib/tunnelboard"
        for relative, (content, _mode, expected) in files.items():
            with self.subTest(relative=relative):
                path = packaged / "_internal" / relative
                self.assertEqual(path.stat().st_mode & 0o777, expected)
                self.assertEqual(path.read_bytes(), content)

    def test_rpm_staging_preserves_shared_library_execute_bits_for_provides(self):
        library = self.bundle / "_internal/libexample.so.1"
        library.write_bytes(b"shared library")
        library.chmod(0o755)
        destination = self.root / "rpm-rootfs"

        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="rpm",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        packaged = destination / "usr/lib64/tunnelboard/_internal/libexample.so.1"
        self.assertEqual(packaged.stat().st_mode & 0o777, 0o755)

    def test_rpm_staging_hardlinks_identical_files_without_changing_content(self):
        first = self.bundle / "_internal/first.dat"
        second = self.bundle / "_internal/second.dat"
        first.write_bytes(b"duplicate payload")
        second.write_bytes(b"duplicate payload")
        first.chmod(0o644)
        second.chmod(0o644)
        destination = self.root / "rpm-rootfs"

        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="rpm",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        packaged_first = destination / "usr/lib64/tunnelboard/_internal/first.dat"
        packaged_second = destination / "usr/lib64/tunnelboard/_internal/second.dat"
        self.assertEqual(packaged_first.read_bytes(), b"duplicate payload")
        self.assertEqual(packaged_first.stat().st_ino, packaged_second.stat().st_ino)

    def test_rpm_staging_does_not_hardlink_across_install_partitions(self):
        internal_icon = self.bundle / "_internal/icons/tunnelboard.png"
        internal_icon.parent.mkdir(parents=True)
        internal_icon.write_bytes(
            (ROOT / "packaging/icons/tunnelboard.png").read_bytes()
        )
        destination = self.root / "rpm-rootfs"

        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="rpm",
            version="1.2.3",
            target="linux-x86_64",
            source_commit="a" * 40,
        )

        packaged_internal = (
            destination
            / "usr/lib64/tunnelboard/_internal/icons/tunnelboard.png"
        )
        packaged_system = (
            destination
            / "usr/share/icons/hicolor/512x512/apps/app.tunnelboard.desktop.png"
        )
        self.assertEqual(packaged_internal.read_bytes(), packaged_system.read_bytes())
        self.assertNotEqual(
            packaged_internal.stat().st_ino,
            packaged_system.stat().st_ino,
        )

    def test_rpm_source_archive_preserves_staged_hardlinks(self):
        source = self.root / "source"
        source.mkdir()
        first = source / "first.dat"
        second = source / "second.dat"
        first.write_bytes(b"duplicate payload")
        second.hardlink_to(first)
        archive_directory = self.root / "archives"
        archive_directory.mkdir()

        archive = _source_archive(source, archive_directory, "1.2.3")

        with tarfile.open(archive, "r:gz") as packaged:
            members = {
                member.name: member
                for member in packaged.getmembers()
                if member.isfile() or member.islnk()
            }
        self.assertEqual(len(members), 2)
        self.assertEqual(
            sum(member.islnk() for member in members.values()),
            1,
        )

    def test_linux_staging_materializes_an_empty_gdkpixbuf_loader_cache(self):
        cache = self.bundle / "_internal/lib/gdk-pixbuf/loaders.cache"
        cache.parent.mkdir(parents=True)
        cache.write_bytes(b"")
        destination = self.root / "rpm-rootfs"

        stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="rpm",
            version="1.2.3",
            target="linux-arm64",
            source_commit="a" * 40,
        )

        packaged = (
            destination
            / "usr/lib64/tunnelboard/_internal/lib/gdk-pixbuf/loaders.cache"
        )
        self.assertEqual(
            packaged.read_text(encoding="utf-8"),
            "# No external GdkPixbuf loaders were collected.\n",
        )

    def test_payload_refuses_an_escaping_symlink(self):
        (self.bundle / "escape").symlink_to("../../outside")

        with self.assertRaisesRegex(TunnelBoardError, "broken symlink|escapes"):
            payload_inventory(self.bundle)

    def test_rpm_staging_uses_the_native_64_bit_library_directory(self):
        destination = self.root / "rpm-rootfs"

        inventory = stage_linux_tree(
            root=ROOT,
            bundle=self.bundle,
            destination=destination,
            package_format="rpm",
            version="1.2.3",
            target="linux-arm64",
            source_commit="b" * 40,
        )

        self.assertTrue(
            (destination / "usr/lib64/tunnelboard/native-package.json").is_file()
        )
        self.assertEqual(
            (destination / "usr/bin/tunnelboard").readlink(),
            Path("../lib64/tunnelboard/TunnelBoard"),
        )
        self.assertIn("/usr/lib64/tunnelboard/native-package.json", inventory)
        metainfo = ElementTree.parse(
            destination / "usr/share/metainfo/app.tunnelboard.desktop.metainfo.xml"
        )
        self.assertEqual(metainfo.findtext("developer/name"), "TunnelBoard")
        self.assertIsNone(metainfo.find("developer_name"))

    def test_windows_setup_passes_each_wix_definition_once(self):
        msi = self.root / "tunnelboard.msi"
        bootstrapper = self.root / "MicrosoftEdgeWebview2Setup.exe"
        msi.write_bytes(b"msi")
        bootstrapper.write_bytes(b"bootstrapper")
        commands: list[list[str]] = []

        def run(arguments, *, cwd, environment=None):
            command = list(arguments)
            commands.append(command)
            if len(command) > 1 and command[1] == "build":
                Path(command[command.index("-o") + 1]).write_bytes(b"setup")

        with (
            patch("tunnelboard.native_packages._wix", return_value="wix"),
            patch("tunnelboard.native_packages.verify_microsoft_bootstrapper"),
            patch("tunnelboard.native_packages.run_checked", side_effect=run),
            patch("tunnelboard.native_packages.run_captured", return_value="7.0.0"),
        ):
            result = build_windows_setup(
                root=ROOT,
                msi=msi,
                webview2_bootstrapper=bootstrapper,
                output_directory=self.root,
                version="1.2.3",
                target="windows-x86_64",
                unsigned=True,
            )

        wix_build = commands[0]
        self.assertEqual(wix_build[:4], ["wix", "build", "-acceptEula", "wix7"])
        self.assertEqual(wix_build.count("-d"), 5)
        self.assertNotIn(("-d", "-d"), list(zip(wix_build, wix_build[1:])))
        self.assertTrue(result.artifact.is_file())

    def test_webview2_bootstrapper_uses_signtool_on_windows_arm64(self):
        bootstrapper = self.root / "MicrosoftEdgeWebview2Setup.exe"
        bootstrapper.write_bytes(b"bootstrapper")

        with (
            patch("tunnelboard.native_packages._windows_signtool", return_value="signtool"),
            patch(
                "tunnelboard.native_packages.run_captured",
                return_value="Issued to: Microsoft Corporation",
            ) as captured,
        ):
            verify_microsoft_bootstrapper(bootstrapper, root=self.root)

        captured.assert_called_once_with(
            ["signtool", "verify", "/pa", "/v", str(bootstrapper)],
            cwd=self.root,
        )

    def test_webview2_bootstrapper_rejects_another_signer(self):
        bootstrapper = self.root / "MicrosoftEdgeWebview2Setup.exe"
        bootstrapper.write_bytes(b"bootstrapper")

        with (
            patch("tunnelboard.native_packages._windows_signtool", return_value="signtool"),
            patch(
                "tunnelboard.native_packages.run_captured",
                return_value="Issued to: Example Corporation",
            ),
            self.assertRaisesRegex(TunnelBoardError, "not signed by Microsoft"),
        ):
            verify_microsoft_bootstrapper(bootstrapper, root=self.root)

    def test_windows_msi_accepts_the_wix_7_eula_explicitly(self):
        commands: list[list[str]] = []

        def run(arguments, *, cwd, environment=None):
            command = list(arguments)
            commands.append(command)
            Path(command[command.index("-o") + 1]).write_bytes(b"msi")

        with (
            patch("tunnelboard.native_packages._wix", return_value="wix"),
            patch("tunnelboard.native_packages.run_checked", side_effect=run),
            patch("tunnelboard.native_packages.run_captured", return_value="7.0.0"),
        ):
            result = build_windows_msi(
                root=ROOT,
                bundle=self.bundle,
                output_directory=self.root,
                version="1.2.3",
                target="windows-x86_64",
                source_commit="a" * 40,
                unsigned=True,
            )

        self.assertEqual(
            commands[0][:4], ["wix", "build", "-acceptEula", "wix7"]
        )
        self.assertTrue(result.artifact.is_file())

    def test_windows_arm64_installers_use_native_wix_architecture(self):
        bootstrapper = self.root / "MicrosoftEdgeWebview2Setup.exe"
        bootstrapper.write_bytes(b"bootstrapper")
        commands: list[list[str]] = []

        def run(arguments, *, cwd, environment=None):
            command = list(arguments)
            commands.append(command)
            if "-o" in command:
                Path(command[command.index("-o") + 1]).write_bytes(b"artifact")

        with (
            patch("tunnelboard.native_packages._wix", return_value="wix"),
            patch("tunnelboard.native_packages.verify_microsoft_bootstrapper"),
            patch("tunnelboard.native_packages.run_checked", side_effect=run),
            patch("tunnelboard.native_packages.run_captured", return_value="7.0.0"),
        ):
            msi = build_windows_msi(
                root=ROOT,
                bundle=self.bundle,
                output_directory=self.root,
                version="1.2.3",
                target="windows-arm64",
                source_commit="a" * 40,
                unsigned=True,
            )
            setup = build_windows_setup(
                root=ROOT,
                msi=msi.artifact,
                webview2_bootstrapper=bootstrapper,
                output_directory=self.root,
                version="1.2.3",
                target="windows-arm64",
                unsigned=True,
            )

        wix_builds = [command for command in commands if command[1] == "build"]
        self.assertEqual(len(wix_builds), 2)
        self.assertTrue(
            all(
                command[command.index("-arch") + 1] == "arm64"
                for command in wix_builds
            )
        )
        self.assertEqual(msi.artifact.name, "tunnelboard-1.2.3-windows-arm64.msi")
        self.assertEqual(
            setup.artifact.name,
            "tunnelboard-1.2.3-windows-arm64-setup.exe",
        )


if __name__ == "__main__":
    unittest.main()


class LinuxUninstallScriptExecutionTestCase(unittest.TestCase):
    """Run the generated maintainer script with /bin/sh against stub commands."""

    def run_script(self, *, failing_user: str | None, argument: str = "remove"):
        import os
        import stat
        import subprocess

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        bin_directory = root / "bin"
        bin_directory.mkdir()
        log = root / "calls.log"
        homes = {}
        passwd = []
        for name, uid in (("customer-a", 1000), ("customer-b", 1001), ("service", 998)):
            home = root / "home" / name
            (home / ".local/share/tunnelboard").mkdir(parents=True)
            (home / ".local/share/tunnelboard/clients.json").write_text("{}\n")
            homes[name] = home
            passwd.append(f"{name}:x:{uid}:{uid}::{home}:/bin/sh")

        def stub(name, body):
            path = bin_directory / name
            path.write_text("#!/bin/sh\n" + body)
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

        stub("getent", "cat <<'PASSWD'\n" + "\n".join(passwd) + "\nPASSWD\n")
        stub("timeout", 'shift; exec "$@"\n')
        # runuser -u USER -- command...: record the user, then run the command.
        stub(
            "runuser",
            f'user="$2"; shift 3; echo "runuser $user" >> "{log}"\n'
            f'TUNNELBOARD_TEST_USER="$user" exec "$@"\n',
        )
        install = root / "usr/lib64/tunnelboard"
        (install / "_internal/native/routing-service").mkdir(parents=True)
        application = install / "TunnelBoard"
        application.write_text(
            "#!/bin/sh\n"
            f'echo "cleanup $TUNNELBOARD_TEST_USER $*" >> "{log}"\n'
            + (
                f'[ "$TUNNELBOARD_TEST_USER" = "{failing_user}" ] && exit 1\n'
                if failing_user
                else ""
            )
            + "exit 0\n"
        )
        service = install / "_internal/native/routing-service/tunnelboard-routing-service"
        service.write_text(f'#!/bin/sh\necho "service $*" >> "{log}"\n')
        for path in (application, service):
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

        script = root / "prerm"
        script.write_text(
            linux_uninstall_script(library_directory="lib64", prefix=str(root / "usr"))
        )
        result = subprocess.run(
            ["/bin/sh", str(script), argument],
            env={**os.environ, "PATH": f"{bin_directory}:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            timeout=30,
        )
        calls = log.read_text().splitlines() if log.exists() else []
        return result, calls

    def test_one_user_cleanup_failure_still_removes_the_service(self):
        result, calls = self.run_script(failing_user="customer-a")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("runuser customer-b", calls)
        self.assertEqual(calls[-1], "service uninstall-package")
        self.assertIn("customer-a", result.stderr)
        self.assertNotIn("runuser service", calls)

    def test_a_clean_removal_runs_every_user_then_the_service(self):
        result, calls = self.run_script(failing_user=None)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [call.split()[0:2] for call in calls if call.startswith("cleanup")],
            [["cleanup", "customer-a"], ["cleanup", "customer-b"]],
        )
        self.assertEqual(calls[-1], "service uninstall-package")

    def test_an_upgrade_runs_nothing(self):
        result, calls = self.run_script(failing_user=None, argument="upgrade")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, [])


class RpmSignatureVerificationTestCase(unittest.TestCase):
    FINGERPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"
    SUBKEY = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"

    def runner(self, *, key_id, check_output="pkg.rpm: digests signatures OK\n", keys=1):
        calls = []

        def run(arguments, *, cwd):
            calls.append(list(arguments))
            if "--fingerprint" in arguments:
                return "".join(
                    f"pub:u:4096:1:{index}:1:::u:::scESC:\nfpr:::::::::{self.FINGERPRINT}:\n"
                    f"sub:u:4096:1:{index}:1::::::s:\nfpr:::::::::{self.SUBKEY}:\n"
                    for index in range(keys)
                )
            if "--export" in arguments:
                return "-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey\n"
            if "--import" in arguments:
                return ""
            if "-K" in arguments:
                return check_output
            if "--queryformat" in arguments:
                return f"RSA/SHA256, Mon 24 Aug 2026, Key ID {key_id}\n"
            raise AssertionError(arguments)

        return run, calls

    def verify(self, runner):
        from tunnelboard.native_packages import verify_rpm_signature

        verify_rpm_signature(
            rpm="/usr/bin/rpm",
            gpg="/usr/bin/gpg",
            artifact=Path("/tmp/pkg.rpm"),
            signer="Release Signing",
            root=ROOT,
            runner=runner,
        )

    def test_the_signature_is_checked_against_only_the_expected_key(self):
        runner, calls = self.runner(key_id=self.SUBKEY[-16:].lower())

        self.verify(runner)

        imports = [call for call in calls if "--import" in call]
        checks = [call for call in calls if "-K" in call]
        self.assertEqual(len(imports), 1)
        self.assertEqual(imports[0][1:3], ["--dbpath", imports[0][2]])
        self.assertEqual(checks[0][1:3], ["--dbpath", imports[0][2]])

    def test_a_signature_by_another_key_is_refused(self):
        runner, _calls = self.runner(key_id="1111222233334444")

        with self.assertRaisesRegex(TunnelBoardError, "not signed by the expected key"):
            self.verify(runner)

    def test_an_unverified_signature_is_refused(self):
        runner, _calls = self.runner(
            key_id=self.FINGERPRINT[-16:].lower(),
            check_output="pkg.rpm: digests SIGNATURES NOT OK\n",
        )

        with self.assertRaisesRegex(TunnelBoardError, "signature did not verify"):
            self.verify(runner)

    def test_an_ambiguous_signer_is_refused(self):
        runner, _calls = self.runner(key_id=self.FINGERPRINT[-16:], keys=2)

        with self.assertRaisesRegex(TunnelBoardError, "exactly one signing key"):
            self.verify(runner)


class RpmArtifactPublicationTestCase(unittest.TestCase):
    def test_a_package_exposing_a_bundled_library_never_reaches_the_output(self):
        for exposed in ("--requires", "--provides"):
            with self.subTest(query=exposed):
                self.assert_build_is_refused(exposed)

    def assert_build_is_refused(self, exposed):
        import tunnelboard.native_packages as native

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out"
            output.mkdir()

            def run_checked(arguments, *, cwd, environment=None):
                if "-bb" in arguments:
                    top = Path(arguments[arguments.index("--define") + 1].split(" ", 1)[1])
                    built = top / "RPMS/x86_64/tunnelboard-1.2.3-1.x86_64.rpm"
                    built.parent.mkdir(parents=True)
                    built.write_bytes(b"rpm")

            def stage_linux_tree(*, destination, **_options):
                library = destination / "usr/lib64/tunnelboard/_internal/libtiff.so.6"
                library.parent.mkdir(parents=True)
                library.write_bytes(b"")
                return []

            def run_captured(arguments, *, cwd):
                if exposed in arguments:
                    return "libtiff.so.6(LIBTIFF_4.0)(64bit)\n"
                return ""

            with (
                patch.object(native.shutil, "which", return_value="/usr/bin/tool"),
                patch.object(native, "stage_linux_tree", side_effect=stage_linux_tree),
                patch.object(native, "_linux_metadata_checks"),
                patch.object(native, "_source_archive", return_value=Path("source.tar.gz")),
                patch.object(native, "validate_rpm_payload_digests"),
                patch.object(native, "run_checked", side_effect=run_checked),
                patch.object(native, "run_captured", side_effect=run_captured),
            ):
                with self.assertRaisesRegex(TunnelBoardError, "private bundled library"):
                    native.build_rpm(
                        root=ROOT,
                        bundle=Path(temporary) / "bundle",
                        output_directory=output,
                        version="1.2.3",
                        target="linux-x86_64",
                        source_commit="0" * 40,
                        unsigned=True,
                    )

            self.assertEqual(list(output.iterdir()), [])
