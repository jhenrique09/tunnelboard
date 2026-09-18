# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.build import ensure_image, image_trust
from tunnelboard.drivers import DRIVERS_BY_KIND
from tunnelboard.embedded_images import (
    import_embedded_image,
    parse_catalogue,
    verify_archive,
)
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import ImageRecordStore, record_store
from tunnelboard.runtime import RuntimeAdapter
from tunnelboard_tunnel_contract import CONTRACT_VERSION


IMAGE_ID = "sha256:" + "a" * 64


class EmbeddedImagesTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.resources = self.root / "resources"
        self.data = self.root / "data"
        (self.resources / "driver-images").mkdir(parents=True)
        self.paths = ApplicationPaths(
            RuntimeEnvironment.BUNDLED,
            self.resources,
            self.data,
        )
        self.archive_content = b"verified docker archive"
        self.archive = self.paths.driver_images / "openvpn.tar.gz"
        self.archive.write_bytes(self.archive_content)
        self.catalogue = {
            "schema_version": 1,
            "release_version": "1.2.3",
            "source_commit": "b" * 40,
            "host_target": "macos-arm64",
            "images": [
                {
                    "kind": "openvpn",
                    "contract_version": CONTRACT_VERSION,
                    "image_platform": "linux/arm64",
                    "reference": f"tunnelboard/openvpn:{CONTRACT_VERSION}",
                    "archive_name": self.archive.name,
                    "archive_size": len(self.archive_content),
                    "archive_sha256": hashlib.sha256(
                        self.archive_content
                    ).hexdigest(),
                    "image_id": IMAGE_ID,
                }
            ],
        }
        self.paths.driver_images_manifest.write_text(
            json.dumps(self.catalogue), encoding="utf-8"
        )
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        self.store = ImageRecordStore(self.data / "driver-images.json")

    def tearDown(self):
        self.temporary.cleanup()

    def runner(self, *, image_id=IMAGE_ID, image_platform="linux/arm64"):
        commands = []

        def run(arguments):
            commands.append(list(arguments))
            if "load" in arguments:
                return subprocess.CompletedProcess(arguments, 0, "Loaded image", "")
            if "{{.Id}}" in arguments:
                return subprocess.CompletedProcess(arguments, 0, image_id + "\n", "")
            operating_system, architecture = image_platform.split("/", 1)
            return subprocess.CompletedProcess(
                arguments,
                0,
                json.dumps(
                    {
                        "id": image_id,
                        "os": operating_system,
                        "architecture": architecture,
                    }
                ),
                "",
            )

        return commands, run

    def test_verified_archive_is_loaded_then_recorded_with_release_provenance(self):
        commands, runner = self.runner()

        entry = import_embedded_image(
            "openvpn",
            self.paths,
            self.runtime,
            runner,
            self.store,
            catalogue=self.catalogue,
        )

        self.assertEqual(entry.image_id, IMAGE_ID)
        self.assertEqual(
            commands[0],
            ["/usr/bin/docker", "image", "load", "--input", str(self.archive)],
        )
        self.assertEqual(commands[1][-1], f"tunnelboard/openvpn:{CONTRACT_VERSION}")
        record = self.store.entry("openvpn")
        self.assertEqual(record["origin"], "bundled_release")
        self.assertEqual(record["release_version"], "1.2.3")

    def test_explicit_bundled_start_imports_instead_of_building_or_pulling(self):
        commands, runner = self.runner()
        settings = SimpleNamespace(source=self.data / "clients.json")
        client = SimpleNamespace(driver="openvpn")
        updates = []

        with patch("tunnelboard.build.settings_runtime", return_value=self.runtime), patch(
            "tunnelboard.embedded_images.CATALOGUE", self.catalogue
        ):
            trust = ensure_image(
                settings,
                client,
                lambda state, code, arguments=None: updates.append(
                    (state, code, arguments)
                ),
                runner=runner,
                paths=self.paths,
            )

        flattened = [item for command in commands for item in command]
        self.assertTrue(trust.trusted)
        self.assertEqual(trust.origin, "bundled_release")
        self.assertIn("load", flattened)
        self.assertNotIn("build", flattened)
        self.assertNotIn("pull", flattened)
        self.assertEqual(updates[0][0], "importing_image")

    def test_another_release_record_cannot_authorize_this_bundles_image(self):
        newer_id = "sha256:" + "e" * 64
        self.store.record(
            "openvpn",
            newer_id,
            origin="bundled_release",
            release_version="2.0.0",
            archive_sha256="f" * 64,
        )
        settings = SimpleNamespace(source=self.data / "clients.json")

        def runner(arguments):
            return subprocess.CompletedProcess(arguments, 0, newer_id + "\n", "")

        with patch("tunnelboard.build.settings_runtime", return_value=self.runtime), patch(
            "tunnelboard.embedded_images.CATALOGUE", self.catalogue
        ):
            trust = image_trust(
                settings,
                DRIVERS_BY_KIND["openvpn"],
                runner,
                paths=self.paths,
            )

        self.assertFalse(trust.trusted)
        self.assertEqual(trust.state, "replaced")
        self.assertTrue(trust.needs_import)

    def test_app_version_change_keeps_the_same_bundled_image_trusted(self):
        record_store(self.data).record(
            "openvpn",
            IMAGE_ID,
            origin="bundled_release",
            release_version="1.2.2",
            archive_sha256=hashlib.sha256(self.archive_content).hexdigest(),
        )
        settings = SimpleNamespace(source=self.data / "clients.json")
        _commands, runner = self.runner()

        with patch("tunnelboard.build.settings_runtime", return_value=self.runtime), patch(
            "tunnelboard.embedded_images.CATALOGUE", self.catalogue
        ):
            trust = image_trust(
                settings,
                DRIVERS_BY_KIND["openvpn"],
                runner,
                paths=self.paths,
            )

        self.assertTrue(trust.trusted)
        self.assertEqual(trust.image_id, IMAGE_ID)
        self.assertEqual(trust.release_version, "1.2.3")

    def test_archive_is_refused_before_runtime_load_when_hash_changes(self):
        self.archive.write_bytes(b"tampered docker archive")
        commands, runner = self.runner()

        with self.assertRaisesRegex(TunnelBoardError, "wrong size|SHA-256"):
            import_embedded_image(
                "openvpn",
                self.paths,
                self.runtime,
                runner,
                self.store,
                catalogue=self.catalogue,
            )

        self.assertEqual(commands, [])
        self.assertIsNone(self.store.entry("openvpn"))

    def test_loaded_identity_and_platform_must_both_match(self):
        for options, message in (
            ({"image_id": "sha256:" + "c" * 64}, "image ID"),
            ({"image_platform": "linux/amd64"}, "platform"),
        ):
            with self.subTest(message=message):
                self.store.forget("openvpn")
                _commands, runner = self.runner(**options)
                with self.assertRaisesRegex(TunnelBoardError, message):
                    import_embedded_image(
                        "openvpn",
                        self.paths,
                        self.runtime,
                        runner,
                        self.store,
                        catalogue=self.catalogue,
                    )
                self.assertIsNone(self.store.entry("openvpn"))

    def test_manifest_cannot_override_the_python_trust_root(self):
        changed = json.loads(json.dumps(self.catalogue))
        changed["images"][0]["image_id"] = "sha256:" + "d" * 64
        self.paths.driver_images_manifest.write_text(
            json.dumps(changed), encoding="utf-8"
        )
        commands, runner = self.runner()

        with self.assertRaisesRegex(TunnelBoardError, "does not match"):
            import_embedded_image(
                "openvpn",
                self.paths,
                self.runtime,
                runner,
                self.store,
                catalogue=self.catalogue,
            )

        self.assertEqual(commands, [])

    def test_catalogue_rejects_traversal_and_host_image_mismatch(self):
        for field, value in (
            ("archive_name", "../openvpn.tar.gz"),
            ("image_platform", "linux/amd64"),
            ("reference", "registry.example.com/openvpn:latest"),
        ):
            with self.subTest(field=field):
                changed = json.loads(json.dumps(self.catalogue))
                changed["images"][0][field] = value
                with self.assertRaises(TunnelBoardError):
                    parse_catalogue(changed)

    def test_archive_symlink_is_refused(self):
        target = self.root / "target.tar.gz"
        target.write_bytes(self.archive_content)
        self.archive.unlink()
        self.archive.symlink_to(target)
        entry = parse_catalogue(self.catalogue)["openvpn"]

        with self.assertRaisesRegex(TunnelBoardError, "unsafe"):
            verify_archive(self.paths, entry)

    def test_pyinstaller_resource_symlink_inside_the_app_is_accepted(self):
        contents = self.root / "TunnelBoard.app/Contents"
        frameworks = contents / "Frameworks"
        resources = contents / "Resources/driver-images"
        frameworks.joinpath("driver-images").mkdir(parents=True)
        resources.mkdir(parents=True)
        target = resources / self.archive.name
        target.write_bytes(self.archive_content)
        link = frameworks / "driver-images" / self.archive.name
        link.unlink(missing_ok=True)
        link.symlink_to(target)
        paths = ApplicationPaths(
            RuntimeEnvironment.BUNDLED,
            frameworks,
            self.data,
        )
        entry = parse_catalogue(self.catalogue)["openvpn"]

        self.assertEqual(verify_archive(paths, entry), link)
