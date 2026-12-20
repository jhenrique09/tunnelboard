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
    import_embedded_images,
    parse_catalogue,
    verify_archive,
)
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import ImageRecordStore, record_store
from tunnelboard.runtime import RuntimeAdapter
from tunnelboard_tunnel_contract import CONTRACT_VERSION


IMAGE_ID = "sha256:" + "a" * 64
FORTINET_ID = "sha256:" + "b" * 64
DIAGNOSTICS_ID = "sha256:" + "d" * 64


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
        self.archive = self.paths.driver_images / "tunnelboard-images-linux-arm64.tar.gz"
        self.archive.write_bytes(self.archive_content)
        self.catalogue = {
            "schema_version": 2,
            "release_version": "1.2.3",
            "source_commit": "b" * 40,
            "host_target": "macos-arm64",
            "archive": {
                "name": self.archive.name,
                "size": len(self.archive_content),
                "sha256": hashlib.sha256(self.archive_content).hexdigest(),
            },
            "images": [
                {
                    "kind": kind,
                    "contract_version": CONTRACT_VERSION,
                    "image_platform": "linux/arm64",
                    "reference": f"tunnelboard/{kind}:{CONTRACT_VERSION}",
                    "image_id": image_id,
                }
                for kind, image_id in (
                    ("openvpn", IMAGE_ID),
                    ("fortinet", FORTINET_ID),
                    ("diagnostics", DIAGNOSTICS_ID),
                )
            ],
        }
        self.paths.driver_images_manifest.write_text(
            json.dumps(self.catalogue), encoding="utf-8"
        )
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        self.store = ImageRecordStore(self.data / "driver-images.json")

    def tearDown(self):
        self.temporary.cleanup()

    def runner(self, *, image_id=IMAGE_ID, image_platform="linux/arm64", fortinet_id=FORTINET_ID):
        commands = []

        def run(arguments):
            commands.append(list(arguments))
            if "load" in arguments:
                return subprocess.CompletedProcess(arguments, 0, "Loaded image", "")
            selected = (
                fortinet_id
                if "fortinet" in arguments[-1]
                else DIAGNOSTICS_ID
                if "diagnostics" in arguments[-1]
                else image_id
            )
            if "{{.Id}}" in arguments:
                return subprocess.CompletedProcess(arguments, 0, selected + "\n", "")
            operating_system, architecture = image_platform.split("/", 1)
            return subprocess.CompletedProcess(
                arguments,
                0,
                json.dumps(
                    {
                        "id": selected,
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

    def test_a_classic_store_configuration_digest_is_accepted_when_the_release_names_it(self):
        config_id = "sha256:" + "c" * 64
        self.catalogue["images"][0]["config_image_id"] = config_id
        self.paths.driver_images_manifest.write_text(
            json.dumps(self.catalogue), encoding="utf-8"
        )
        # Podman spells the same digest without its prefix.
        _commands, runner = self.runner(image_id="c" * 64)

        entry = import_embedded_image(
            "openvpn", self.paths, self.runtime, runner, self.store, catalogue=self.catalogue
        )

        self.assertEqual(entry.accepted_image_ids, (IMAGE_ID, config_id))
        self.assertEqual(self.store.entry("openvpn")["image_id"], config_id)

        del self.catalogue["images"][0]["config_image_id"]
        self.paths.driver_images_manifest.write_text(
            json.dumps(self.catalogue), encoding="utf-8"
        )
        with self.assertRaisesRegex(TunnelBoardError, "does not match"):
            import_embedded_image(
                "openvpn", self.paths, self.runtime, runner, self.store, catalogue=self.catalogue
            )

    def test_one_load_imports_and_verifies_every_image_in_the_archive(self):
        commands, runner = self.runner()

        entries = import_embedded_images(
            self.paths,
            self.runtime,
            runner,
            self.store,
            catalogue=self.catalogue,
        )

        self.assertEqual(sorted(entries), ["diagnostics", "fortinet", "openvpn"])
        self.assertEqual(sum("load" in command for command in commands), 1)
        inspected = [command[-1] for command in commands if "inspect" in command]
        self.assertEqual(
            sorted(inspected),
            [
                f"tunnelboard/diagnostics:{CONTRACT_VERSION}",
                f"tunnelboard/fortinet:{CONTRACT_VERSION}",
                f"tunnelboard/openvpn:{CONTRACT_VERSION}",
            ],
        )
        self.assertEqual(self.store.entry("fortinet")["image_id"], FORTINET_ID)
        # The diagnostics image travels in the same archive and is recorded by the
        # same explicit import, never by a separate trigger.
        self.assertEqual(self.store.entry("diagnostics")["image_id"], DIAGNOSTICS_ID)
        self.assertEqual(
            self.store.entry("fortinet")["archive_sha256"],
            self.catalogue["archive"]["sha256"],
        )

    def test_one_mismatched_image_records_none_of_them(self):
        _commands, runner = self.runner(fortinet_id="sha256:" + "c" * 64)

        with self.assertRaisesRegex(TunnelBoardError, "loaded fortinet image ID"):
            import_embedded_image(
                "openvpn",
                self.paths,
                self.runtime,
                runner,
                self.store,
                catalogue=self.catalogue,
            )

        self.assertIsNone(self.store.entry("openvpn"))
        self.assertIsNone(self.store.entry("fortinet"))

    def test_an_image_the_release_does_not_carry_is_refused_before_loading(self):
        commands, runner = self.runner()

        with self.assertRaisesRegex(TunnelBoardError, "does not contain the pangolin"):
            import_embedded_image(
                "pangolin",
                self.paths,
                self.runtime,
                runner,
                self.store,
                catalogue=self.catalogue,
            )

        self.assertEqual(commands, [])

    def test_a_first_generation_catalogue_is_refused(self):
        legacy = json.loads(json.dumps(self.catalogue))
        legacy["schema_version"] = 1
        with self.assertRaisesRegex(TunnelBoardError, "schema"):
            parse_catalogue(legacy)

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
        self.assertEqual(
            record_store(self.data).entry("diagnostics")["origin"], "bundled_release"
        )

    def test_bundled_start_imports_when_only_the_diagnostics_image_is_missing(self):
        archive_sha256 = hashlib.sha256(self.archive_content).hexdigest()
        record_store(self.data).record(
            "openvpn",
            IMAGE_ID,
            origin="bundled_release",
            release_version="1.2.3",
            archive_sha256=archive_sha256,
        )
        commands, runner = self.runner()
        settings = SimpleNamespace(source=self.data / "clients.json")

        with patch("tunnelboard.build.settings_runtime", return_value=self.runtime), patch(
            "tunnelboard.embedded_images.CATALOGUE", self.catalogue
        ):
            ensure_image(
                settings, SimpleNamespace(driver="openvpn"), runner=runner, paths=self.paths
            )

        self.assertEqual(sum("load" in command for command in commands), 1)
        self.assertEqual(
            record_store(self.data).entry("diagnostics")["image_id"], DIAGNOSTICS_ID
        )

    def test_bundled_start_with_every_image_trusted_imports_nothing(self):
        archive_sha256 = hashlib.sha256(self.archive_content).hexdigest()
        for kind, image_id in (("openvpn", IMAGE_ID), ("diagnostics", DIAGNOSTICS_ID)):
            record_store(self.data).record(
                kind,
                image_id,
                origin="bundled_release",
                release_version="1.2.3",
                archive_sha256=archive_sha256,
            )
        commands, runner = self.runner()
        settings = SimpleNamespace(source=self.data / "clients.json")

        with patch("tunnelboard.build.settings_runtime", return_value=self.runtime), patch(
            "tunnelboard.embedded_images.CATALOGUE", self.catalogue
        ):
            trust = ensure_image(
                settings, SimpleNamespace(driver="openvpn"), runner=runner, paths=self.paths
            )

        self.assertTrue(trust.trusted)
        self.assertFalse(any("load" in command for command in commands))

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
            ("image_platform", "linux/amd64"),
            ("reference", "registry.example.com/openvpn:latest"),
            ("image_id", FORTINET_ID),
        ):
            with self.subTest(field=field):
                changed = json.loads(json.dumps(self.catalogue))
                changed["images"][0][field] = value
                with self.assertRaises(TunnelBoardError):
                    parse_catalogue(changed)
        for field, value in (
            ("name", "../openvpn.tar.gz"),
            ("size", 0),
            ("sha256", "not-a-digest"),
        ):
            with self.subTest(archive_field=field):
                changed = json.loads(json.dumps(self.catalogue))
                changed["archive"][field] = value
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
