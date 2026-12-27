# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import gzip
import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.driver_bundles import (
    archive_config_digests,
    archive_manifest_digests,
    build_driver_bundles,
    driver_source_hashes,
    write_portable_archive,
)
from tunnelboard.drivers import DIAGNOSTICS_IMAGE, DRIVERS_BY_KIND, BaseImage
from tunnelboard.embedded_images import parse_catalogue
from tunnelboard.errors import TunnelBoardError
from tunnelboard.runtime import RuntimeAdapter


IMAGE_ID = "sha256:" + "a" * 64
BASE_ID = "sha256:" + "c" * 64
BASE = BaseImage("tunnelboard/base:1", BASE_ID, ("sha256:" + "1" * 64,))


class DriverBundlesTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.output = self.root / "output"
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")

    def tearDown(self):
        self.temporary.cleanup()

    def prepare_sources(self, kind="openvpn"):
        for relative in (
            "drivers/agent/src",
            "drivers/contract/src",
            "drivers/images/base",
            "drivers/images/diagnostics",
            f"drivers/plugins/{kind}/src",
            f"drivers/images/{kind}",
        ):
            directory = self.root / relative
            directory.mkdir(parents=True)
            (directory / "source.txt").write_text(relative, encoding="utf-8")

    def test_source_hashes_cover_each_reviewed_build_subtree(self):
        self.prepare_sources()
        ignored = self.root / "drivers/agent/src/__pycache__/ignored.pyc"
        ignored.parent.mkdir()
        ignored.write_bytes(b"ignored")

        hashes = driver_source_hashes(self.root, DRIVERS_BY_KIND["openvpn"])

        self.assertEqual(len(hashes), 5)
        # Every driver builds FROM the shared base, so its sources count too.
        self.assertIn("drivers/images/base/source.txt", hashes)
        self.assertTrue(all(value.isalnum() and len(value) == 64 for value in hashes.values()))
        self.assertFalse(any("__pycache__" in name for name in hashes))
        self.assertNotIn("drivers/images/diagnostics/source.txt", hashes)

    def test_diagnostics_source_hashes_cover_the_base_but_no_plugin(self):
        self.prepare_sources()

        hashes = driver_source_hashes(self.root, DIAGNOSTICS_IMAGE)

        self.assertEqual(
            sorted(hashes),
            [
                "drivers/agent/src/source.txt",
                "drivers/contract/src/source.txt",
                "drivers/images/base/source.txt",
                "drivers/images/diagnostics/source.txt",
            ],
        )

    def test_unsupported_target_is_rejected_before_runtime_work(self):
        with self.assertRaisesRegex(TunnelBoardError, "unsupported desktop target"):
            build_driver_bundles(
                root=self.root,
                output_directory=self.output,
                release_version="1.0",
                host_target="windows-i686",
                runtime=self.runtime,
                commit="b" * 40,
            )

    def build(self, runtime=None, kinds=("openvpn",), config_digest=None, manifest_digest=None):
        for kind in kinds:
            if kind == kinds[0]:
                self.prepare_sources(kind)
            else:
                self.prepare_plugin(kind)
        commands = []
        built = []

        def runner(arguments):
            command = list(arguments)
            commands.append(command)
            if "save" in command:
                archive = Path(command[command.index("--output") + 1])
                references = [item for item in command if item.startswith("tunnelboard/")]
                manifest = [
                    {
                        "Config": "blobs/sha256/"
                        + (config_digest or (lambda index: f"{index + 1:x}" + "c" * 63))(index),
                        # Podman qualifies the name; Docker does not.
                        "RepoTags": [("localhost/" if index % 2 else "") + reference],
                        "Layers": [],
                    }
                    for index, reference in enumerate(references)
                ]
                documents = {"manifest.json": manifest}
                if "--multi-image-archive" in command:
                    documents.update({entry["Config"]: entry for entry in manifest})
                if manifest_digest is not None:
                    documents["index.json"] = {
                        "schemaVersion": 2,
                        "manifests": [
                            {
                                "digest": "sha256:" + manifest_digest(index),
                                "annotations": {
                                    "io.containerd.image.name": "docker.io/" + reference
                                },
                            }
                            for index, reference in enumerate(references)
                        ],
                    }
                with tarfile.open(archive, "w") as bundle:
                    for name, document in documents.items():
                        encoded = json.dumps(document).encode()
                        member = tarfile.TarInfo(name)
                        member.size = len(encoded)
                        bundle.addfile(member, io.BytesIO(encoded))
            return subprocess.CompletedProcess(command, 0, "", "")

        def build_local_image(driver, *_arguments, base=None, **_options):
            built.append((driver.kind, base))
            return f"sha256:{len(built):x}" + "a" * 63

        def identity(_runtime, _runner, reference):
            kind = reference.split("/", 1)[1].split(":", 1)[0]
            index = [item[0] for item in built].index(kind) + 1
            return f"sha256:{index:x}" + "a" * 63, "linux/arm64"

        drivers = tuple(DRIVERS_BY_KIND[kind] for kind in kinds)
        with patch("tunnelboard.driver_bundles.DRIVERS", drivers), patch(
            "tunnelboard.driver_bundles.build_base_image", return_value=BASE
        ) as base, patch(
            "tunnelboard.driver_bundles.build_local_image", side_effect=build_local_image
        ), patch(
            "tunnelboard.driver_bundles.runtime_image_identity", side_effect=identity
        ):
            manifest_path = build_driver_bundles(
                root=self.root,
                output_directory=self.output,
                release_version="1.0",
                host_target="macos-arm64",
                runtime=runtime or self.runtime,
                runner=runner,
                commit="b" * 40,
            )
        return manifest_path, commands, built, base

    def prepare_plugin(self, kind):
        for relative in (f"drivers/plugins/{kind}/src", f"drivers/images/{kind}"):
            directory = self.root / relative
            directory.mkdir(parents=True)
            (directory / "source.txt").write_text(relative, encoding="utf-8")

    def test_build_exports_without_registry_and_writes_a_verified_manifest(self):
        manifest_path, commands, _built, _base = self.build()

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        archive = self.output / manifest["archive"]["name"]
        with gzip.open(archive, "rb") as stream, tarfile.open(fileobj=stream) as bundle:
            self.assertEqual(bundle.getnames(), ["manifest.json"])
        flattened = [item for command in commands for item in command]
        self.assertIn("save", flattened)
        self.assertNotIn("pull", flattened)
        self.assertNotIn("push", flattened)
        self.assertEqual(manifest["schema_version"], 2)
        self.assertEqual(manifest["host_target"], "macos-arm64")
        self.assertEqual(manifest["base_image_id"], BASE_ID)
        self.assertEqual(manifest["images"][0]["image_platform"], "linux/arm64")
        self.assertNotIn("archive_name", manifest["images"][0])
        self.assertEqual(parse_catalogue(manifest)["openvpn"].archive_name, archive.name)
        # The diagnostics image is part of every release, in the same archive.
        self.assertEqual(
            [image["kind"] for image in manifest["images"]], ["openvpn", "diagnostics"]
        )

    def test_the_configuration_digest_is_recorded_beside_the_manifest_digest(self):
        manifest_path, _commands, _built, _base = self.build(kinds=("openvpn", "fortinet"))

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(
            [image.get("config_image_id") for image in manifest["images"]],
            [f"sha256:{index:x}" + "c" * 63 for index in (1, 2, 3)],
        )
        entries = parse_catalogue(manifest)
        self.assertEqual(
            entries["openvpn"].accepted_image_ids,
            ("sha256:1" + "a" * 63, "sha256:1" + "c" * 63),
        )

    def test_a_configuration_digest_equal_to_the_image_id_is_not_repeated(self):
        manifest_path, _commands, _built, _base = self.build(
            config_digest=lambda index: f"{index + 1:x}" + "a" * 63
        )

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(all("config_image_id" not in image for image in manifest["images"]))

    def test_a_classic_store_build_records_the_manifest_digest_from_the_archive(self):
        # The classic store reports the configuration digest as the image ID, while
        # a containerd-store engine reports the manifest digest after loading.
        manifest_path, _commands, _built, _base = self.build(
            config_digest=lambda index: f"{index + 1:x}" + "a" * 63,
            manifest_digest=lambda index: f"{index + 1:x}" + "d" * 63,
        )

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(
            [entry.accepted_image_ids for entry in parse_catalogue(manifest).values()],
            [
                (f"sha256:{index:x}" + "d" * 63, f"sha256:{index:x}" + "a" * 63)
                for index in (1, 2)
            ],
        )

    def test_an_invalid_archive_index_digest_is_refused(self):
        with self.assertRaisesRegex(TunnelBoardError, "index is invalid"):
            self.build(manifest_digest=lambda _index: "not-a-digest")

    def test_an_archive_that_does_not_name_every_image_is_refused(self):
        with patch(
            "tunnelboard.driver_bundles.archive_config_digests",
            side_effect=TunnelBoardError("saved image archive does not name tunnelboard/openvpn:1"),
        ), self.assertRaisesRegex(TunnelBoardError, "does not name"):
            self.build()
        self.assertEqual(list(self.output.iterdir()) if self.output.exists() else [], [])

    def test_the_archive_manifest_reader_matches_qualified_names(self):
        from tunnelboard.driver_bundles import archive_config_digests

        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "images.tar"
            encoded = json.dumps([
                {"Config": "d" * 64 + ".json", "RepoTags": ["localhost/tunnelboard/openvpn:1"]},
            ]).encode()
            with tarfile.open(archive, "w") as bundle:
                member = tarfile.TarInfo("manifest.json")
                member.size = len(encoded)
                bundle.addfile(member, io.BytesIO(encoded))
            self.assertEqual(
                archive_config_digests(archive, ["tunnelboard/openvpn:1"]),
                {"tunnelboard/openvpn:1": "sha256:" + "d" * 64},
            )
            with self.assertRaisesRegex(TunnelBoardError, "does not name"):
                archive_config_digests(archive, ["tunnelboard/fortinet:1"])
            archive.write_bytes(b"not a tar")
            with self.assertRaisesRegex(TunnelBoardError, "unreadable"):
                archive_config_digests(archive, ["tunnelboard/openvpn:1"])

    def test_every_image_shares_one_archive_written_by_one_save(self):
        kinds = ("openvpn", "fortinet", "pangolin", "azure")
        manifest_path, commands, built, base = self.build(kinds=kinds)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        saves = [command for command in commands if "save" in command]
        self.assertEqual(len(saves), 1)
        self.assertEqual(
            saves[0][-len(kinds) - 1:],
            [f"tunnelboard/{kind}:1" for kind in (*kinds, "diagnostics")],
        )
        # One base build for the whole release, handed to every image build.
        base.assert_called_once()
        self.assertEqual([item[1] for item in built], [BASE] * (len(kinds) + 1))
        self.assertEqual(
            sorted(path.name for path in self.output.iterdir()),
            sorted([manifest["archive"]["name"], "driver-images.manifest.json"]),
        )
        self.assertEqual(
            {entry.archive_sha256 for entry in parse_catalogue(manifest).values()},
            {manifest["archive"]["sha256"]},
        )

    def test_podman_writes_a_multi_image_docker_archive(self):
        podman = RuntimeAdapter("podman", "/opt/podman", "podman")
        _manifest, commands, _built, _base = self.build(
            runtime=podman, kinds=("openvpn", "fortinet")
        )

        save = next(command for command in commands if "save" in command)
        self.assertIn("--multi-image-archive", save)
        self.assertEqual(save[save.index("--format") + 1], "docker-archive")
        self.assertEqual(
            save[-3:],
            [
                "tunnelboard/openvpn:1",
                "tunnelboard/fortinet:1",
                "tunnelboard/diagnostics:1",
            ],
        )

    def test_a_podman_archive_is_rewritten_for_every_engine(self):
        references = ["tunnelboard/openvpn:1", "tunnelboard/fortinet:1"]
        source, target = self.root / "podman.tar", self.root / "portable.tar"
        files = {"base.tar": b"base layer", "a.json": b'{"os":"linux"}', "b.json": b"{}"}
        files["manifest.json"] = json.dumps(
            [
                {
                    "Config": config,
                    "RepoTags": [f"localhost/{reference}"],
                    "Layers": ["base.tar"],
                }
                for config, reference in zip(("a.json", "b.json"), references)
            ]
        ).encode()
        with tarfile.open(source, "w") as bundle:
            for name, content in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(content)
                bundle.addfile(member, io.BytesIO(content))

        write_portable_archive(source, target, references)

        with tarfile.open(target) as bundle:
            names = bundle.getnames()
            blobs = {name: bundle.extractfile(name).read() for name in names}
        self.assertEqual(len(names), len(set(names)))
        for name, content in blobs.items():
            if name.startswith("blobs/"):
                self.assertEqual(name, "blobs/sha256/" + hashlib.sha256(content).hexdigest())
        images = json.loads(blobs["manifest.json"])
        self.assertEqual([image["RepoTags"] for image in images], [[item] for item in references])
        self.assertEqual({blobs[image["Layers"][0]] for image in images}, {b"base layer"})
        configs = archive_config_digests(target, references)
        manifests = archive_manifest_digests(target, references)
        for reference, config in zip(references, ("a.json", "b.json")):
            digest = "sha256:" + hashlib.sha256(files[config]).hexdigest()
            self.assertEqual(configs[reference], digest)
            manifest = json.loads(blobs[manifests[reference].replace("sha256:", "blobs/sha256/")])
            self.assertEqual(manifest["config"]["digest"], digest)

    def test_a_podman_release_names_the_manifest_and_configuration_ids(self):
        podman = RuntimeAdapter("podman", "/opt/podman", "podman")
        with patch(
            "tunnelboard.driver_bundles.archive_config_digests",
            side_effect=lambda _archive, references: {
                reference: f"sha256:{index:x}" + "a" * 63
                for index, reference in enumerate(references, 1)
            },
        ):
            manifest_path, *_rest = self.build(runtime=podman)

        for entry in parse_catalogue(json.loads(manifest_path.read_text())).values():
            self.assertEqual(len(entry.accepted_image_ids), 2)

    def test_an_incomplete_podman_archive_is_refused(self):
        source = self.root / "podman.tar"
        encoded = json.dumps([{"Config": "a.json", "RepoTags": ["localhost/x:1"], "Layers": []}]).encode()
        with tarfile.open(source, "w") as bundle:
            member = tarfile.TarInfo("manifest.json")
            member.size = len(encoded)
            bundle.addfile(member, io.BytesIO(encoded))
        for reference in ("x:1", "tunnelboard/openvpn:1"):
            with self.subTest(reference=reference), self.assertRaisesRegex(
                TunnelBoardError, "archive is invalid"
            ):
                write_portable_archive(source, self.root / "out.tar", [reference])
