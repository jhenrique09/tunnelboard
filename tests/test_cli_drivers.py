# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The driver-facing CLI commands."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from tunnelboard import drivers
from tunnelboard.core import build_parser, read_auth_response
from tunnelboard.drivers import DRIVERS_BY_KIND, build_local_image, local_image_reference
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import ImageRecordStore, layers_fingerprint
from tunnelboard.runtime import RuntimeAdapter


DIGEST = "sha256:" + "c" * 64
OTHER_DIGEST = "sha256:" + "d" * 64
BASE_DIGEST = "sha256:" + "b" * 64
BASE_LAYERS = ("sha256:" + "1" * 64, "sha256:" + "2" * 64)
DRIVER_LAYERS = ("sha256:" + "3" * 64,)


class ParserTest(unittest.TestCase):
    def parse(self, arguments: list[str]):
        return build_parser().parse_args(arguments)

    def test_drivers_defaults_to_listing(self):
        options = self.parse(["drivers"])
        self.assertEqual(options.command, "drivers")
        self.assertIsNone(options.driver_command)

    def test_a_build_names_its_kind(self):
        self.assertEqual(
            self.parse(["drivers", "build", "openvpn"]).kind, "openvpn"
        )

    def test_a_build_can_target_one_platform(self):
        options = self.parse(
            ["drivers", "build", "openvpn", "--platform", "linux/arm64"]
        )
        self.assertEqual(options.platform, "linux/arm64")

    def test_an_answer_is_addressed_by_client_and_challenge(self):
        options = self.parse(["auth", "submit", "customer-a", "a" * 22])
        self.assertEqual((options.client, options.challenge), ("customer-a", "a" * 22))

    def test_the_answer_itself_is_not_an_argument(self):
        # There is deliberately no --password flag: an argument list is readable
        # through /proc and lands in every diagnostic that records a command.
        help_text = build_parser().format_help()
        self.assertNotIn("--password", help_text)

    def test_a_sign_in_can_be_cancelled(self):
        options = self.parse(["auth", "cancel", "customer-a", "a" * 22])
        self.assertEqual(options.auth_command, "cancel")

    def test_the_host_provider_has_its_own_command(self):
        self.assertEqual(self.parse(["host-tun"]).command, "host-tun")

    def test_routing_service_commands_use_only_the_current_identity(self):
        self.assertEqual(
            self.parse(["install-routing-service"]).command,
            "install-routing-service",
        )
        self.assertEqual(
            self.parse(["uninstall-routing-service"]).command,
            "uninstall-routing-service",
        )
        with self.assertRaises(SystemExit):
            self.parse(["uninstall-service"])


class AuthResponseInputTest(unittest.TestCase):
    def read(self, raw: str) -> dict[str, str]:
        original, sys.stdin = sys.stdin, io.StringIO(raw)
        try:
            return read_auth_response()
        finally:
            sys.stdin = original

    def test_a_json_object_is_accepted(self):
        self.assertEqual(self.read('{"otp": "123456"}'), {"otp": "123456"})

    def test_an_empty_response_explains_what_to_pipe(self):
        with self.assertRaises(TunnelBoardError) as raised:
            self.read("  ")
        self.assertIn("stdin", str(raised.exception))

    def test_a_non_object_response_is_refused(self):
        for raw in ("[]", '"password"', "{}"):
            with self.subTest(raw=raw), self.assertRaises(TunnelBoardError):
                self.read(raw)

    def test_non_string_values_are_refused(self):
        with self.assertRaises(TunnelBoardError):
            self.read('{"otp": 123456}')


class LocalBuildTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        original = drivers.IMAGES_ROOT
        drivers.IMAGES_ROOT = self.directory
        self.addCleanup(setattr, drivers, "IMAGES_ROOT", original)
        self.driver = DRIVERS_BY_KIND["openvpn"]
        self.lock = self.directory / "openvpn" / "digests.lock"
        self.lock.parent.mkdir(parents=True)
        base_lock = self.directory / "base" / "digests.lock"
        base_lock.parent.mkdir(parents=True)
        base_lock.write_text(
            json.dumps({"kind": "base", "build_args": {"BASE_REF": ""}}),
            encoding="utf-8",
        )
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        self.store = ImageRecordStore(self.directory / "driver-images.json")
        self.commands: list[list[str]] = []
        self.write({"OPENVPN_VERSION": "2.6.19"})

    def write(self, build_args: dict) -> None:
        self.lock.write_text(
            json.dumps(
                {
                    "kind": "openvpn",
                    "build_args": build_args,
                    "local_build": {"image_digest": None, "built_at": None},
                }
            ),
            encoding="utf-8",
        )

    def runner(self, returncode: int = 0, stdout: str = ""):
        def run(arguments):
            self.commands.append(list(arguments))
            return subprocess.CompletedProcess(arguments, returncode, stdout, "")

        return run

    def images(self, **present):
        """A runtime with a base and a driver, each with its own layers."""
        identities = {
            local_image_reference("base"): BASE_DIGEST,
            local_image_reference("openvpn"): DIGEST,
        }
        identities.update(present)
        layers = {
            local_image_reference("base"): BASE_LAYERS,
            local_image_reference("openvpn"): BASE_LAYERS + DRIVER_LAYERS,
        }
        return (lambda reference: identities.get(reference)), (
            lambda reference: layers.get(reference)
        )

    def build(self, runner=None, **options):
        probe, layers = self.images()
        options.setdefault("probe", probe)
        options.setdefault("layers", layers)
        return build_local_image(
            self.driver, self.runtime, runner or self.runner(), **options
        )

    def builds(self) -> list[list[str]]:
        return [command for command in self.commands if "build" in command]

    def test_a_successful_build_records_the_id_it_produced(self):
        # That recorded ID is what every later check compares against, so an image
        # wearing this tag that we did not build is never started.
        digest = self.build(store=self.store)
        self.assertEqual(digest, DIGEST)
        self.assertEqual(self.store.recorded("openvpn")[0], DIGEST)
        self.assertEqual(self.store.recorded("base")[0], BASE_DIGEST)
        self.assertEqual(
            self.store.entry("openvpn")["base_layers"], layers_fingerprint(BASE_LAYERS)
        )
        self.assertEqual(self.store.entry("base")["layers"], layers_fingerprint(BASE_LAYERS))

    def test_an_unchanged_base_with_a_new_image_id_keeps_its_drivers_trusted(self):
        # Build attestations give every rebuild a new image ID even on a full cache
        # hit. The layers are what identify the base, so nothing goes stale.
        from tunnelboard.drivers import build_base_image
        from tunnelboard.images import verify

        self.build(store=self.store)
        probe, layers = self.images(**{local_image_reference("base"): OTHER_DIGEST})
        build_base_image(
            self.runtime, self.runner(), probe=probe, layers=layers, store=self.store
        )
        self.assertEqual(self.store.recorded("base")[0], OTHER_DIGEST)
        self.assertTrue(verify("openvpn", "ref", self.store).trusted)

    def test_a_base_with_different_layers_makes_its_drivers_stale(self):
        from tunnelboard.drivers import build_base_image
        from tunnelboard.images import verify

        self.build(store=self.store)
        changed = {local_image_reference("base"): BASE_LAYERS[:1] + DRIVER_LAYERS}
        probe, _layers = self.images()
        build_base_image(
            self.runtime,
            self.runner(),
            probe=probe,
            layers=lambda reference: changed.get(reference),
            store=self.store,
        )
        trust = verify("openvpn", "ref", self.store)
        self.assertFalse(trust.trusted)
        self.assertTrue(trust.stale_base)

    def test_the_base_is_built_before_the_driver_and_named_by_it(self):
        self.build()
        base_build, driver_build = self.builds()
        self.assertIn(local_image_reference("base"), base_build)
        self.assertIn(local_image_reference("openvpn"), driver_build)
        self.assertIn(
            f"TUNNELBOARD_BASE={local_image_reference('base')}", driver_build
        )

    def test_the_image_is_built_and_never_pulled(self):
        self.build()
        for command in self.builds():
            self.assertNotIn("pull", command)
        self.assertIn(local_image_reference("openvpn"), self.builds()[-1])

    def test_a_build_without_overrides_works_and_is_recorded(self):
        self.write({"OPENVPN_VERSION": ""})
        self.build(store=self.store)
        # Only the base reference the host verified is passed; the Dockerfile
        # defaults decide everything else.
        driver_build = self.builds()[-1]
        arguments = [
            driver_build[index + 1]
            for index, item in enumerate(driver_build)
            if item == "--build-arg"
        ]
        self.assertEqual(arguments, [f"TUNNELBOARD_BASE={local_image_reference('base')}"])
        self.assertEqual(self.store.recorded("openvpn")[0], DIGEST)

    def test_only_the_overrides_that_were_set_are_passed(self):
        self.write({"OPENVPN_VERSION": "2.6.19", "UNUSED_VERSION": ""})
        self.build()
        command = self.builds()[-1]
        self.assertIn("OPENVPN_VERSION=2.6.19", command)
        self.assertFalse([item for item in command if item.startswith("UNUSED_VERSION=")])

    def test_a_failed_build_records_nothing(self):
        with self.assertRaises(TunnelBoardError):
            self.build(self.runner(returncode=1, stdout="boom"), store=self.store)
        self.assertIsNone(self.store.recorded("openvpn")[0])

    def test_a_build_that_leaves_no_image_records_nothing(self):
        probe, _layers = self.images(**{local_image_reference("openvpn"): None})
        with self.assertRaises(TunnelBoardError) as raised:
            self.build(probe=probe, store=self.store)
        self.assertIn("not present", str(raised.exception))
        self.assertIsNone(self.store.recorded("openvpn")[0])

    def test_a_missing_base_is_refused_before_the_driver_build(self):
        # A runtime resolves a FROM reference it does not hold from a registry, so
        # the driver build must never start while the verified base is absent.
        base = drivers.BaseImage(local_image_reference("base"), BASE_DIGEST, BASE_LAYERS)
        probe, layers = self.images(**{local_image_reference("base"): None})
        with self.assertRaisesRegex(TunnelBoardError, "missing or is not the one"):
            self.build(probe=probe, layers=layers, base=base, store=self.store)
        self.assertEqual(self.builds(), [])
        self.assertIsNone(self.store.recorded("openvpn")[0])

    def test_a_base_that_vanishes_after_its_build_is_refused(self):
        probe, layers = self.images()
        seen = []

        def vanishing(reference):
            # Present when the base build is verified, gone when the driver
            # build is about to start.
            if reference == local_image_reference("base"):
                seen.append(reference)
                return BASE_DIGEST if len(seen) == 1 else None
            return probe(reference)

        with self.assertRaisesRegex(TunnelBoardError, "refusing to build a driver"):
            self.build(probe=vanishing, layers=layers, store=self.store)
        self.assertEqual(len(self.builds()), 1)
        self.assertIsNone(self.store.recorded("openvpn")[0])

    def test_a_replaced_base_is_refused_before_the_driver_build(self):
        base = drivers.BaseImage(local_image_reference("base"), BASE_DIGEST, BASE_LAYERS)
        probe, layers = self.images(**{local_image_reference("base"): OTHER_DIGEST})
        with self.assertRaises(TunnelBoardError):
            self.build(probe=probe, layers=layers, base=base)
        self.assertEqual(self.builds(), [])

    def test_a_driver_not_built_on_the_verified_base_is_not_recorded(self):
        probe, _layers = self.images()
        foreign = {
            local_image_reference("base"): BASE_LAYERS,
            local_image_reference("openvpn"): ("sha256:" + "9" * 64,) + DRIVER_LAYERS,
        }
        with self.assertRaisesRegex(TunnelBoardError, "not built on the verified base"):
            self.build(probe=probe, layers=foreign.get, store=self.store)
        self.assertIsNone(self.store.recorded("openvpn")[0])

    def test_a_driver_without_a_local_image_has_nothing_to_build(self):
        published = replace(self.driver, image_directory=None)
        with self.assertRaises(TunnelBoardError):
            build_local_image(published, self.runtime, self.runner())


class ListingTest(unittest.TestCase):
    def test_cli_status_values_are_localized_without_changing_protocol_values(self):
        from tunnelboard.core import _cli_auth_method, _cli_container_state, _cli_value

        with patch("tunnelboard.core.system_locale", return_value="pt-BR"):
            self.assertEqual(_cli_value("not_created"), "não criado")
            self.assertEqual(
                _cli_container_state("running, health=failed"),
                "em execução, saúde=com falha",
            )
            self.assertEqual(_cli_auth_method("password"), "senha")

    def test_host_tun_codes_exist_in_the_catalogue(self):
        from types import SimpleNamespace

        from tunnelboard.host_tun import UnsupportedProvider, host_tun_provider

        catalogue = json.loads(
            (Path(__file__).resolve().parent.parent / "tunnelboard/localization/catalogues/en.json").read_text(
                encoding="utf-8"
            )
        )
        documents = [UnsupportedProvider("Plan9").inspect().to_dict()]
        settings = SimpleNamespace(
            source=Path("/nonexistent/clients.json"), install_path=Path("/nonexistent/config.json")
        )
        for system in ("Darwin", "Linux", "Windows"):
            provider = host_tun_provider(settings, system=system, runner=lambda *_a, **_k: None)
            provider._manager = SimpleNamespace(
                inspect=lambda: (_ for _ in ()).throw(TunnelBoardError("not installed"))
            )
            documents.append(provider.inspect().to_dict())
        for document in documents:
            for key in ("label_code", "message_code", "remediation_code"):
                if document[key] is not None:
                    self.assertIn(document[key], catalogue, (document["kind"], key))

    def test_the_manifest_hashes_the_bytes_settings_were_parsed_from(self):
        from tunnelboard.core import generate, load_settings

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = directory / "clients.json"
        config.write_text(
            json.dumps(
                {
                    "sing_box": {
                        "tun_address": "172.19.0.1/30",
                        "public_dns": "https://1.1.1.1/dns-query",
                        "clash_api": "127.0.0.1:9090",
                    },
                    "clients": [],
                }
            ),
            encoding="utf-8",
        )
        settings = load_settings(config)
        original = settings.source_sha256
        config.write_text(config.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        generate(settings, skip_host_checks=True)
        manifest = json.loads((directory / "generated/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["source_sha256"], original)

    def test_container_state_reads_the_runtime_inspect_output(self):
        from types import SimpleNamespace

        from tunnelboard.core import container_state

        runtime = RuntimeAdapter("docker", "/usr/bin/docker", "docker")
        client = SimpleNamespace(name="customer-a")
        outputs = {
            "running, health=healthy": {
                "state": {"Status": "running", "Health": {"Status": "healthy"}},
                "image": "sha256:" + "a" * 64,
                "labels": {},
            },
            "exited": {"state": {"Status": "exited"}, "image": None, "labels": None},
            "unknown": {"state": None, "image": None, "labels": None},
        }
        for expected, document in outputs.items():
            with self.subTest(expected=expected), patch(
                "tunnelboard.core.run_process",
                return_value=subprocess.CompletedProcess([], 0, json.dumps(document), ""),
            ) as run:
                self.assertEqual(container_state(client, runtime), expected)
                self.assertEqual(run.call_args.args[0], runtime.inspect_command("tunnelboard-customer-a"))

    def test_every_driver_is_listed_with_its_image_state(self):
        from tunnelboard.core import command_drivers

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

        class Stub:
            container_runtime = "does-not-exist"
            source = directory / "clients.json"

        buffer = io.StringIO()
        with patch("tunnelboard.core.system_locale", return_value="en"), redirect_stdout(buffer):
            command_drivers(Stub())
        output = buffer.getvalue()
        for kind in DRIVERS_BY_KIND:
            with self.subTest(kind=kind):
                self.assertIn(kind, output)
        # A driver whose image is missing says so, and says it will be built.
        self.assertIn("is not prepared on this machine", output)
        self.assertIn("built automatically", output)

    def test_driver_image_reason_uses_the_selected_locale(self):
        from tunnelboard.core import command_drivers

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

        class Stub:
            container_runtime = "does-not-exist"
            source = directory / "clients.json"

        buffer = io.StringIO()
        with patch(
            "tunnelboard.core.system_locale", return_value="pt-BR"
        ), redirect_stdout(buffer):
            command_drivers(Stub())
        output = buffer.getvalue()
        self.assertIn("ainda não está preparada nesta máquina", output)
        self.assertNotIn("has not been built", output)


class EnsureImagesTest(unittest.TestCase):
    """A start in a checkout builds the diagnostics image with the driver image."""

    def ensure(
        self,
        trusted: dict[str, list[bool]],
        *,
        failing: str | None = None,
        base_error: Exception | None = None,
    ):
        from types import SimpleNamespace

        from tunnelboard.build import ensure_image
        from tunnelboard.drivers import BaseImage
        from tunnelboard.images import ImageTrust

        base = BaseImage(local_image_reference("base"), BASE_DIGEST, BASE_LAYERS)
        built: list[tuple[str, object]] = []
        answers = {kind: list(values) for kind, values in trusted.items()}

        def trust(_settings, image, _runner=None, **_options):
            values = answers[image.kind]
            value = values.pop(0) if len(values) > 1 else values[0]
            return ImageTrust(image.kind, "trusted" if value else "unbuilt", "ref")

        def build(image, *_arguments, base=None, **_options):
            built.append((image.kind, base))
            if image.kind == failing:
                raise TunnelBoardError(f"the {image.kind} build failed")
            return DIGEST

        progress: list[tuple] = []

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        settings = SimpleNamespace(source=directory / "clients.json")
        with patch("tunnelboard.build.image_trust", side_effect=trust), patch(
            "tunnelboard.build.settings_runtime",
            return_value=RuntimeAdapter("docker", "/usr/bin/docker", "orbstack"),
        ), patch(
            "tunnelboard.build.build_base_image", return_value=base, side_effect=base_error
        ) as base_build, patch(
            "tunnelboard.build.build_local_image", side_effect=build
        ):
            result = ensure_image(
                settings,
                SimpleNamespace(driver="openvpn"),
                lambda *arguments: progress.append(arguments),
                runner=lambda arguments: None,
            )
        self.progress = progress
        return result, built, base_build, base

    def test_a_missing_diagnostics_image_is_built_on_the_same_base(self):
        result, built, base_build, base = self.ensure(
            {"openvpn": [True], "diagnostics": [False, False, True]}
        )
        self.assertTrue(result.trusted)
        base_build.assert_called_once()
        self.assertEqual(built, [("diagnostics", base)])

    def test_both_images_are_built_on_one_base_when_both_are_missing(self):
        _result, built, base_build, base = self.ensure(
            {"openvpn": [False, False, True], "diagnostics": [False, False, True]}
        )
        base_build.assert_called_once()
        self.assertEqual(built, [("openvpn", base), ("diagnostics", base)])

    def test_an_image_check_resolves_the_runtime_once_and_bounds_inspections(self):
        from types import SimpleNamespace

        from tunnelboard.build import ensure_image
        from tunnelboard.images import ImageTrust
        from tunnelboard.runtime import RUNTIME_QUERY_TIMEOUT

        runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        seen = []

        def trust(_settings, image, runner=None, **options):
            seen.append((image.kind, options.get("runtime")))
            return ImageTrust(image.kind, "trusted", "ref")

        timeouts = []

        def run(arguments, **options):
            timeouts.append(options.get("timeout"))
            return subprocess.CompletedProcess(arguments, 0, "", "")

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        settings = SimpleNamespace(source=directory / "clients.json")
        with patch("tunnelboard.build.image_trust", side_effect=trust), patch(
            "tunnelboard.build.settings_runtime", return_value=runtime
        ) as resolve:
            ensure_image(settings, SimpleNamespace(driver="openvpn"))
        resolve.assert_called_once()
        self.assertEqual(seen, [("openvpn", runtime), ("diagnostics", runtime)])

        from tunnelboard.build import inspect_runner

        with patch("tunnelboard.build.subprocess.run", side_effect=run):
            inspect_runner()(["docker", "image", "inspect", "ref"])
        self.assertEqual(timeouts, [RUNTIME_QUERY_TIMEOUT])

    def test_nothing_is_built_when_both_images_are_trusted(self):
        _result, built, base_build, _base = self.ensure(
            {"openvpn": [True], "diagnostics": [True]}
        )
        base_build.assert_not_called()
        self.assertEqual(built, [])

    def test_a_diagnostics_image_that_stays_unverified_does_not_block_the_start(self):
        result, _built, _base_build, _base = self.ensure(
            {"openvpn": [True], "diagnostics": [False]}
        )
        self.assertTrue(result.trusted)
        self.assertIn(
            ("diagnostics_unavailable", "operation.image.diagnostics_unavailable", {}),
            self.progress,
        )

    def test_a_failed_diagnostics_build_is_reported_and_the_driver_still_starts(self):
        result, built, _base_build, base = self.ensure(
            {"openvpn": [False, False, True], "diagnostics": [False]},
            failing="diagnostics",
        )
        self.assertTrue(result.trusted)
        self.assertEqual(built, [("openvpn", base), ("diagnostics", base)])
        self.assertEqual(self.progress[-1][0], "diagnostics_unavailable")

    def test_a_failed_base_build_does_not_block_a_trusted_driver(self):
        result, built, _base_build, _base = self.ensure(
            {"openvpn": [True], "diagnostics": [False]},
            base_error=TunnelBoardError("the base build failed: network unreachable"),
        )
        self.assertTrue(result.trusted)
        self.assertEqual(built, [])
        self.assertEqual(self.progress[-1][0], "diagnostics_unavailable")

        with self.assertRaisesRegex(TunnelBoardError, "base build failed"):
            self.ensure(
                {"openvpn": [False], "diagnostics": [False]},
                base_error=TunnelBoardError("the base build failed"),
            )

    def test_a_failed_driver_build_still_fails_the_start(self):
        with self.assertRaisesRegex(TunnelBoardError, "openvpn build failed"):
            self.ensure(
                {"openvpn": [False], "diagnostics": [True]}, failing="openvpn"
            )

    def test_a_packaged_release_still_fails_closed_on_the_diagnostics_image(self):
        # Both images come from one archive, so an unverified diagnostics image makes
        # the whole archive suspect: the bundled path keeps refusing the start.
        from types import SimpleNamespace

        from tunnelboard.build import ensure_image
        from tunnelboard.images import ImageTrust

        def trust(_settings, image, _runner=None, **_options):
            if image.kind == "diagnostics":
                return ImageTrust(image.kind, "unbuilt", "ref")
            return ImageTrust(
                image.kind, "trusted", "ref", origin="bundled_release"
            )

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        paths = SimpleNamespace(bundled=True, data_root=directory)
        with patch("tunnelboard.build.image_trust", side_effect=trust), patch(
            "tunnelboard.build.settings_runtime",
            return_value=RuntimeAdapter("docker", "/usr/bin/docker", "orbstack"),
        ), patch("tunnelboard.embedded_images.import_embedded_image"), patch(
            "tunnelboard.build.build_local_image"
        ) as build:
            with self.assertRaisesRegex(
                TunnelBoardError, "bundled diagnostics image was imported"
            ):
                ensure_image(
                    SimpleNamespace(source=directory / "clients.json"),
                    SimpleNamespace(driver="openvpn"),
                    runner=lambda arguments: None,
                    paths=paths,
                )
        build.assert_not_called()

    def test_a_bundled_import_records_where_verification_reads(self):
        # A packaged application started with --config outside AppData.
        from types import SimpleNamespace

        from tunnelboard.build import ensure_image
        from tunnelboard.images import ImageTrust

        stores = []

        def trust(_settings, image, _runner=None, **_options):
            return ImageTrust(image.kind, "trusted" if stores else "unbuilt", "ref", origin="bundled_release")

        appdata = Path(self.enterContext(tempfile.TemporaryDirectory()))
        elsewhere = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch("tunnelboard.build.image_trust", side_effect=trust), patch(
            "tunnelboard.build.settings_runtime",
            return_value=RuntimeAdapter("docker", "/usr/bin/docker", "orbstack"),
        ), patch(
            "tunnelboard.embedded_images.import_embedded_image",
            side_effect=lambda *arguments: stores.append(arguments[-1].path),
        ):
            ensure_image(
                SimpleNamespace(source=elsewhere / "clients.json"),
                SimpleNamespace(driver="openvpn"),
                runner=lambda arguments: None,
                paths=SimpleNamespace(bundled=True, data_root=appdata),
            )
        self.assertEqual(stores[0].parent.parent.resolve(), elsewhere.resolve())

    def test_a_trusted_diagnostics_image_reports_nothing(self):
        self.ensure({"openvpn": [False, False, True], "diagnostics": [True]})
        self.assertNotIn(
            "diagnostics_unavailable", [entry[0] for entry in self.progress]
        )



class ImageRecordConcurrencyTestCase(unittest.TestCase):
    def test_concurrent_records_are_all_kept(self):
        import threading

        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = ImageRecordStore(directory / "driver-images.json")
        kinds = [f"kind{index}" for index in range(16)]
        errors = []

        def record(kind):
            try:
                for _ in range(5):
                    ImageRecordStore(store.path).record(kind, "sha256:" + "a" * 64)
            except Exception as error:  # pragma: no cover - reported below
                errors.append(error)

        threads = [threading.Thread(target=record, args=(kind,)) for kind in kinds]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(store._read()), sorted(kinds))
        self.assertEqual(
            [entry.name for entry in directory.iterdir() if entry.name.startswith(".driver-images.json.") and not entry.name.endswith(".lock")],
            [],
        )

if __name__ == "__main__":
    unittest.main()
