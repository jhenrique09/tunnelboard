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
from tunnelboard.images import ImageRecordStore
from tunnelboard.runtime import RuntimeAdapter


DIGEST = "sha256:" + "c" * 64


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
        self.runtime = RuntimeAdapter("docker", "/usr/bin/docker", "orbstack")
        self.store = ImageRecordStore(self.directory / "driver-images.json")
        self.commands: list[list[str]] = []
        self.write({"BASE_REF": "ubuntu:24.04", "OPENVPN3_VERSION": "3.1.0"})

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

    def test_a_successful_build_records_the_id_it_produced(self):
        # That recorded ID is what every later check compares against, so an image
        # wearing this tag that we did not build is never started.
        digest = build_local_image(
            self.driver,
            self.runtime,
            self.runner(),
            probe=lambda _reference: DIGEST,
            store=self.store,
        )
        self.assertEqual(digest, DIGEST)
        self.assertEqual(self.store.recorded("openvpn")[0], DIGEST)

    def test_the_image_is_built_and_never_pulled(self):
        build_local_image(
            self.driver, self.runtime, self.runner(), probe=lambda _r: DIGEST
        )
        command = self.commands[0]
        self.assertIn("build", command)
        self.assertNotIn("pull", command)
        self.assertIn(local_image_reference("openvpn"), command)

    def test_a_build_without_overrides_works_and_is_recorded(self):
        self.write({"BASE_REF": "", "OPENVPN3_VERSION": ""})
        build_local_image(
            self.driver, self.runtime, self.runner(), probe=lambda _r: DIGEST,
            store=self.store,
        )
        # No --build-arg at all: the Dockerfile defaults decide.
        self.assertNotIn("--build-arg", self.commands[0])
        self.assertEqual(self.store.recorded("openvpn")[0], DIGEST)

    def test_only_the_overrides_that_were_set_are_passed(self):
        self.write({"BASE_REF": "", "OPENVPN3_VERSION": "3.1.0"})
        build_local_image(
            self.driver, self.runtime, self.runner(), probe=lambda _r: DIGEST
        )
        command = self.commands[0]
        self.assertIn("OPENVPN3_VERSION=3.1.0", command)
        self.assertFalse([item for item in command if item.startswith("BASE_REF=")])

    def test_a_failed_build_records_nothing(self):
        with self.assertRaises(TunnelBoardError):
            build_local_image(
                self.driver, self.runtime, self.runner(returncode=1, stdout="boom")
            )
        self.assertIsNone(self.store.recorded("openvpn")[0])

    def test_a_build_that_leaves_no_image_records_nothing(self):
        with self.assertRaises(TunnelBoardError) as raised:
            build_local_image(
                self.driver, self.runtime, self.runner(), probe=lambda _r: None
            )
        self.assertIn("not present", str(raised.exception))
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


if __name__ == "__main__":
    unittest.main()
