# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The shared bounded command runner, file hasher and image record locator."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.hashing import file_sha256
from tunnelboard.images import record_store
from tunnelboard.core import run_process
from tunnelboard.diagnostics import run_binary
from tunnelboard.process import (
    NOT_STARTED_EXIT_CODE,
    TIMEOUT_EXIT_CODE,
    hidden_window_options,
    restore_library_path,
    run,
)
from tunnelboard.runtime import RUNTIME_LONG_TIMEOUT, RuntimeAdapter, runtime_command_timeout


class LibraryPathTestCase(unittest.TestCase):
    def test_started_programs_never_see_the_bundled_libraries(self):
        environment = {"LD_LIBRARY_PATH": "/bundle/_internal", "HOME": "/home/operator"}
        restore_library_path(environment, frozen=True)
        self.assertEqual(environment, {"HOME": "/home/operator"})

    def test_the_path_the_user_had_comes_back(self):
        environment = {"LD_LIBRARY_PATH": "/bundle", "LD_LIBRARY_PATH_ORIG": "/opt/lib"}
        restore_library_path(environment, frozen=True)
        self.assertEqual(environment, {"LD_LIBRARY_PATH": "/opt/lib"})

    def test_a_source_checkout_keeps_its_environment(self):
        environment = {"LD_LIBRARY_PATH": "/opt/lib"}
        restore_library_path(environment, frozen=False)
        self.assertEqual(environment, {"LD_LIBRARY_PATH": "/opt/lib"})


class RunTestCase(unittest.TestCase):
    def test_output_and_exit_code_are_captured_as_text(self):
        result = run(
            [sys.executable, "-c", "import sys; print('out'); sys.exit(3)"], timeout=30
        )
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout.strip(), "out")

    def test_stdin_is_delivered_without_entering_the_argument_list(self):
        result = run(
            [sys.executable, "-c", "import sys; print(sys.stdin.read()[::-1])"],
            timeout=30,
            stdin="secret",
        )
        self.assertEqual(result.stdout.strip(), "terces")
        self.assertNotIn("secret", " ".join(result.args))

    def test_a_command_that_does_not_finish_reads_as_a_timeout(self):
        with patch(
            "tunnelboard.process.subprocess.run",
            side_effect=subprocess.TimeoutExpired(["x"], 5),
        ):
            default = run(["x"], timeout=5)
            explained = run(["x"], timeout=5, timeout_message="the probe timed out")
        self.assertEqual(default.returncode, TIMEOUT_EXIT_CODE)
        self.assertIn("5 seconds", default.stderr)
        self.assertEqual(explained.stderr, "the probe timed out")

    def test_a_command_that_cannot_start_reads_as_not_started(self):
        result = run(["/nonexistent/tunnelboard-command"], timeout=5)
        self.assertEqual(result.returncode, NOT_STARTED_EXIT_CODE)
        self.assertTrue(result.stderr)

    def test_the_timeout_is_always_passed_to_the_process(self):
        with patch("tunnelboard.process.subprocess.run") as runner:
            run(["x"], timeout=7)
        self.assertEqual(runner.call_args.kwargs["timeout"], 7)
        self.assertNotIn("input", runner.call_args.kwargs)

    def test_long_runtime_operations_are_bounded_too(self):
        runtime = RuntimeAdapter("docker", "docker", "docker-engine")
        for arguments in (
            ["docker", "build", "."],
            ["docker", "load", "-i", "images.tar"],
            ["docker", "image", "save", "-o", "images.tar", "x"],
            ["docker", "run", "--rm", "x"],
            runtime.inspect_command("x"),
        ):
            with self.subTest(arguments=arguments):
                bound = runtime_command_timeout(arguments)
                self.assertIsNotNone(bound)
                self.assertLessEqual(bound, RUNTIME_LONG_TIMEOUT)


class HiddenWindowTestCase(unittest.TestCase):
    NO_WINDOW = {"creationflags": 0x08000000}

    def test_only_windows_needs_the_option(self):
        for system in ("Linux", "Darwin"):
            self.assertEqual(hidden_window_options(system=system, frozen=True), {})
        self.assertEqual(hidden_window_options(system="Windows"), self.NO_WINDOW)

    def test_a_terminal_command_from_a_checkout_keeps_its_console(self):
        self.assertEqual(
            hidden_window_options(captured=False, system="Windows", frozen=False), {}
        )
        self.assertEqual(
            hidden_window_options(captured=False, system="Windows", frozen=True),
            self.NO_WINDOW,
        )

    def test_every_command_runner_of_the_application_hides_its_window(self):
        with (
            patch("tunnelboard.process.platform.system", return_value="Windows"),
            patch("subprocess.run") as started,
        ):
            run(["podman", "ps"], timeout=5)
            run_process(["podman", "ps"], capture=True)
            for call in started.call_args_list:
                self.assertEqual(call.kwargs["creationflags"], 0x08000000)
            self.assertEqual(started.call_count, 2)
            run_process(["podman", "ps"])
            self.assertNotIn("creationflags", started.call_args.kwargs)
        with (
            patch("tunnelboard.process.platform.system", return_value="Windows"),
            patch("subprocess.Popen", side_effect=OSError("not started")) as opened,
        ):
            run_binary(["podman", "ps"], 5)
        self.assertEqual(opened.call_args.kwargs["creationflags"], 0x08000000)


class HashingTestCase(unittest.TestCase):
    def test_a_file_hash_matches_the_whole_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "payload.bin"
            content = b"x" * (3 * 1024 * 1024 + 7)
            path.write_bytes(content)
            self.assertEqual(file_sha256(path), hashlib.sha256(content).hexdigest())

    def test_an_unreadable_file_raises(self):
        with self.assertRaises(OSError):
            file_sha256(Path("/nonexistent/tunnelboard-file"))


class ImageRecordLocatorTestCase(unittest.TestCase):
    def test_the_record_store_is_the_one_application_paths_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, root / "resources", root)
            self.assertEqual(record_store(root).path, paths.image_records)
            self.assertEqual(paths.image_records, root / "data" / "driver-images.json")
            moved = replace(paths, data_root=root / "elsewhere")
            self.assertEqual(record_store(root / "elsewhere").path, moved.image_records)


if __name__ == "__main__":
    unittest.main()
