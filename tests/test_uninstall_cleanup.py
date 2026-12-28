# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from tunnelboard.app_paths import ApplicationPaths, RuntimeEnvironment
from tunnelboard.desktop import main
from tunnelboard.errors import TunnelBoardError
from tunnelboard.images import record_store
from tunnelboard.runtime import RuntimeAdapter
from tunnelboard.uninstall_cleanup import cleanup_managed_runtime, restore_user_path


TRUSTED_IMAGE = "sha256:" + "a" * 64


def write_config(root: Path) -> None:
    (root / "clients/alpha").mkdir(parents=True)
    (root / "clients/alpha/alpha.ovpn").write_text(
        "client\nremote 192.0.2.10 1194\n", encoding="utf-8"
    )
    (root / "clients.json").write_text(
        json.dumps(
            {
                "sing_box": {
                    "version": "1.14.10",
                    "tun_address": "172.19.0.1/30",
                    "tun_mtu": 1500,
                    "public_dns": "https://1.1.1.1/dns-query",
                    "clash_api": "127.0.0.1:9090",
                    "block_quic": True,
                },
                "container_runtime": "docker",
                "clients": [
                    {
                        "name": "alpha",
                        "index": 1,
                        "driver": "openvpn",
                        "config": "alpha.ovpn",
                        "routes": [],
                        "internal_dns": None,
                        "test_hosts": [],
                        "databases": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


class RestoreUserPathTestCase(unittest.TestCase):
    def test_windows_cleanup_finds_programs_installed_for_the_user_alone(self):
        environment = {"PATH": "C:\\Windows;C:\\Program Files\\Podman\\"}
        restore_user_path(
            environment,
            system="Windows",
            user_path=lambda: r"c:\program files\podman;C:\Users\operator\Compose;",
        )
        self.assertEqual(
            environment["PATH"],
            "C:\\Windows;C:\\Program Files\\Podman\\;C:\\Users\\operator\\Compose",
        )

    def test_other_systems_keep_their_path(self):
        environment = {"PATH": "/usr/bin:/bin"}
        restore_user_path(
            environment, system="Linux", user_path=lambda: self.fail("must not be read")
        )
        self.assertEqual(environment, {"PATH": "/usr/bin:/bin"})


class CleanupCommandTestCase(unittest.TestCase):
    def test_a_long_runtime_error_is_reported_instead_of_crashing(self):
        detail = "no compatible container runtime is ready; " * 20
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch(
                "tunnelboard.uninstall_cleanup.cleanup_managed_runtime",
                side_effect=TunnelBoardError(detail),
            ),
            redirect_stderr(io.StringIO()) as output,
        ):
            status = main(
                ["--uninstall-cleanup-runtime", "--config", f"{temporary}/clients.json"]
            )
        self.assertEqual(status, 1)
        self.assertIn(detail, output.getvalue())


class CleanupRunner:
    def __init__(
        self,
        *,
        container_image: str = TRUSTED_IMAGE,
        diagnostics: str = "",
        failing: tuple[tuple[str, ...], ...] = (),
        daemon_available: bool = True,
    ):
        self.calls = []
        self.container_image = container_image
        self.diagnostics = diagnostics
        self.failing = failing
        self.daemon_available = daemon_available

    def __call__(self, arguments):
        command = list(arguments)
        self.calls.append(command)
        if not self.daemon_available:
            return subprocess.CompletedProcess(command, 1, "", "daemon unavailable")
        for prefix in self.failing:
            if tuple(command[: len(prefix)]) == prefix:
                return subprocess.CompletedProcess(command, 1, "", "refused by runtime")
        if command[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(command, 0, TRUSTED_IMAGE + "\n", "")
        if command[1] == "ps":
            return subprocess.CompletedProcess(command, 0, self.diagnostics, "")
        if command[1] == "inspect":
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "state": {"Status": "running"},
                        "image": self.container_image,
                        "labels": {
                            "com.docker.compose.project": "tunnelboard-alpha"
                        },
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(command, 0, "", "")


class UninstallCleanupTestCase(unittest.TestCase):
    def test_cleanup_removes_only_proven_container_and_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("openvpn", TRUSTED_IMAGE)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner()

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(result.containers_removed, ("tunnelboard-alpha",))
            self.assertEqual(result.images_removed, ("tunnelboard/openvpn:1",))
            self.assertIn(
                ["docker", "rm", "--force", "tunnelboard-alpha"], runner.calls
            )
            self.assertIn(
                ["docker", "image", "rm", "tunnelboard/openvpn:1"], runner.calls
            )
            self.assertIsNone(record_store(root).entry("openvpn"))

    def test_cleanup_removes_labelled_diagnostics_containers_before_drivers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner(
                diagnostics="tunnelboard-diag-alpha-0123abcd\nunrelated\n"
            )

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(
                result.containers_removed,
                ("tunnelboard-diag-alpha-0123abcd", "tunnelboard-alpha"),
            )
            self.assertIn(
                ["docker", "rm", "--force", "tunnelboard-diag-alpha-0123abcd"],
                runner.calls,
            )
            self.assertFalse(
                any("unrelated" in command for command in runner.calls)
            )

    def test_cleanup_removes_the_recorded_shared_base_after_the_drivers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("base", "sha256:" + "f" * 64, layers="sha256:" + "f" * 64)
            record_store(root).record(
                "openvpn", TRUSTED_IMAGE, base_layers="sha256:" + "f" * 64
            )
            record_store(root).record(
                "diagnostics", "sha256:" + "d" * 64, base_layers="sha256:" + "f" * 64
            )
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner()

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(
                result.images_removed,
                (
                    "tunnelboard/openvpn:1",
                    "tunnelboard/diagnostics:1",
                    "tunnelboard/base:1",
                ),
            )
            self.assertIsNone(record_store(root).entry("base"))
            self.assertIsNone(record_store(root).entry("diagnostics"))

    def test_cleanup_removes_a_configured_container_with_a_replaced_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("openvpn", TRUSTED_IMAGE)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner(container_image="sha256:" + "b" * 64)

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(result.foreign_resources_preserved, ())
            self.assertIn(
                ["docker", "rm", "--force", "tunnelboard-alpha"], runner.calls
            )
            self.assertIn(
                ["docker", "image", "rm", "tunnelboard/openvpn:1"], runner.calls
            )

    def test_cleanup_takes_each_compose_project_down_with_its_volumes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner()

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            downs = [
                command
                for command in runner.calls
                if command[1] == "compose" and "down" in command
            ]
            self.assertEqual(len(downs), 1)
            self.assertIn("tunnelboard-alpha", downs[0])
            self.assertIn("--volumes", downs[0])
            self.assertIn("--remove-orphans", downs[0])
            self.assertEqual(result.projects_removed, ("tunnelboard-alpha",))
            self.assertEqual(result.failures, ())

    def test_cleanup_continues_past_a_failed_removal_and_reports_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            record_store(root).record("openvpn", TRUSTED_IMAGE)
            record_store(root).record("diagnostics", "sha256:" + "d" * 64)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner(
                failing=(("docker", "image", "rm", "tunnelboard/openvpn:1"),)
            )

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertEqual(result.images_removed, ("tunnelboard/diagnostics:1",))
            self.assertEqual(len(result.failures), 1)
            self.assertIn("tunnelboard/openvpn:1", result.failures[0])
            # A failed removal keeps the record, so a later run can retry it.
            self.assertIsNotNone(record_store(root).entry("openvpn"))
            self.assertEqual(result.to_dict()["failures"], list(result.failures))

    def test_cleanup_with_an_unreachable_runtime_reports_nothing_to_remove(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_config(root)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            runtime = RuntimeAdapter("docker", "docker", "docker-engine")
            runner = CleanupRunner(daemon_available=False)

            result = cleanup_managed_runtime(
                paths,
                runner=runner,
                runtime_resolver=lambda _preference: runtime,
            )

            self.assertFalse(any(command[1] == "compose" for command in runner.calls))
            self.assertEqual(result.failures, ())
            self.assertEqual(result.containers_removed, ())

    def test_cleanup_without_user_configuration_is_a_noop(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)

            result = cleanup_managed_runtime(
                paths,
                runtime_resolver=lambda _preference: self.fail("runtime was resolved"),
            )

            self.assertEqual(result.containers_removed, ())
            self.assertEqual(result.images_removed, ())


class UninstallCleanupCommandTestCase(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch

        # The command reaches the browsers of whoever runs it.
        self.forgotten = self.enterContext(
            patch("tunnelboard.unavailable_page_linux.forget_page_authorities")
        )

    def test_package_removal_on_linux_forgets_the_service_and_its_certificate(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch

        from tunnelboard import desktop
        from tunnelboard.uninstall_cleanup import UninstallCleanupResult

        for system, kept in (("Linux", False), ("Darwin", True)):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                write_config(root)
                marker = root / "data/runtime/routing-service/installation.json"
                marker.parent.mkdir(parents=True)
                marker.write_text("{}", encoding="utf-8")
                paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
                self.forgotten.reset_mock()
                with patch.object(
                    desktop.ApplicationPaths, "detect", return_value=paths
                ), patch(
                    "tunnelboard.uninstall_cleanup.cleanup_managed_runtime",
                    return_value=UninstallCleanupResult((), (), ()),
                ), patch.object(
                    desktop.platform, "system", return_value=system
                ), redirect_stdout(io.StringIO()):
                    status = desktop.main(["--uninstall-cleanup-runtime"])
                self.assertEqual(status, 0)
                self.assertEqual(marker.is_file(), kept)
                self.assertEqual(self.forgotten.called, not kept)

    def test_partial_cleanup_prints_the_report_and_exits_non_zero(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch

        from tunnelboard import desktop
        from tunnelboard.uninstall_cleanup import UninstallCleanupResult

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = ApplicationPaths(RuntimeEnvironment.CHECKOUT, root, root)
            partial = UninstallCleanupResult(
                ("tunnelboard-alpha",),
                (),
                (),
                ("tunnelboard-alpha",),
                ("could not remove image tunnelboard/openvpn:1: in use",),
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(
                desktop.ApplicationPaths, "detect", return_value=paths
            ), patch(
                "tunnelboard.uninstall_cleanup.cleanup_managed_runtime",
                return_value=partial,
            ), redirect_stdout(stdout), redirect_stderr(stderr):
                status = desktop.main(["--uninstall-cleanup-runtime"])

        self.assertEqual(status, 1)
        self.assertEqual(json.loads(stdout.getvalue())["projects_removed"], ["tunnelboard-alpha"])
        self.assertIn("tunnelboard/openvpn:1", stderr.getvalue())


    def test_a_packaged_cleanup_writes_its_outcome_to_the_daily_log(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch

        from tunnelboard import desktop
        from tunnelboard.uninstall_cleanup import UninstallCleanupResult

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = ApplicationPaths(RuntimeEnvironment.BUNDLED, root / "resources", root / "data")
            failed = UninstallCleanupResult(
                (), (), (), (), ("could not remove image tunnelboard/openvpn:1: in use",)
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(desktop.ApplicationPaths, "detect", return_value=paths), patch(
                "tunnelboard.uninstall_cleanup.cleanup_managed_runtime", return_value=failed
            ), redirect_stdout(stdout), redirect_stderr(stderr):
                # Without AppData nothing is created.
                self.assertEqual(desktop.main(["--uninstall-cleanup-runtime"]), 1)
                self.assertFalse(paths.data_root.exists())
                paths.data_root.mkdir(parents=True)
                self.assertEqual(desktop.main(["--uninstall-cleanup-runtime"]), 1)

            logged = "".join(
                path.read_text(encoding="utf-8") for path in paths.logs.iterdir()
            )
        self.assertIn("tunnelboard/openvpn:1", logged)
        self.assertIn('"images_removed"', logged)

if __name__ == "__main__":
    unittest.main()
