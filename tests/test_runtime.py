# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tunnelboard.errors import TunnelBoardError
from tunnelboard.runtime import (
    ComposeMissingError,
    RuntimeAdapter,
    RuntimeFailure,
    RuntimeProbeError,
    RuntimeUnavailableError,
    inspect_docker,
    inspect_podman,
    SYSTEM_PODMAN_URL,
    inspect_runtime_availability,
    resolve_runtime,
    rootful_switch,
    runtime_executable,
    select_system_podman,
    system_podman_ready,
)


class FakeRunner:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, arguments):
        key = tuple(arguments[1:])
        self.calls.append(tuple(arguments))
        return self.responses.get(
            key,
            subprocess.CompletedProcess(arguments, 1, stdout="", stderr="unexpected command"),
        )


def response(arguments, stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(arguments, returncode, stdout=stdout, stderr=stderr)


class RuntimeAdapterTestCase(unittest.TestCase):
    def test_macos_graphical_app_finds_the_orbstack_cli_outside_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            docker = home / ".orbstack/bin/docker"
            docker.parent.mkdir(parents=True)
            docker.write_text("#!/bin/sh\n", encoding="utf-8")
            docker.chmod(0o700)

            with patch("tunnelboard.runtime.shutil.which", return_value=None):
                discovered = runtime_executable(
                    "docker",
                    system="Darwin",
                    home=home,
                )

        self.assertEqual(discovered, str(docker.resolve()))

    def test_a_stopped_orbstack_daemon_is_a_calm_runtime_state(self):
        failure = RuntimeUnavailableError(
            (
                RuntimeFailure(
                    "docker",
                    "stopped",
                    "dial unix /example/orbstack/run/docker.sock: connect failed",
                    "orbstack",
                ),
                RuntimeFailure("podman", "missing", "command not found", "podman"),
            )
        )

        def unavailable(_preference):
            raise failure

        availability, runtime = inspect_runtime_availability("auto", unavailable)

        self.assertIsNone(runtime)
        self.assertEqual(availability.state, "stopped")
        self.assertEqual(availability.provider, "orbstack")
        self.assertEqual(availability.message, "OrbStack is installed but not running.")
        self.assertNotIn("docker.sock", availability.message)

    def test_docker_daemon_connection_failure_is_typed_as_stopped(self):
        runner = FakeRunner(
            {
                ("version", "--format", "{{json .}}"): response(
                    [], returncode=1, stderr="cannot connect to daemon"
                )
            }
        )

        with self.assertRaises(RuntimeProbeError) as raised:
            inspect_docker("docker", runner)

        self.assertEqual(raised.exception.state, "stopped")

    def test_docker_discovery_identifies_orbstack(self):
        runner = FakeRunner(
            {
                ("version", "--format", "{{json .}}"): response(
                    [],
                    json.dumps(
                        {
                            "Client": {"Version": "28.0.0"},
                            "Server": {"Version": "28.0.0"},
                        }
                    ),
                ),
                ("info", "--format", "{{json .}}"): response(
                    [], json.dumps({"Name": "orbstack", "OperatingSystem": "OrbStack"})
                ),
                ("compose", "version", "--short"): response([], "2.35.0\n"),
                ("context", "show"): response([], "orbstack\n"),
            }
        )
        adapter = inspect_docker("/usr/local/bin/docker", runner)
        self.assertEqual(adapter.kind, "docker")
        self.assertEqual(adapter.provider, "orbstack")
        self.assertEqual(adapter.client_version, "28.0.0")
        self.assertEqual(adapter.compose_version, "2.35.0")

    def test_docker_discovery_requires_compose(self):
        runner = FakeRunner(
            {
                ("version", "--format", "{{json .}}"): response(
                    [], json.dumps({"Client": {}, "Server": {}})
                ),
                ("info", "--format", "{{json .}}"): response([], "{}"),
                ("compose", "version", "--short"): response(
                    [], returncode=1, stderr="compose missing"
                ),
            }
        )
        with self.assertRaisesRegex(TunnelBoardError, "compose missing"):
            inspect_docker("docker", runner)

    def test_podman_discovery_requires_external_compose_provider(self):
        runner = FakeRunner(
            {
                ("info", "--format", "json"): response([], json.dumps({"host": {}})),
                ("version", "--format", "json"): response(
                    [], json.dumps({"Version": "5.6.2"})
                ),
                ("compose", "version"): response(
                    [], returncode=1, stderr="no compose provider"
                ),
            }
        )
        with self.assertRaisesRegex(TunnelBoardError, "no compose provider"):
            inspect_podman("podman", runner)

    def test_podman_with_docker_compose_requires_its_api_socket(self):
        def inspect(socket_path, compose="Docker Compose version 2.26.1-4\n", remote=False):
            runner = FakeRunner(
                {
                    ("info", "--format", "json"): response(
                        [],
                        json.dumps(
                            {
                                "host": {
                                    "serviceIsRemote": remote,
                                    # Podman 5.4 says so with or without the socket.
                                    "remoteSocket": {"path": socket_path, "exists": True},
                                }
                            }
                        ),
                    ),
                    ("version", "--format", "json"): response(
                        [], json.dumps({"Client": {"Version": "5.4.2"}})
                    ),
                    ("compose", "version"): response([], compose),
                }
            )
            with patch.dict(os.environ):
                os.environ.pop("DOCKER_HOST", None)
                os.environ.pop("CONTAINER_HOST", None)
                return inspect_podman("podman", runner)

        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "podman.sock")
            with self.assertRaises(RuntimeProbeError) as raised:
                inspect(path)
            self.assertEqual(raised.exception.state, "stopped")
            # podman-compose runs Podman itself, and a machine's socket is not local.
            self.assertEqual(inspect(path, "podman-compose version 1.6.0\n").kind, "podman")
            self.assertEqual(inspect(path, remote=True).kind, "podman")
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(path)
                self.assertEqual(inspect(path).kind, "podman")
                self.assertEqual(inspect(f"unix://{path}").kind, "podman")

        failure = RuntimeFailure(
            "podman", "stopped", "off", "podman", raised.exception.REMEDIATION
        )

        def unavailable(_preference):
            docker = RuntimeFailure("docker", "stopped", "no daemon", "docker")
            raise RuntimeUnavailableError((docker, failure))

        availability, _runtime = inspect_runtime_availability("auto", unavailable)
        document = availability.to_dict()
        self.assertEqual(document["remediation_code"], "prerequisite.runtime.podman_socket")
        self.assertIn("podman.socket", document["remediation_fallback"])

    def test_podman_reports_a_rootless_machine(self):
        for rootless in (True, False):
            info = {"host": {"serviceIsRemote": True, "security": {"rootless": rootless}}}
            runner = FakeRunner(
                {
                    ("info", "--format", "json"): response([], json.dumps(info)),
                    ("version", "--format", "json"): response(
                        [], json.dumps({"Version": "5.8.11"})
                    ),
                    ("compose", "version"): response([], "Docker Compose version v5\n"),
                }
            )
            adapter = inspect_podman("podman", runner)
            self.assertEqual((adapter.rootless, adapter.remote), (rootless, True))

    def test_a_docker_command_that_runs_podman_is_reported_as_podman(self):
        info = json.dumps(
            {"host": {"serviceIsRemote": False, "security": {"rootless": True}}}
        )
        version = json.dumps({"Client": {"Version": "6.2.1"}})
        runner = FakeRunner(
            {
                ("version", "--format", "{{json .}}"): response([], version),
                ("info", "--format", "{{json .}}"): response([], info),
                ("version", "--format", "json"): response([], version),
                ("info", "--format", "json"): response([], info),
                ("compose", "version"): response([], "podman-compose version 1.6.0\n"),
            }
        )

        adapter = inspect_docker("/usr/bin/docker", runner)

        self.assertEqual(adapter.kind, "podman")
        self.assertEqual(adapter.executable, "/usr/bin/docker")
        self.assertTrue(adapter.rootless)
        self.assertFalse(adapter.remote)

    def test_the_rootful_service_set_up_for_this_account_is_selected_on_linux(self):
        environment = {}
        self.assertFalse(select_system_podman(environment, system="Linux", ready=lambda: False))
        self.assertEqual(environment, {})
        self.assertFalse(select_system_podman(environment, system="Darwin", ready=lambda: True))
        self.assertEqual(environment, {})
        self.assertTrue(select_system_podman(environment, system="Linux", ready=lambda: True))
        self.assertEqual(
            environment,
            {"CONTAINER_HOST": SYSTEM_PODMAN_URL, "DOCKER_HOST": SYSTEM_PODMAN_URL},
        )
        # Choosing it again keeps it.
        self.assertTrue(select_system_podman(environment, system="Linux", ready=lambda: True))
        # Removed while the application was running: Podman is the operator's again.
        self.assertFalse(select_system_podman(environment, system="Linux", ready=lambda: False))
        self.assertEqual(environment, {})

    def test_the_socket_podman_docker_exports_at_login_is_not_an_operator_choice(self):
        environment = {
            "XDG_RUNTIME_DIR": "/run/user/1234",
            "DOCKER_HOST": "unix:///run/user/1234/podman/podman.sock",
        }
        rootless = RuntimeAdapter("podman", "podman", "podman", rootless=True)
        self.assertEqual(rootful_switch(rootless, "Linux", environment), "system")
        self.assertTrue(select_system_podman(environment, system="Linux", ready=lambda: True))
        # Compose follows DOCKER_HOST even when CONTAINER_HOST names another socket.
        self.assertEqual(environment["CONTAINER_HOST"], SYSTEM_PODMAN_URL)
        self.assertEqual(environment["DOCKER_HOST"], SYSTEM_PODMAN_URL)

    def test_an_engine_the_operator_selected_is_never_replaced(self):
        rootless = RuntimeAdapter("podman", "podman", "podman", rootless=True)
        for name in ("CONTAINER_HOST", "DOCKER_HOST", "CONTAINER_CONNECTION"):
            with self.subTest(name=name):
                environment = {name: "unix:///srv/engine/podman.sock"}
                self.assertIsNone(rootful_switch(rootless, "Linux", environment))
                chosen = dict(environment)
                self.assertFalse(
                    select_system_podman(environment, system="Linux", ready=lambda: True)
                )
                self.assertEqual(environment, chosen)

    def test_the_rootful_socket_must_be_a_socket_this_account_can_open(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "podman.sock"
            self.assertFalse(system_podman_ready(path))
            path.write_text("", encoding="utf-8")
            self.assertFalse(system_podman_ready(path))
            path.unlink()
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(path))
                self.assertTrue(system_podman_ready(path))

    def test_rootless_podman_can_be_switched_in_a_machine_or_on_a_linux_host(self):
        def podman(**options):
            return RuntimeAdapter("podman", "podman", "podman", **options)

        self.assertEqual(rootful_switch(podman(rootless=True, remote=True), "Windows"), "machine")
        self.assertEqual(rootful_switch(podman(rootless=True), "Linux", {}), "system")
        self.assertIsNone(rootful_switch(podman(rootless=True), "Darwin"))
        self.assertIsNone(rootful_switch(podman(), "Linux"))
        self.assertIsNone(
            rootful_switch(RuntimeAdapter("docker", "docker", "docker-engine"), "Linux")
        )
        with patch("tunnelboard.runtime.platform.system", return_value="Linux"):
            availability, _runtime = inspect_runtime_availability(
                "auto", lambda _preference: podman(rootless=True)
            )
        document = availability.to_dict()
        self.assertEqual(
            (document["rootless"], document["machine"], document["system_service"]),
            (True, False, True),
        )

    def _podman_without_compose(self, returncode, system):
        runner = FakeRunner(
            {
                ("info", "--format", "json"): response([], json.dumps({"host": {}})),
                ("version", "--format", "json"): response(
                    [], json.dumps({"Version": "5.8.10"})
                ),
                ("compose", "version"): response(
                    [], returncode=returncode, stderr="looking up compose provider failed"
                ),
            }
        )
        with (
            patch(
                "tunnelboard.runtime.runtime_executable",
                side_effect=lambda kind: "podman" if kind == "podman" else None,
            ),
            patch("tunnelboard.runtime.platform.system", return_value=system),
        ):
            availability, runtime = inspect_runtime_availability(
                "auto", lambda preference: resolve_runtime(preference, runner)
            )
        self.assertIsNone(runtime)
        self.assertEqual(availability.state, "incompatible")
        return availability.to_dict()

    def test_a_missing_compose_provider_is_named_with_its_remedy(self):
        linux = self._podman_without_compose(125, "Linux")
        self.assertEqual(
            linux["fallback"], "Podman is installed, but Docker Compose is not available."
        )
        self.assertEqual(linux["remediation_code"], "prerequisite.runtime.compose_missing")
        self.assertNotIn("winget", linux["remediation_fallback"])

        windows = self._podman_without_compose(125, "Windows")
        self.assertEqual(
            windows["remediation_code"], "prerequisite.runtime.compose_missing_windows"
        )
        self.assertIn(
            "winget install -e --id Docker.DockerCompose", windows["remediation_fallback"]
        )

    def test_a_compose_provider_that_times_out_is_not_reported_as_missing(self):
        document = self._podman_without_compose(124, "Windows")
        self.assertEqual(document["remediation_code"], "prerequisite.runtime.remediation")

    def test_docker_on_windows_is_not_offered_the_standalone_compose_package(self):
        def unavailable(_preference):
            raise RuntimeUnavailableError(
                (
                    RuntimeFailure(
                        "docker",
                        "incompatible",
                        "compose missing",
                        "docker",
                        ComposeMissingError.REMEDIATION,
                    ),
                )
            )

        with patch("tunnelboard.runtime.platform.system", return_value="Windows"):
            availability, _runtime = inspect_runtime_availability("auto", unavailable)
        self.assertEqual(
            availability.remediation_code, "prerequisite.runtime.compose_missing"
        )

    def test_runtime_commands_use_selected_executable(self):
        adapter = RuntimeAdapter("podman", "/opt/bin/podman", "podman")
        compose = adapter.compose_command("tunnelboard-acme", Path("compose.yaml"))
        self.assertEqual(compose[:4], ["/opt/bin/podman", "compose", "--project-name", "tunnelboard-acme"])
        inspect = adapter.inspect_command("tunnelboard-acme")
        self.assertEqual(inspect[:3], ["/opt/bin/podman", "inspect", "--format"])
        self.assertEqual(inspect[-1], "tunnelboard-acme")
        self.assertEqual(
            adapter.stop_command("tunnelboard-acme"),
            ["/opt/bin/podman", "stop", "tunnelboard-acme"],
        )
        self.assertEqual(
            adapter.stop_many_command(("tunnelboard-acme", "tunnelboard-beta")),
            ["/opt/bin/podman", "stop", "tunnelboard-acme", "tunnelboard-beta"],
        )
        self.assertEqual(
            adapter.exec_command("tunnelboard-acme", ["/bin/sh"], True),
            ["/opt/bin/podman", "exec", "-it", "tunnelboard-acme", "/bin/sh"],
        )
        self.assertEqual(
            adapter.published_port_command("tunnelboard-acme", 1080),
            ["/opt/bin/podman", "port", "tunnelboard-acme", "1080/tcp"],
        )
        self.assertEqual(
            adapter.container_labels_command("tunnelboard-acme"),
            [
                "/opt/bin/podman",
                "inspect",
                "--format",
                "{{json .Config.Labels}}",
                "tunnelboard-acme",
            ],
        )

    def test_a_driver_state_volume_can_be_removed_explicitly(self):
        adapter = RuntimeAdapter("docker", "docker", "docker-engine")
        self.assertEqual(
            adapter.volume_remove_command("tunnelboard-pangolin-3-state"),
            ["docker", "volume", "rm", "tunnelboard-pangolin-3-state"],
        )



class DiagnosticRunCommandTestCase(unittest.TestCase):
    """The diagnostics container shape is the same for Docker and Podman."""

    def render(self, kind, **options):
        adapter = RuntimeAdapter(kind, f"/usr/bin/{kind}", kind)
        options.setdefault("interactive", False)
        return adapter.diagnostic_run_command(
            network_container="tunnelboard-alpha",
            image="sha256:" + "d" * 64,
            name="tunnelboard-diag-alpha-0123abcd",
            label="alpha",
            command=["ping", "-c", "4", "198.51.100.7"],
            **options,
        )

    def test_both_runtimes_share_the_driver_network_with_only_net_raw(self):
        for kind in ("docker", "podman"):
            with self.subTest(runtime=kind):
                self.assertEqual(
                    self.render(kind),
                    [
                        f"/usr/bin/{kind}",
                        "run",
                        "--rm",
                        "--pull=never",
                        "--network",
                        "container:tunnelboard-alpha",
                        "--cap-drop",
                        "ALL",
                        "--cap-add",
                        "NET_RAW",
                        "--read-only",
                        "--security-opt",
                        "no-new-privileges",
                        "--tmpfs",
                        "/tmp",
                        "--label",
                        "app.tunnelboard.diagnostics=alpha",
                        "--name",
                        "tunnelboard-diag-alpha-0123abcd",
                        "sha256:" + "d" * 64,
                        "ping",
                        "-c",
                        "4",
                        "198.51.100.7",
                    ],
                )

    def test_an_interactive_run_allocates_a_terminal(self):
        command = self.render("podman", interactive=True)
        self.assertEqual(command[:4], ["/usr/bin/podman", "run", "--rm", "-it"])

    def test_the_resolver_is_mounted_read_only_and_alone(self):
        command = self.render("docker", resolver=Path("/data/generated/clients/alpha/resolv.conf"))
        self.assertEqual(
            command[command.index("--mount") + 1],
            "type=bind,source=/data/generated/clients/alpha/resolv.conf,"
            "target=/etc/resolv.conf,readonly",
        )
        self.assertEqual(command.count("--mount"), 1)
        self.assertNotIn("--volume", command)

    def test_a_resolver_path_that_would_change_the_mount_is_refused(self):
        with self.assertRaises(TunnelBoardError):
            self.render("docker", resolver=Path("/data/a,target=/etc/passwd/resolv.conf"))

    def test_an_empty_command_is_refused(self):
        adapter = RuntimeAdapter("docker", "docker", "docker")
        with self.assertRaises(TunnelBoardError):
            adapter.diagnostic_run_command(
                network_container="tunnelboard-alpha",
                image="sha256:" + "d" * 64,
                name="tunnelboard-diag-alpha-0123abcd",
                label="alpha",
                command=[],
            )

    def test_leftovers_are_listed_by_label_for_one_client_or_all(self):
        adapter = RuntimeAdapter("podman", "podman", "podman")
        self.assertEqual(
            adapter.diagnostic_list_command("alpha"),
            [
                "podman",
                "ps",
                "--all",
                "--filter",
                "label=app.tunnelboard.diagnostics=alpha",
                "--format",
                "{{.Names}}",
            ],
        )
        self.assertEqual(
            adapter.diagnostic_list_command()[4], "label=app.tunnelboard.diagnostics"
        )
        self.assertEqual(
            adapter.force_remove_many_command(["a", "b"]),
            ["podman", "rm", "--force", "a", "b"],
        )


class BatchInspectionTestCase(unittest.TestCase):
    """How each runtime reports a batch that mixes existing and missing names.

    Docker 29.8.2 was observed directly: it prints one line per container it found
    with the name prefixed by a slash, writes one "No such container" line per
    missing name on stderr, and exits 1. Podman's `inspect` prints the containers
    it found, writes the other missing names on stderr, and returns the first
    missing-name error, which the CLI turns into exit status 125; its names carry
    no slash. Both runtimes therefore return partial results, so neither needs the
    per-container fallback.
    """

    NAMES = ("tunnelboard-alpha", "tunnelboard-beta")

    @staticmethod
    def line(name):
        return json.dumps(
            {
                "name": name,
                "state": {"Status": "exited", "Running": False},
                "image": "sha256:" + "a" * 64,
                "labels": {"com.docker.compose.project": "tunnelboard-alpha"},
                "restart_count": 2,
            }
        )

    def test_both_runtimes_inspect_several_containers_by_type_in_one_call(self):
        for kind in ("docker", "podman"):
            with self.subTest(kind=kind):
                command = RuntimeAdapter(kind, kind, kind).inspect_many_command(self.NAMES)
                self.assertEqual(command[:4], [kind, "inspect", "--type", "container"])
                self.assertIn("{{json .Name}}", command[5])
                self.assertIn("{{json .RestartCount}}", command[5])
                self.assertEqual(command[6:], list(self.NAMES))

    def test_an_empty_batch_is_refused(self):
        with self.assertRaises(TunnelBoardError):
            RuntimeAdapter("docker", "docker", "docker").inspect_many_command([])

    def test_docker_reports_found_containers_and_missing_names_with_exit_one(self):
        from tunnelboard.containers import parse_batch_inspection

        result = response(
            [],
            self.line("/tunnelboard-alpha") + "\n",
            returncode=1,
            stderr="Error response from daemon: No such container: tunnelboard-beta\n",
        )

        batch = parse_batch_inspection(result, self.NAMES)

        self.assertFalse(batch.failed)
        self.assertEqual(set(batch.containers), {"tunnelboard-alpha"})
        self.assertEqual(batch.containers["tunnelboard-alpha"].restart_count, 2)

    def test_docker_reports_an_all_missing_batch_as_missing_not_failed(self):
        from tunnelboard.containers import parse_batch_inspection

        result = response(
            [],
            "\n",
            returncode=1,
            stderr=(
                "Error response from daemon: No such container: tunnelboard-alpha\n"
                "Error response from daemon: No such container: tunnelboard-beta\n"
            ),
        )

        batch = parse_batch_inspection(result, self.NAMES)

        self.assertFalse(batch.failed)
        self.assertEqual(batch.containers, {})

    def test_podman_reports_found_containers_and_missing_names_with_exit_125(self):
        from tunnelboard.containers import parse_batch_inspection

        for stderr in (
            "Error: no such container tunnelboard-beta\n",
            'Error: no such object: "tunnelboard-beta"\n',
        ):
            with self.subTest(stderr=stderr):
                result = response(
                    [], self.line("tunnelboard-alpha") + "\n", returncode=125, stderr=stderr
                )

                batch = parse_batch_inspection(result, self.NAMES)

                self.assertFalse(batch.failed)
                self.assertEqual(set(batch.containers), {"tunnelboard-alpha"})

    def test_a_runtime_failure_is_not_mistaken_for_missing_names(self):
        from tunnelboard.containers import parse_batch_inspection

        for stderr in (
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n",
            "",
        ):
            with self.subTest(stderr=stderr):
                batch = parse_batch_inspection(
                    response([], "", returncode=1, stderr=stderr), self.NAMES
                )
                self.assertTrue(batch.failed)
                self.assertEqual(batch.containers, {})



class RuntimeCommandTimeoutTestCase(unittest.TestCase):
    def test_every_status_and_lifecycle_command_is_bounded(self):
        from tunnelboard.runtime import (
            RUNTIME_QUERY_TIMEOUT,
            RUNTIME_STOP_TIMEOUT,
            runtime_command_timeout,
        )

        runtime = RuntimeAdapter("docker", "docker", "docker-engine")
        compose = runtime.compose_command("tunnelboard-alpha", Path("compose.yaml"))
        self.assertEqual(runtime_command_timeout(runtime.inspect_command("x")), RUNTIME_QUERY_TIMEOUT)
        self.assertEqual(runtime_command_timeout(runtime.inspect_many_command(("x",))), RUNTIME_QUERY_TIMEOUT)
        self.assertEqual(runtime_command_timeout(runtime.stop_command("x")), RUNTIME_STOP_TIMEOUT)
        self.assertEqual(runtime_command_timeout(compose + ["stop"]), RUNTIME_STOP_TIMEOUT)
        for arguments in (
            compose + runtime.compose_up_arguments(),
            compose + ["logs", "--tail", "5"],
            runtime.exec_command("x", ["tunnelboard-driver", "status"], False),
            runtime.image_inspect_command("tunnelboard/openvpn:1"),
            runtime.restart_count_command("x"),
        ):
            with self.subTest(arguments=arguments):
                self.assertIsNotNone(runtime_command_timeout(arguments))

    def test_the_image_inspection_uses_the_id_action_podman_supports(self):
        # Podman rewrites only the plain `{{.Id}}` action; `{{json .Id}}` fails.
        for runtime in (
            RuntimeAdapter("docker", "docker", "docker-engine"),
            RuntimeAdapter("podman", "podman", "podman"),
        ):
            with self.subTest(runtime=runtime.kind):
                template = runtime.image_inspect_command("tunnelboard/openvpn:1")[4]
                self.assertIn('"id":"{{.Id}}"', template)
                self.assertNotIn("{{json .Id}}", template)

    def test_a_runtime_probe_that_never_answers_reads_as_stopped(self):
        import subprocess
        from unittest.mock import patch

        from tunnelboard.runtime import default_runner

        with patch(
            "tunnelboard.runtime.subprocess.run",
            side_effect=subprocess.TimeoutExpired(["docker", "version"], 15),
        ):
            result = default_runner(["docker", "version"])
        self.assertEqual(result.returncode, 124)
        self.assertIn("did not answer", result.stderr)

if __name__ == "__main__":
    unittest.main()
