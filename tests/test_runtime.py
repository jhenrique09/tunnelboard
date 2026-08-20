import json
import subprocess
import unittest
from pathlib import Path

from vpnhub.errors import VpnHubError
from vpnhub.runtime import (
    RuntimeAdapter,
    RuntimeFailure,
    RuntimeProbeError,
    RuntimeUnavailableError,
    inspect_docker,
    inspect_podman,
    inspect_runtime_availability,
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
        with self.assertRaisesRegex(VpnHubError, "compose missing"):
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
        with self.assertRaisesRegex(VpnHubError, "no compose provider"):
            inspect_podman("podman", runner)

    def test_runtime_commands_use_selected_executable(self):
        adapter = RuntimeAdapter("podman", "/opt/bin/podman", "podman")
        compose = adapter.compose_command("vpnhub-acme", Path("compose.yaml"))
        self.assertEqual(compose[:4], ["/opt/bin/podman", "compose", "--project-name", "vpnhub-acme"])
        inspect = adapter.inspect_command("vpnhub-acme")
        self.assertEqual(inspect[:3], ["/opt/bin/podman", "inspect", "--format"])
        self.assertEqual(inspect[-1], "vpnhub-acme")
        self.assertEqual(
            adapter.stop_command("vpnhub-acme"),
            ["/opt/bin/podman", "stop", "vpnhub-acme"],
        )
        self.assertEqual(
            adapter.stop_many_command(("vpnhub-acme", "vpnhub-beta")),
            ["/opt/bin/podman", "stop", "vpnhub-acme", "vpnhub-beta"],
        )
        self.assertEqual(
            adapter.exec_command("vpnhub-acme", ["/bin/sh"], True),
            ["/opt/bin/podman", "exec", "-it", "vpnhub-acme", "/bin/sh"],
        )
        self.assertEqual(
            adapter.published_port_command("vpnhub-acme", 1080),
            ["/opt/bin/podman", "port", "vpnhub-acme", "1080/tcp"],
        )
        self.assertEqual(
            adapter.container_labels_command("vpnhub-acme"),
            [
                "/opt/bin/podman",
                "inspect",
                "--format",
                "{{json .Config.Labels}}",
                "vpnhub-acme",
            ],
        )

    def test_deep_probe_is_scoped_and_not_privileged(self):
        adapter = RuntimeAdapter("docker", "docker", "docker-engine")
        command = adapter.deep_probe_command("vpnhub-prereq-123")
        self.assertIn("--rm", command)
        self.assertIn("NET_ADMIN", command)
        self.assertIn("NET_RAW", command)
        self.assertIn("/dev/net/tun:/dev/net/tun", command)
        self.assertIn("ping -c 1 -W 1 127.0.0.1", command[-1])
        self.assertNotIn("--privileged", command)

    def test_a_driver_state_volume_can_be_removed_explicitly(self):
        adapter = RuntimeAdapter("docker", "docker", "docker-engine")
        self.assertEqual(
            adapter.volume_remove_command("vpnhub-pangolin-3-state"),
            ["docker", "volume", "rm", "vpnhub-pangolin-3-state"],
        )


if __name__ == "__main__":
    unittest.main()
