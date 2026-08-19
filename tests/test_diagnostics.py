import base64
import subprocess
import unittest
from types import SimpleNamespace

from vpnhub.diagnostics import ContainerDiagnosticService
from vpnhub.errors import VpnHubError
from vpnhub.runtime import RuntimeAdapter


class FakeContainers:
    def __init__(self):
        self.running = True
        self.runtime = RuntimeAdapter("docker", "docker", "test")

    def runtime_resolver(self, _preference):
        return self.runtime

    def is_running(self, _settings, _client):
        return self.running

    def identify(self, _settings, _client, _runtime):
        return SimpleNamespace(ours=True, reason=None)


class DiagnosticServiceTestCase(unittest.TestCase):
    def setUp(self):
        self.containers = FakeContainers()
        self.settings = SimpleNamespace(container_runtime="auto")
        self.client = SimpleNamespace(name="alpha")
        self.commands = []

    def service_with(self, result):
        def run(arguments, timeout):
            self.commands.append((list(arguments), timeout))
            return result

        return ContainerDiagnosticService(self.containers, binary_runner=run)

    def test_ping_uses_a_fixed_bounded_command(self):
        service = self.service_with(subprocess.CompletedProcess([], 0, b"reply\n", b""))
        result = service.run(self.settings, self.client, "ping", "10.0.0.1")
        self.assertEqual(result.output, "reply\n")
        self.assertEqual(
            self.commands[0][0],
            ["docker", "exec", "vpnhub-alpha", "ping", "-c", "4", "-W", "3", "10.0.0.1"],
        )

    def test_curl_truncates_text_and_can_hide_received_headers(self):
        stderr = (
            b"> GET / HTTP/1.1\n< HTTP/1.1 200 OK\n< Content-Type: text/plain\n"
            b"__VPNHUB_CURL_METADATA__200\ttext/plain"
        )
        service = self.service_with(
            subprocess.CompletedProcess([], 0, b"a" * 1200, stderr)
        )
        result = service.run(
            self.settings, self.client, "curl", "http://example.com/"
        )
        self.assertEqual(len(result.body or ""), 1000)
        self.assertTrue(result.body_truncated)
        self.assertNotIn("HTTP/1.1 200", result.output)
        self.assertEqual(result.status_code, 200)

    def test_curl_returns_non_text_bytes_for_explicit_download(self):
        service = self.service_with(
            subprocess.CompletedProcess(
                [], 0, b"\x00\x01", b"__VPNHUB_CURL_METADATA__200\tapplication/octet-stream"
            )
        )
        result = service.run(
            self.settings, self.client, "curl", "https://example.com/file.bin"
        )
        self.assertIsNone(result.body)
        self.assertEqual(base64.b64decode(result.download_base64 or ""), b"\x00\x01")
        self.assertEqual(result.download_name, "file.bin")

    def test_diagnostics_refuse_a_stopped_container(self):
        self.containers.running = False
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaisesRegex(VpnHubError, "only while the container is running"):
            service.run(self.settings, self.client, "ping", "10.0.0.1")

    def test_targets_cannot_become_additional_command_arguments(self):
        service = self.service_with(subprocess.CompletedProcess([], 0, b"", b""))
        with self.assertRaisesRegex(VpnHubError, "unsupported characters"):
            service.run(self.settings, self.client, "ping", "10.0.0.1 --help")


if __name__ == "__main__":
    unittest.main()
