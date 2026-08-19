"""Container runtime discovery and command construction."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from .errors import VpnHubError


RunResult = subprocess.CompletedProcess[str]
Runner = Callable[[Sequence[str]], RunResult]
SUPPORTED_RUNTIMES = {"auto", "docker", "podman"}


def default_runner(arguments: Sequence[str]) -> RunResult:
    """Run a read-only runtime discovery command."""
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(
            list(arguments),
            127,
            stdout="",
            stderr=str(error),
        )


@dataclass(frozen=True)
class RuntimeAdapter:
    """Commands and detected metadata for a container runtime."""

    kind: str
    executable: str
    provider: str
    client_version: str | None = None
    server_version: str | None = None
    compose_version: str | None = None

    def compose_command(self, project: str, compose_file: Path) -> list[str]:
        return [
            self.executable,
            "compose",
            "--project-name",
            project,
            "--file",
            str(compose_file),
        ]

    def inspect_command(self, container: str) -> list[str]:
        """Read state, image identity and labels in one call.

        The image ID comes back with the state because a container's name proves
        nothing about what is inside it. Anything that can reach the daemon can
        create a container called `vpnhub-<client>`; only the image it was started
        from says whether it is ours.
        """
        return [
            self.executable,
            "inspect",
            "--format",
            '{"state": {{json .State}}, "image": {{json .Image}}, '
            '"labels": {{json .Config.Labels}}}',
            container,
        ]

    def restart_count_command(self, container: str) -> list[str]:
        return [self.executable, "inspect", "--format", "{{.RestartCount}}", container]

    def published_port_command(
        self, container: str, container_port: int
    ) -> list[str]:
        return [self.executable, "port", container, f"{container_port}/tcp"]

    def container_labels_command(self, container: str) -> list[str]:
        return [
            self.executable,
            "inspect",
            "--format",
            "{{json .Config.Labels}}",
            container,
        ]

    def exec_command(
        self,
        container: str,
        command: Sequence[str],
        interactive: bool,
        *,
        attach_stdin: bool = False,
    ) -> list[str]:
        arguments = [self.executable, "exec"]
        if interactive:
            arguments.append("-it")
        elif attach_stdin:
            # Stdin without a TTY: how a credential reaches a driver without ever
            # appearing in an argument list.
            arguments.append("-i")
        arguments.extend([container, *command])
        return arguments

    def deep_probe_command(self, name: str) -> list[str]:
        return [
            self.executable,
            "run",
            "--rm",
            "--name",
            name,
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "NET_RAW",
            "--device",
            "/dev/net/tun:/dev/net/tun",
            "alpine:3.21",
            "sh",
            "-c",
            "test -c /dev/net/tun && ip link add vpnhubcheck type dummy && "
            "ip link delete vpnhubcheck && ping -c 1 -W 1 127.0.0.1",
        ]

    def force_remove_command(self, name: str) -> list[str]:
        return [self.executable, "rm", "--force", name]

    def volume_remove_command(self, name: str) -> list[str]:
        return [self.executable, "volume", "rm", name]


def _command_version(result: RunResult) -> str | None:
    output = (result.stdout or result.stderr or "").strip()
    return output.splitlines()[0] if output else None


def _docker_provider(info: dict[str, object], context: str) -> str:
    searchable = " ".join(
        [
            context,
            str(info.get("Name", "")),
            str(info.get("OperatingSystem", "")),
        ]
    ).lower()
    if "orbstack" in searchable:
        return "orbstack"
    if "docker desktop" in searchable:
        return "docker-desktop"
    return "docker-engine"


def inspect_docker(executable: str, runner: Runner = default_runner) -> RuntimeAdapter:
    version = runner([executable, "version", "--format", "{{json .}}"])
    if version.returncode != 0:
        raise VpnHubError((version.stderr or "Docker is not responding").strip())
    try:
        version_data = json.loads(version.stdout)
    except json.JSONDecodeError as error:
        raise VpnHubError("Docker returned invalid version metadata") from error

    info_result = runner([executable, "info", "--format", "{{json .}}"])
    if info_result.returncode != 0:
        raise VpnHubError((info_result.stderr or "Docker daemon is not responding").strip())
    try:
        info = json.loads(info_result.stdout)
    except json.JSONDecodeError as error:
        raise VpnHubError("Docker returned invalid daemon metadata") from error

    compose = runner([executable, "compose", "version", "--short"])
    if compose.returncode != 0:
        raise VpnHubError((compose.stderr or "Docker Compose v2 is unavailable").strip())
    context_result = runner([executable, "context", "show"])
    context = context_result.stdout.strip() if context_result.returncode == 0 else ""
    client = version_data.get("Client", {}) if isinstance(version_data, dict) else {}
    server = version_data.get("Server", {}) if isinstance(version_data, dict) else {}
    return RuntimeAdapter(
        kind="docker",
        executable=executable,
        provider=_docker_provider(info, context),
        client_version=str(client.get("Version")) if isinstance(client, dict) and client.get("Version") else None,
        server_version=str(server.get("Version")) if isinstance(server, dict) and server.get("Version") else None,
        compose_version=_command_version(compose),
    )


def inspect_podman(executable: str, runner: Runner = default_runner) -> RuntimeAdapter:
    info_result = runner([executable, "info", "--format", "json"])
    if info_result.returncode != 0:
        raise VpnHubError((info_result.stderr or "Podman is not responding").strip())
    try:
        info = json.loads(info_result.stdout)
    except json.JSONDecodeError as error:
        raise VpnHubError("Podman returned invalid runtime metadata") from error

    version = runner([executable, "version", "--format", "json"])
    if version.returncode != 0:
        raise VpnHubError((version.stderr or "Podman version check failed").strip())
    try:
        version_data = json.loads(version.stdout)
    except json.JSONDecodeError as error:
        raise VpnHubError("Podman returned invalid version metadata") from error

    compose = runner([executable, "compose", "version"])
    if compose.returncode != 0:
        raise VpnHubError((compose.stderr or "Podman Compose provider is unavailable").strip())
    host = info.get("host", {}) if isinstance(info, dict) else {}
    client = version_data.get("Client", {}) if isinstance(version_data, dict) else {}
    server = version_data.get("Server", {}) if isinstance(version_data, dict) else {}
    fallback_version = version_data.get("Version") if isinstance(version_data, dict) else None
    return RuntimeAdapter(
        kind="podman",
        executable=executable,
        provider="podman-remote" if isinstance(host, dict) and host.get("remoteSocket") else "podman",
        client_version=(
            str(client.get("Version"))
            if isinstance(client, dict) and client.get("Version")
            else str(fallback_version) if fallback_version else None
        ),
        server_version=(
            str(server.get("Version"))
            if isinstance(server, dict) and server.get("Version")
            else str(fallback_version) if fallback_version else None
        ),
        compose_version=_command_version(compose),
    )


def resolve_runtime(preference: str = "auto", runner: Runner = default_runner) -> RuntimeAdapter:
    """Resolve a healthy Docker-compatible or Podman runtime."""
    if preference not in SUPPORTED_RUNTIMES:
        raise VpnHubError(
            f"container_runtime must be one of: {', '.join(sorted(SUPPORTED_RUNTIMES))}"
        )
    candidates = [preference] if preference != "auto" else ["docker", "podman"]
    failures: list[str] = []
    for kind in candidates:
        executable = shutil.which(kind)
        if not executable:
            failures.append(f"{kind}: command not found")
            continue
        try:
            if kind == "docker":
                return inspect_docker(executable, runner)
            return inspect_podman(executable, runner)
        except VpnHubError as error:
            failures.append(f"{kind}: {error}")
    raise VpnHubError("no compatible container runtime is ready; " + "; ".join(failures))
