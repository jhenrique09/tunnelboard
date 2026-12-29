# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Container runtime discovery and command construction."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal, Mapping, MutableMapping, Sequence

from .errors import TunnelBoardError
from .process import TIMEOUT_EXIT_CODE, run


RunResult = subprocess.CompletedProcess[str]
Runner = Callable[[Sequence[str]], RunResult]
SUPPORTED_RUNTIMES = {"auto", "docker", "podman"}
RuntimeState = Literal["ready", "stopped", "missing", "incompatible"]
# Every diagnostics container carries this label, valued with its client's name, so
# leftovers can be found and removed without trusting a name pattern alone.
DIAGNOSTIC_LABEL = "app.tunnelboard.diagnostics"
# Every diagnostics container is named this, then its client, then a random suffix.
# Cleanup requires the label and this prefix, so it never removes anything else.
DIAGNOSTIC_NAME_PREFIX = "tunnelboard-diag-"
# The rootful Podman service an operator set up for their own account on Linux. Only
# that account can open the socket, so being able to open it is the whole selection.
SYSTEM_PODMAN_SOCKET = Path("/run/tunnelboard-podman/podman.sock")
SYSTEM_PODMAN_URL = f"unix://{SYSTEM_PODMAN_SOCKET}"


def runtime_executable(
    kind: str,
    *,
    system: str | None = None,
    home: Path | None = None,
) -> str | None:
    """Find a runtime CLI even when a graphical app has a minimal PATH."""
    discovered = shutil.which(kind)
    if discovered:
        return discovered
    if (system or platform.system()) != "Darwin":
        return None

    user_home = (home or Path.home()).resolve()
    candidates = {
        "docker": (
            user_home / ".orbstack/bin/docker",
            Path("/usr/local/bin/docker"),
            Path("/opt/homebrew/bin/docker"),
            Path("/Applications/OrbStack.app/Contents/MacOS/xbin/docker"),
            Path("/Applications/Docker.app/Contents/Resources/bin/docker"),
        ),
        "podman": (
            Path("/opt/homebrew/bin/podman"),
            Path("/usr/local/bin/podman"),
            Path("/opt/podman/bin/podman"),
        ),
    }.get(kind, ())
    return next(
        (
            str(candidate)
            for candidate in candidates
            if candidate.is_file() and os.access(candidate, os.X_OK)
        ),
        None,
    )


@dataclass(frozen=True)
class RuntimeFailure:
    """One rejected runtime candidate without exposing it as application state."""

    kind: str
    state: RuntimeState
    message: str
    provider: str
    remediation: str | None = None


@dataclass(frozen=True)
class RuntimeAvailability:
    """Operator-facing availability of the configured container runtime."""

    state: RuntimeState
    kind: str | None
    provider: str | None
    message: str
    remediation: str | None
    remediation_code: str = "prerequisite.runtime.remediation"
    # Why a driver that needs device rules cannot start, and whether it can be changed.
    rootless: bool = False
    machine: bool = False
    system_service: bool = False

    @property
    def ready(self) -> bool:
        return self.state == "ready"

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            "kind": self.kind,
            "provider": self.provider,
            "message_code": f"prerequisite.runtime.{self.state}",
            "message_arguments": {},
            "fallback": self.message,
            "remediation_code": (
                self.remediation_code if self.remediation else None
            ),
            "remediation_fallback": self.remediation,
            "ready": self.ready,
            "rootless": self.rootless,
            "machine": self.machine,
            "system_service": self.system_service,
        }


class ContainerRuntimeUnavailableError(TunnelBoardError):
    """A container-dependent API action was refused before it was queued."""

    def __init__(self, availability: RuntimeAvailability) -> None:
        self.availability = availability
        super().__init__(availability.message)


class RuntimeProbeError(TunnelBoardError):
    """A runtime executable was found but failed at a known discovery stage."""

    def __init__(self, state: RuntimeState, message: str) -> None:
        self.state = state
        super().__init__(message)


class PodmanSocketError(RuntimeProbeError):
    """Podman works, but the API socket its Compose provider connects to is off."""

    REMEDIATION = "systemctl --user enable --now podman.socket"

    def __init__(self) -> None:
        super().__init__(
            "stopped",
            f"the Podman API socket is not running; run `{self.REMEDIATION}`",
        )


class ComposeMissingError(RuntimeProbeError):
    """The runtime answers, but it has no Compose provider to run a project with."""

    REMEDIATION = "Install Docker Compose, then check again."

    def __init__(self, message: str) -> None:
        super().__init__("incompatible", message)


def _compose_probe_error(result: RunResult, fallback: str) -> RuntimeProbeError:
    """Tell an absent Compose provider from one that did not answer in time."""
    message = (result.stderr or fallback).strip()
    if result.returncode == TIMEOUT_EXIT_CODE:
        return RuntimeProbeError("incompatible", message)
    return ComposeMissingError(message)


def _compose_remediation(kind: str) -> tuple[str, str]:
    """The Compose remedy and its message code for one runtime on this platform.

    The Windows package installs a standalone executable, which Podman finds on PATH
    and Docker does not use as a plugin. A running application keeps the PATH it
    started with, so it has to be opened again.
    """
    if kind == "podman" and platform.system() == "Windows":
        return (
            "Run `winget install -e --id Docker.DockerCompose`, then quit and reopen "
            "TunnelBoard.",
            "prerequisite.runtime.compose_missing_windows",
        )
    return ComposeMissingError.REMEDIATION, "prerequisite.runtime.compose_missing"


class RuntimeUnavailableError(TunnelBoardError):
    """No configured runtime candidate is currently usable."""

    def __init__(self, failures: Sequence[RuntimeFailure]) -> None:
        self.failures = tuple(failures)
        super().__init__(
            "no compatible container runtime is ready; "
            + "; ".join(f"{failure.kind}: {failure.message}" for failure in failures)
        )


# A daemon that never answers must look stopped, not freeze the caller: the
# monitor holds its observation lock while it waits on these commands.
RUNTIME_PROBE_TIMEOUT = 15.0
RUNTIME_QUERY_TIMEOUT = 20.0
RUNTIME_STOP_TIMEOUT = 180.0
RUNTIME_ACTION_TIMEOUT = 300.0
# A build, an image load or save, a one-off container: long, but never unbounded.
RUNTIME_LONG_TIMEOUT = 3600.0
_RUNTIME_QUERY_VERBS = frozenset({"inspect", "ps", "port", "version", "info", "context"})
_RUNTIME_STOP_VERBS = frozenset({"stop", "rm", "kill", "down"})
# Explicit, potentially long operations.
_RUNTIME_LONG_VERBS = frozenset({"build", "load", "save", "run", "pull", "push"})


def runtime_command_timeout(arguments: Sequence[str]) -> float:
    """The bound for one container runtime command, from what it does."""
    words = [str(word) for word in arguments[1:]]
    if not words:
        return RUNTIME_ACTION_TIMEOUT
    if words[0] == "compose":
        for word in words[1:]:
            if word in {"up", "restart", "create", "start"}:
                return RUNTIME_ACTION_TIMEOUT
            if word in _RUNTIME_STOP_VERBS:
                return RUNTIME_STOP_TIMEOUT
            if word in {"logs", "ps", "config", "version"}:
                return RUNTIME_QUERY_TIMEOUT * 3
        return RUNTIME_ACTION_TIMEOUT
    verb = words[1] if words[0] in {"image", "container", "volume"} and len(words) > 1 else words[0]
    if verb in _RUNTIME_LONG_VERBS:
        return RUNTIME_LONG_TIMEOUT
    if verb in _RUNTIME_QUERY_VERBS:
        return RUNTIME_QUERY_TIMEOUT
    if verb in _RUNTIME_STOP_VERBS:
        return RUNTIME_STOP_TIMEOUT
    if verb == "exec":
        return RUNTIME_QUERY_TIMEOUT * 3
    return RUNTIME_ACTION_TIMEOUT


def default_runner(arguments: Sequence[str]) -> RunResult:
    """Run a read-only runtime discovery command, bounded in time."""
    return run(
        arguments,
        timeout=RUNTIME_PROBE_TIMEOUT,
        timeout_message=(
            "the container runtime did not answer within "
            f"{RUNTIME_PROBE_TIMEOUT:g} seconds"
        ),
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
    # Containers run in a user namespace, which cannot be granted device rules.
    rootless: bool = False
    # The runtime runs in a virtual machine this host manages (`podman machine`).
    remote: bool = False

    def compose_command(self, project: str, compose_file: Path) -> list[str]:
        return [
            self.executable,
            "compose",
            "--project-name",
            project,
            "--file",
            str(compose_file),
        ]

    def compose_up_arguments(self, *, recreate: bool = False) -> list[str]:
        """The `compose up` arguments that never pull a driver image.

        Driver images are built or imported locally and never pulled. The Compose
        file also carries `pull_policy: never`; Docker Compose is told again on
        the command line so a registry is never consulted even if the file was
        edited. Podman's Compose provider varies, so it relies on the file.
        """
        arguments = ["up", "--detach", "--remove-orphans"]
        if recreate:
            arguments.append("--force-recreate")
        if self.kind == "docker":
            arguments.extend(["--pull", "never"])
        return arguments

    def inspect_command(self, container: str) -> list[str]:
        """Read state, image identity and labels in one call.

        The image ID comes back with the state because a container's name proves
        nothing about what is inside it. Anything that can reach the daemon can
        create a container called `tunnelboard-<client>`; only the image it was started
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

    def inspect_many_command(self, containers: Sequence[str]) -> list[str]:
        """Read several containers in one call, one JSON line per container found.

        Each line carries the name the runtime reports, so a caller maps a result to
        a connection by that name and never by output order. Docker and Podman both
        print the containers they found and report each missing name on stderr with
        a non-zero exit status. The restart count rides along so that observing a
        running container needs no second call.
        """
        if isinstance(containers, str):
            containers = [containers]
        if not containers:
            raise TunnelBoardError("a batch inspection needs at least one container")
        return [
            self.executable,
            "inspect",
            "--type",
            "container",
            "--format",
            '{"name": {{json .Name}}, "state": {{json .State}}, '
            '"image": {{json .Image}}, "labels": {{json .Config.Labels}}, '
            '"restart_count": {{json .RestartCount}}}',
            *containers,
        ]

    def image_load_command(self, archive: Path) -> list[str]:
        return [self.executable, "image", "load", "--input", str(archive)]

    def image_inspect_command(self, reference: str) -> list[str]:
        """Read one local image's ID and platform as a JSON object.

        Podman accepts `.Id` only as the plain `{{.Id}}` action, which it rewrites
        to its own field name; `{{json .Id}}` fails there. Quoting the plain value
        is safe because an image ID is hexadecimal, with an optional `sha256:`.
        """
        return [
            self.executable,
            "image",
            "inspect",
            "--format",
            '{"id":"{{.Id}}","os":{{json .Os}},'
            '"architecture":{{json .Architecture}}}',
            reference,
        ]

    def image_layers_command(self, reference: str) -> list[str]:
        """Read the ordered uncompressed layer digests of one local image.

        Both runtimes report the same diff IDs for a layer, so a derived image
        built on a given base starts with exactly that base's list.
        """
        return [
            self.executable,
            "image",
            "inspect",
            "--format",
            "{{json .RootFS.Layers}}",
            reference,
        ]

    def image_save_command(
        self, references: Sequence[str], archive: Path
    ) -> list[str]:
        """Export several images into one archive whose shared layers appear once.

        Docker writes every named image into one archive by default. Podman needs
        `--multi-image-archive`, which it supports only for `docker-archive`;
        without it, additional names would be read as extra tags of the first.
        """
        if isinstance(references, str):
            references = [references]
        if not references:
            raise TunnelBoardError("an image archive needs at least one image")
        command = [self.executable, "image", "save"]
        if self.kind == "podman":
            command.extend(["--multi-image-archive", "--format", "docker-archive"])
        command.extend(["--output", str(archive), *references])
        return command

    def image_remove_command(self, reference: str) -> list[str]:
        return [self.executable, "image", "rm", reference]

    def restart_count_command(self, container: str) -> list[str]:
        return [self.executable, "inspect", "--format", "{{.RestartCount}}", container]

    def stop_command(self, container: str) -> list[str]:
        return [self.executable, "stop", container]

    def stop_many_command(self, containers: Sequence[str]) -> list[str]:
        """Stop an exact bounded set in one runtime request."""
        return [self.executable, "stop", *containers]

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

    def diagnostic_run_command(
        self,
        *,
        network_container: str,
        image: str,
        name: str,
        label: str,
        command: Sequence[str],
        interactive: bool = False,
        resolver: Path | None = None,
    ) -> list[str]:
        """Run one tool in a throwaway container inside a driver's network namespace.

        The container joins the driver's network namespace and nothing else: it
        shares no mount, process or IPC namespace with it, so the driver's control
        socket, configuration, credentials and state stay out of reach, and every
        packet it sends leaves through the driver's kill switch. It keeps NET_RAW for
        ICMP and nothing more, publishes no port, and never consults a registry for
        its image, which the caller passes as a verified content ID.

        `resolver`, when given, is the client's generated resolver file. It is the
        one host path mounted, read-only, so names resolve through the same servers
        the tunnel installed for the driver.
        """
        if not command:
            raise TunnelBoardError("a diagnostic container needs a command")
        arguments = [self.executable, "run", "--rm"]
        if interactive:
            arguments.append("-it")
        arguments.extend(
            [
                "--pull=never",
                "--network",
                f"container:{network_container}",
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
                f"{DIAGNOSTIC_LABEL}={label}",
            ]
        )
        if resolver is not None:
            source = str(resolver)
            if any(character in source for character in ',"\n'):
                raise TunnelBoardError(
                    "the generated resolver path cannot be passed to the container runtime"
                )
            arguments.extend(
                [
                    "--mount",
                    f"type=bind,source={source},target=/etc/resolv.conf,readonly",
                ]
            )
        arguments.extend(["--name", name, image, *command])
        return arguments

    def diagnostic_list_command(self, label: str | None = None) -> list[str]:
        """List diagnostic containers, running or not, for one client or for all."""
        selector = DIAGNOSTIC_LABEL if label is None else f"{DIAGNOSTIC_LABEL}={label}"
        return [
            self.executable,
            "ps",
            "--all",
            "--filter",
            f"label={selector}",
            "--format",
            "{{.Names}}",
        ]

    def force_remove_command(self, name: str) -> list[str]:
        return [self.executable, "rm", "--force", name]

    def force_remove_many_command(self, names: Sequence[str]) -> list[str]:
        return [self.executable, "rm", "--force", *names]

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
        raise RuntimeProbeError(
            "stopped", (version.stderr or "Docker is not responding").strip()
        )
    try:
        version_data = json.loads(version.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeProbeError(
            "incompatible", "Docker returned invalid version metadata"
        ) from error

    info_result = runner([executable, "info", "--format", "{{json .}}"])
    if info_result.returncode != 0:
        raise RuntimeProbeError(
            "stopped",
            (info_result.stderr or "Docker daemon is not responding").strip(),
        )
    try:
        info = json.loads(info_result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeProbeError(
            "incompatible", "Docker returned invalid daemon metadata"
        ) from error

    if isinstance(info, dict) and isinstance(info.get("host"), dict):
        # `podman-docker` installs a `docker` command that runs Podman. Reporting it
        # as Docker would hide that it is rootless and choose Docker's arguments.
        return inspect_podman(executable, runner)

    compose = runner([executable, "compose", "version", "--short"])
    if compose.returncode != 0:
        raise _compose_probe_error(compose, "Docker Compose v2 is unavailable")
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


def _podman_socket_missing(host: object, compose_output: str) -> bool:
    """Whether Compose would connect to a local Podman socket nobody listens on.

    Docker Compose reaches Podman only through that socket, which distributions leave
    off, while podman-compose runs Podman itself. The path is tested here because
    Podman reports the socket as existing even when it does not.
    """
    if (
        not isinstance(host, dict)
        or host.get("serviceIsRemote") is not False
        or "docker compose" not in compose_output.lower()
        or os.environ.get("DOCKER_HOST")
        or os.environ.get("CONTAINER_HOST")
    ):
        return False
    remote = host.get("remoteSocket")
    path = remote.get("path") if isinstance(remote, dict) else None
    return isinstance(path, str) and not Path(path.removeprefix("unix://")).is_socket()


def inspect_podman(executable: str, runner: Runner = default_runner) -> RuntimeAdapter:
    info_result = runner([executable, "info", "--format", "json"])
    if info_result.returncode != 0:
        raise RuntimeProbeError(
            "stopped", (info_result.stderr or "Podman is not responding").strip()
        )
    try:
        info = json.loads(info_result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeProbeError(
            "incompatible", "Podman returned invalid runtime metadata"
        ) from error

    version = runner([executable, "version", "--format", "json"])
    if version.returncode != 0:
        raise RuntimeProbeError(
            "incompatible", (version.stderr or "Podman version check failed").strip()
        )
    try:
        version_data = json.loads(version.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeProbeError(
            "incompatible", "Podman returned invalid version metadata"
        ) from error

    compose = runner([executable, "compose", "version"])
    if compose.returncode != 0:
        raise _compose_probe_error(compose, "Podman Compose provider is unavailable")
    host = info.get("host", {}) if isinstance(info, dict) else {}
    security = host.get("security") if isinstance(host, dict) else None
    if _podman_socket_missing(host, compose.stdout or ""):
        raise PodmanSocketError()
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
        rootless=isinstance(security, dict) and security.get("rootless") is True,
        remote=isinstance(host, dict) and host.get("serviceIsRemote") is True,
    )


def _provider_hint(kind: str, message: str, executable: str = "") -> str:
    if kind == "docker" and "orbstack" in f"{executable} {message}".lower():
        return "orbstack"
    return kind


def system_podman_ready(path: Path = SYSTEM_PODMAN_SOCKET) -> bool:
    """Whether this account can open the rootful Podman socket set up for it."""
    try:
        return path.is_socket() and os.access(path, os.R_OK | os.W_OK)
    except OSError:
        return False


def _is_user_podman_socket(url: str, environment: Mapping[str, str]) -> bool:
    """Whether a `DOCKER_HOST` is this account's own rootless Podman socket."""
    directories = {f"/run/user/{os.getuid()}"} if hasattr(os, "getuid") else set()
    if environment.get("XDG_RUNTIME_DIR"):
        directories.add(environment["XDG_RUNTIME_DIR"].rstrip("/"))
    return url in {f"unix://{directory}/podman/podman.sock" for directory in directories}


def engine_chosen_by_operator(environment: Mapping[str, str] = os.environ) -> bool:
    """Whether the environment names an engine the operator picked themselves.

    `podman-docker` sets `DOCKER_HOST` to the account's own Podman socket at every
    login. That is the default engine spelled out, not a choice of another one.
    """
    container_host = environment.get("CONTAINER_HOST")
    docker_host = environment.get("DOCKER_HOST")
    return bool(
        environment.get("CONTAINER_CONNECTION")
        or (container_host and container_host != SYSTEM_PODMAN_URL)
        or (
            docker_host
            and docker_host != SYSTEM_PODMAN_URL
            and not _is_user_podman_socket(docker_host, environment)
        )
    )


def select_system_podman(
    environment: MutableMapping[str, str] = os.environ,
    *,
    system: str | None = None,
    ready: Callable[[], bool] = system_podman_ready,
) -> bool:
    """Point Podman at the operator's rootful service on Linux, when there is one.

    Podman follows `CONTAINER_HOST`, but the Compose provider it starts follows an
    inherited `DOCKER_HOST` first, so both name the service. Every command this
    process starts inherits them. An engine the operator selected themselves is
    never replaced.
    """
    if (system or platform.system()) != "Linux":
        return False
    if not engine_chosen_by_operator(environment) and ready():
        environment["CONTAINER_HOST"] = SYSTEM_PODMAN_URL
        environment["DOCKER_HOST"] = SYSTEM_PODMAN_URL
        return True
    # The service was removed while this process was running. Without either
    # variable Podman and Compose use the account's own Podman again.
    for name in ("CONTAINER_HOST", "DOCKER_HOST"):
        if environment.get(name) == SYSTEM_PODMAN_URL:
            del environment[name]
    return False


def rootful_switch(
    runtime: RuntimeAdapter,
    system: str | None = None,
    environment: Mapping[str, str] = os.environ,
) -> str | None:
    """How TunnelBoard can move a rootless Podman to rootful mode, if it can.

    "machine" when Podman runs in a machine whose mode is a setting, "system" when
    it runs on this Linux host, where an administrator can authorise a rootful
    service for the operator's account. That service would not be used while the
    environment names another engine, so it is not offered then.
    """
    if runtime.kind != "podman" or not runtime.rootless:
        return None
    if runtime.remote:
        return "machine"
    if (system or platform.system()) != "Linux" or engine_chosen_by_operator(environment):
        return None
    return "system"


def resolve_runtime(preference: str = "auto", runner: Runner = default_runner) -> RuntimeAdapter:
    """Resolve a healthy Docker-compatible or Podman runtime."""
    select_system_podman()
    if preference not in SUPPORTED_RUNTIMES:
        raise TunnelBoardError(
            f"container_runtime must be one of: {', '.join(sorted(SUPPORTED_RUNTIMES))}"
        )
    candidates = [preference] if preference != "auto" else ["docker", "podman"]
    failures: list[RuntimeFailure] = []
    for kind in candidates:
        executable = runtime_executable(kind)
        if not executable:
            failures.append(RuntimeFailure(kind, "missing", "command not found", kind))
            continue
        try:
            if kind == "docker":
                return inspect_docker(executable, runner)
            return inspect_podman(executable, runner)
        except RuntimeProbeError as error:
            message = str(error)
            failures.append(
                RuntimeFailure(
                    kind,
                    error.state,
                    message,
                    _provider_hint(kind, message, executable),
                    getattr(error, "REMEDIATION", None),
                )
            )
        except TunnelBoardError as error:
            message = str(error)
            failures.append(
                RuntimeFailure(
                    kind,
                    "incompatible",
                    message,
                    _provider_hint(kind, message, executable),
                )
            )
    raise RuntimeUnavailableError(failures)


def inspect_runtime_availability(
    preference: str = "auto",
    resolver: Callable[[str], RuntimeAdapter] = resolve_runtime,
) -> tuple[RuntimeAvailability, RuntimeAdapter | None]:
    """Return a stable UI/API state without leaking daemon diagnostics to cards."""

    try:
        runtime = resolver(preference)
    except RuntimeUnavailableError as error:
        installed = [failure for failure in error.failures if failure.state != "missing"]
        selected = installed[0] if installed else (error.failures[0] if error.failures else None)
        stopped = [failure for failure in installed if failure.state == "stopped"]
        if stopped:
            # A Docker client alone reports a stopped daemon; distributions install one
            # with Docker Compose for Podman, whose exact remedy is worth more.
            selected = next(
                (failure for failure in stopped if failure.remediation), stopped[0]
            )
            label = "OrbStack" if selected.provider == "orbstack" else selected.kind.title()
            if selected.remediation is not None:
                return (
                    RuntimeAvailability(
                        "stopped",
                        selected.kind,
                        selected.provider,
                        f"{label} is installed, but its API socket is not running.",
                        f"Run `{selected.remediation}`, then check again.",
                        "prerequisite.runtime.podman_socket",
                    ),
                    None,
                )
            return (
                RuntimeAvailability(
                    "stopped",
                    selected.kind,
                    selected.provider,
                    f"{label} is installed but not running.",
                    f"Start {label}, then check again.",
                ),
                None,
            )
        without_compose = next(
            (failure for failure in installed if failure.remediation), None
        )
        if without_compose is not None:
            label = (
                "OrbStack"
                if without_compose.provider == "orbstack"
                else without_compose.kind.title()
            )
            remediation, remediation_code = _compose_remediation(without_compose.kind)
            return (
                RuntimeAvailability(
                    "incompatible",
                    without_compose.kind,
                    without_compose.provider,
                    f"{label} is installed, but Docker Compose is not available.",
                    remediation,
                    remediation_code,
                ),
                None,
            )
        if installed:
            label = installed[0].kind.title()
            return (
                RuntimeAvailability(
                    "incompatible",
                    installed[0].kind,
                    installed[0].provider,
                    f"{label} is installed but is not compatible with TunnelBoard.",
                    "Check its installation, then check again.",
                ),
                None,
            )
        return (
            RuntimeAvailability(
                "missing",
                selected.kind if selected else None,
                selected.provider if selected else None,
                "No compatible container runtime is installed.",
                "Install Docker, OrbStack, or Podman with Compose, then check again.",
            ),
            None,
        )
    except TunnelBoardError:
        return (
            RuntimeAvailability(
                "incompatible",
                None,
                None,
                "The configured container runtime is unavailable.",
                "Check the configured runtime and its Compose provider, then try again.",
            ),
            None,
        )
    return (
        RuntimeAvailability(
            "ready",
            runtime.kind,
            runtime.provider,
            f"{runtime.provider} is ready through {runtime.kind}.",
            None,
            rootless=runtime.rootless,
            machine=rootful_switch(runtime) == "machine",
            system_service=rootful_switch(runtime) == "system",
        ),
        runtime,
    )
