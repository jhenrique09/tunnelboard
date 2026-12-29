# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Container lifecycle operations behind the selected runtime adapter."""

from __future__ import annotations

import json
import platform
import re
import secrets
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, tzinfo
from pathlib import Path
from typing import Callable, Mapping, Sequence

from tunnelboard_tunnel_contract import Observation, TunnelState

from .core import (
    CONTAINER_RESOLV_CONF_NAME,
    Client,
    Settings,
    driver_callback_ports,
    driver_state_volume_name,
    reset_container_resolver,
    socks5_reachable,
    write_client_compose,
)
from .errors import TunnelBoardError
from .localization import Message
from .podman_machine import PodmanMachine
from .process import run
from .images import (
    COMPOSE_PROJECT_LABELS,
    DIAGNOSTICS_IMAGE_KIND,
    ContainerIdentity,
    accepted_image_ids,
    normalize_image_id,
    identify_container,
    inspect_image_id,
    record_store,
    verify,
)
from .runtime import (
    DIAGNOSTIC_NAME_PREFIX,
    RuntimeAdapter,
    RuntimeAvailability,
    inspect_runtime_availability,
    resolve_runtime,
    rootful_switch,
    runtime_command_timeout,
)
from .tunnel import (
    TunnelAdapter,
    container_status_from_driver,
    operator_message,
    prepare_runtime_configuration,
)


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
DEFAULT_LOG_TAIL = 500
MAX_LOG_TAIL = 2000
MAX_LOG_CHARACTERS = 512 * 1024
SOCKS_PROBE_CACHE_TTL = 10.0
# How long a status observation may reuse the runtime it resolved (decision I4).
RUNTIME_CACHE_TTL = SOCKS_PROBE_CACHE_TTL
# How many consecutive inspections may fail before a container is called gone. One
# failure can be a busy daemon; several in a row is an absent container.
MISSING_TOLERANCE = 3
# How many consecutive failed batch inspections may repeat a connection's last
# confirmed observation before it is reported as unknown. A failed batch is not
# evidence that a container stopped.
FAILED_INSPECTION_TOLERANCE = 3
COMPOSE_LOG_TIMESTAMP_RE = re.compile(
    r"^(?P<prefix>.*?\|\s*)"
    r"(?P<date>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?P<fraction>\.\d+)?"
    r"(?P<offset>Z|[+-]\d{2}:\d{2})"
    r"(?P<suffix>(?:\s.*)?)$"
)


DRIVER_ERROR_MESSAGES = frozenset(
    {
        "driver.error.config_invalid",
        "driver.error.endpoint_unreachable",
        "driver.error.certificate_rejected",
        "driver.error.credentials_rejected",
        "driver.error.auth_timeout",
        "driver.error.auth_cancelled",
        "driver.error.tunnel_setup_failed",
        "driver.error.tunnel_lost",
        "driver.error.killswitch_failed",
        "driver.error.proxy_failed",
        "driver.error.vendor_process_failed",
        "driver.error.unsupported_profile",
        "driver.error.internal",
    }
)


class DriverReportedFailure(TunnelBoardError):
    """A typed driver failure retained for host-side recovery decisions."""

    def __init__(self, observation: Observation) -> None:
        self.observation = observation
        code = f"driver.error.{observation.error_code.value}"
        super().__init__(
            operator_message(observation)
            or "the tunnel driver failed before becoming ready",
            # Without a structured message the operation reached the interface as
            # "The request could not be completed", hiding that the gateway, say,
            # rejected the credentials.
            operator_message=Message(
                code if code in DRIVER_ERROR_MESSAGES else "driver.error.internal", {}
            ),
        )


def localize_compose_log_timestamps(
    output: str,
    local_timezone: tzinfo | None = None,
) -> str:
    """Render runtime-owned RFC 3339 log prefixes in the host timezone."""

    def localize(line: str) -> str:
        match = COMPOSE_LOG_TIMESTAMP_RE.fullmatch(line)
        if match is None:
            return line
        offset = "+00:00" if match["offset"] == "Z" else match["offset"]
        try:
            timestamp = datetime.fromisoformat(match["date"] + offset)
        except ValueError:
            return line
        localized = timestamp.astimezone(local_timezone)
        numeric_offset = localized.strftime("%z")
        rendered_offset = f"{numeric_offset[:3]}:{numeric_offset[3:]}"
        return (
            match["prefix"]
            + localized.strftime("%Y-%m-%dT%H:%M:%S")
            + (match["fraction"] or "")
            + rendered_offset
            + match["suffix"]
        )

    return "\n".join(localize(line) for line in output.split("\n"))


@dataclass(frozen=True)
class ContainerObservation:
    status: str
    health: str | None
    socks_reachable: bool
    container_started_at: str | None
    restart_count: int
    error: str | None = None
    # What the driver itself reports about itself. Unset until the container is
    # running and answering, which is the difference between "the runtime says a
    # process exists" and "the driver says its kill switch is loaded".
    driver: str | None = None
    # Whether the container answering to this name is the one TunnelBoard started. A
    # name is not proof of anything; the image it runs is.
    identity: str = "unknown"
    identity_reason: str | None = None
    driver_state: str | None = None
    # What the driver says about what it is doing. Not a fault — a fault has an error
    # code and its own explanation — and not a challenge. It is how a driver reports
    # something the operator needs while nothing has gone wrong: a redirect it refused,
    # a listener it opened, a state it is negotiating.
    driver_message_code: str | None = None
    driver_message_arguments: dict[str, object] | None = None
    error_code: str | None = None
    tunnel_interface: str | None = None
    killswitch_active: bool | None = None
    challenge: dict[str, object] | None = None
    # Runtime process state is kept separate from tunnel health. A container may be
    # running while it connects, waits for authentication, or reports degraded.
    container_running: bool = False
    # The driver's offered-route summary: counts and a fingerprint only. None when
    # the driver did not answer or its image predates offered routes.
    offered_routes: dict[str, object] | None = None
    # Set when the runtime could not answer for this container on this poll, so the
    # observation is a repeat of the last confirmed one or carries no information.
    # Nothing that acts on a connection may treat it as a confirmed state.
    inspection_failed: bool = False

    @property
    def ours(self) -> bool:
        return self.identity == "ours"

    def driver_details(self) -> dict[str, object]:
        return {
            "container_identity": self.identity,
            "container_identity_reason": self.identity_reason,
            "driver_state": self.driver_state,
            "driver_message_code": self.driver_message_code,
            "driver_message_arguments": self.driver_message_arguments,
            "error_code": self.error_code,
            "tunnel_interface": self.tunnel_interface,
            "killswitch_active": self.killswitch_active,
            "challenge": self.challenge,
            "container_running": self.container_running,
        }


def _offered_routes_summary(driver: object) -> dict[str, object] | None:
    summary = getattr(driver, "offered_routes", None)
    if summary is None:
        return None
    to_dict = getattr(summary, "to_dict", None)
    return dict(to_dict()) if callable(to_dict) else (dict(summary) if isinstance(summary, dict) else None)


def _split_inspection(document: object) -> tuple[dict, str | None, object]:
    if not isinstance(document, dict):
        return {}, None, None
    state = document.get("state")
    image = document.get("image")
    return (
        state if isinstance(state, dict) else {},
        (normalize_image_id(image) or image) if isinstance(image, str) and image else None,
        document.get("labels"),
    )


def parse_inspection(stdout: str) -> tuple[dict, str | None, object]:
    """Split the composite inspect output into state, image identity and labels."""
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError:
        return {}, None, None
    return _split_inspection(document)


# How Docker ("No such container: name") and Podman ("no such container" or "no
# such object") report a name that is not there. Any other stderr line means the
# batch itself failed rather than some names being absent.
MISSING_CONTAINER_RE = re.compile(r"no such (?:container|object)", re.IGNORECASE)


class ContainerInspectionError(TunnelBoardError):
    """The runtime could not say whether a container exists or runs.

    Not the same as an absent container: treating a failed inspection as
    "absent" let startup reconciliation deactivate routing beside an active
    container and let a removal report success.
    """


def container_missing(result: subprocess.CompletedProcess[str]) -> bool:
    """Whether a failed single inspection reported only a missing container."""
    errors = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
    return bool(errors) and all(MISSING_CONTAINER_RE.search(error) for error in errors)


@dataclass(frozen=True)
class InspectedContainer:
    state: dict
    image: str | None
    labels: object
    restart_count: int | None


@dataclass(frozen=True)
class BatchInspection:
    """What one batched inspection says, keyed by the name the runtime reported.

    A requested name with no entry is a missing container. A name reported twice
    maps to None: the output cannot say which line describes the container.
    `failed` is set when the runtime reported something other than missing names.
    """

    containers: dict[str, InspectedContainer | None]
    failed: bool


def parse_batch_inspection(
    result: subprocess.CompletedProcess[str], requested: Sequence[str]
) -> BatchInspection:
    """Read one JSON line per container and key it by the reported name."""
    wanted = set(requested)
    containers: dict[str, InspectedContainer | None] = {}
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            document = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(document, dict):
            continue
        reported = document.get("name")
        if not isinstance(reported, str):
            continue
        # Docker reports a container name with a leading slash; Podman does not.
        name = reported[1:] if reported.startswith("/") else reported
        if name not in wanted:
            continue
        if name in containers:
            containers[name] = None
            continue
        state, image, labels = _split_inspection(document)
        restart_count = document.get("restart_count")
        containers[name] = InspectedContainer(
            state,
            image,
            labels,
            restart_count
            if isinstance(restart_count, int) and not isinstance(restart_count, bool)
            else None,
        )
    failed = False
    if result.returncode != 0:
        errors = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
        failed = not errors or any(
            MISSING_CONTAINER_RE.search(error) is None for error in errors
        )
    return BatchInspection(containers, failed)


def run_command(
    arguments: Sequence[str], *, timeout: float | None = None
) -> subprocess.CompletedProcess[str]:
    """Run one runtime command, bounded by what it does unless told otherwise."""
    if timeout is None:
        timeout = runtime_command_timeout(arguments)
    return run(
        arguments,
        timeout=timeout,
        timeout_message=f"container runtime command timed out after {timeout:g} seconds",
    )


class ContainerService:
    def __init__(
        self,
        runner: Runner = run_command,
        runtime_resolver: Callable[[str], RuntimeAdapter] = resolve_runtime,
        profile_preparer: Callable[
            [Settings, Client], list[str]
        ] = prepare_runtime_configuration,
        clock: Callable[[], float] = time.monotonic,
        tunnel_adapter: TunnelAdapter | None = None,
        release_image_ids: Mapping[str, str | tuple[str, ...]] | None = None,
    ) -> None:
        self.runner = runner
        self.runtime_resolver = runtime_resolver
        self.profile_preparer = profile_preparer
        self.clock = clock
        self.system = platform.system()
        self.podman_machine_factory = PodmanMachine
        self.release_image_ids = (
            dict(release_image_ids) if release_image_ids is not None else None
        )
        self.tunnels = tunnel_adapter or TunnelAdapter(
            runtime_resolver=runtime_resolver,
            release_image_ids=self.release_image_ids,
        )
        self._socks_probe_cache: dict[tuple[str, int], tuple[float, bool]] = {}
        self._socks_probe_lock = threading.Lock()
        # (preference, resolved at, availability, runtime) for the observation path.
        self._runtime_cache: (
            tuple[str, float, RuntimeAvailability, RuntimeAdapter] | None
        ) = None
        self._runtime_cache_generation = 0
        self._runtime_cache_lock = threading.Lock()
        # client name -> (last confirmed batch observation, consecutive reuses)
        self._confirmed_observations: dict[str, tuple[ContainerObservation, int]] = {}
        self._confirmed_observations_lock = threading.Lock()

    def _invalidate_socks_probe(self, client: Client) -> None:
        with self._socks_probe_lock:
            self._socks_probe_cache.pop(("127.0.0.1", client.socks_port), None)

    def invalidate_runtime_cache(self) -> None:
        """Forget the runtime the observation path resolved last.

        Called on a failed runtime command, on an explicit runtime check, and before
        every lifecycle operation, so the next observation detects it again.
        """
        with self._runtime_cache_lock:
            self._runtime_cache = None
            self._runtime_cache_generation += 1

    def _observation_runtime(
        self, settings: Settings
    ) -> tuple[RuntimeAvailability, RuntimeAdapter | None]:
        """The runtime for one status observation, reused for a bounded time.

        Only `inspect_all_with_runtime` reads this. Starting, stopping, removing,
        identifying, image trust and diagnostics resolve the runtime themselves, so
        a cached answer can delay what the dashboard shows but never decides what
        happens to a container. Only a ready runtime is kept: one that is stopped or
        missing is detected again on every observation, so it is noticed as soon as
        it starts.
        """
        preference = settings.container_runtime
        with self._runtime_cache_lock:
            cached = self._runtime_cache
            if (
                cached is not None
                and cached[0] == preference
                and self.clock() - cached[1] < RUNTIME_CACHE_TTL
            ):
                return cached[2], cached[3]
            generation = self._runtime_cache_generation
        availability, runtime = inspect_runtime_availability(
            preference, self.runtime_resolver
        )
        with self._runtime_cache_lock:
            # A lifecycle operation that began while this detection ran wins: its
            # invalidation must not be overwritten by an answer from before it.
            if generation == self._runtime_cache_generation:
                self._runtime_cache = (
                    (preference, self.clock(), availability, runtime)
                    if runtime is not None
                    else None
                )
        return availability, runtime

    def runtime_availability(self, settings: Settings) -> RuntimeAvailability:
        """Inspect the configured runtime without acting on any container.

        This is the check made before a container action and on an explicit
        "check again", so it also drops the observation path's cached runtime.
        """

        self.invalidate_runtime_cache()
        availability, _runtime = inspect_runtime_availability(
            settings.container_runtime, self.runtime_resolver
        )
        return availability

    def _socks_reachable(self, client: Client, *, bypass_cache: bool = False) -> bool:
        key = ("127.0.0.1", client.socks_port)
        with self._socks_probe_lock:
            now = self.clock()
            cached = self._socks_probe_cache.get(key)
            if (
                not bypass_cache
                and cached is not None
                and now - cached[0] < SOCKS_PROBE_CACHE_TTL
            ):
                return cached[1]
            reachable = socks5_reachable(*key)
            self._socks_probe_cache[key] = (self.clock(), reachable)
            return reachable

    def _require_trusted_image(self, settings: Settings, client: Client) -> None:
        """Never start an image whose content is not the one we recorded building.

        The caller normally builds it first; this is the check that holds when
        something reached the daemon in between.
        """
        from .drivers import driver_for, local_image_reference

        driver = driver_for(client.driver)
        if driver.image_path is None:  # pragma: no cover - all drivers build one
            return
        runtime = self.runtime_resolver(settings.container_runtime)
        self._require_device_access(runtime, client)
        self._load_kernel_modules(runtime, client)
        trust = verify(
            driver.kind,
            local_image_reference(driver.kind),
            record_store(settings.source.parent),
            runtime,
            self.runner,
        )
        if not trust.trusted:
            raise TunnelBoardError(trust.reason or "the driver image could not be verified")

    def _require_device_access(self, runtime: RuntimeAdapter, client: Client) -> None:
        """Refuse a driver whose device rules a rootless runtime cannot grant.

        The runtime refuses the container itself, with an error that names neither
        the connection type nor what the operator can change.
        """
        if not (runtime.rootless and client.descriptor.device_cgroup_rules):
            return
        code = {
            "machine": "error.runtime_rootless_machine",
            "system": "error.runtime_rootless_system",
        }.get(rootful_switch(runtime, self.system), "error.runtime_rootless")
        raise TunnelBoardError(
            f"{client.descriptor.label} needs device access that rootless "
            f"{runtime.kind.title()} cannot grant",
            operator_message=Message(code, {"driver": client.descriptor.label}),
        )

    def _load_kernel_modules(self, runtime: RuntimeAdapter, client: Client) -> None:
        """Load what the driver needs in the Podman machine on Windows.

        A failure does not stop the start: the module may be built into the kernel,
        and the driver names the missing one when it is not.
        """
        modules = client.descriptor.kernel_modules
        if not modules or runtime.kind != "podman" or not runtime.remote:
            return
        if self.system != "Windows":
            return
        try:
            self.podman_machine_factory(runtime.executable).load_wsl_modules(modules)
        except TunnelBoardError as error:
            print(f"Kernel modules were not prepared: {error}", file=sys.stderr)

    def _reset_resolver_unless_running(self, settings: Settings, client: Client) -> None:
        try:
            running = self.is_running(settings, client)
        except (OSError, TunnelBoardError):
            return
        if not running:
            reset_container_resolver(settings, client)

    def _require_free_callback_ports(self, settings: Settings, client: Client) -> None:
        """Refuse to start beside a running connection publishing the same callback port.

        The sign-in callback port is published for the container's lifetime, and
        Entra's is fixed by its application registration, so two such connections
        cannot run together; the runtime's own error names neither of them.
        """
        ports = set(driver_callback_ports(client))
        if not ports:
            return
        shared = {
            other.name: min(ports & set(driver_callback_ports(other)))
            for other in settings.clients
            if other.name != client.name and ports & set(driver_callback_ports(other))
        }
        if not shared:
            return
        sharing = [other for other in settings.clients if other.name in shared]
        for name in self.running_names(settings, sharing):
            raise TunnelBoardError(
                f"connection {name} is running and already uses sign-in callback "
                f"port {shared[name]}; stop it before starting {client.name}"
            )

    def start(self, settings: Settings, client: Client) -> None:
        self.invalidate_runtime_cache()
        self._invalidate_socks_probe(client)
        self._require_trusted_image(settings, client)
        self._require_free_callback_ports(settings, client)
        self._reset_resolver_unless_running(settings, client)
        self.profile_preparer(settings, client)
        self._compose_up(settings, client)

    def stop(self, settings: Settings, client: Client) -> None:
        self.invalidate_runtime_cache()
        self._invalidate_socks_probe(client)
        self.remove_diagnostic_containers(settings, client)
        self._compose_action(settings, client, ["stop"])
        # Compose reports success for a container another Compose provider created,
        # because it does not see it. The connection must not stay up behind that.
        runtime = self.runtime_resolver(settings.container_runtime)
        labels, running = self._container_ownership(runtime, client)
        if running and self._owned_by_project(client, labels):
            result = self.runner(runtime.stop_command(f"tunnelboard-{client.name}"))
            if result.returncode != 0:
                raise TunnelBoardError(
                    (result.stderr or result.stdout or "container stop failed").strip()
                )

    def restart(self, settings: Settings, client: Client) -> None:
        self.invalidate_runtime_cache()
        self._invalidate_socks_probe(client)
        self._require_trusted_image(settings, client)
        self._require_free_callback_ports(settings, client)
        # The container is recreated: whatever DNS the old one wrote is stale.
        reset_container_resolver(settings, client)
        self.profile_preparer(settings, client)
        # Recreating the driver replaces the network namespace they joined.
        self.remove_diagnostic_containers(settings, client)
        self._compose_up(settings, client, recreate=True)

    def _container_ownership(
        self, runtime: RuntimeAdapter, client: Client
    ) -> tuple[object, bool]:
        """The labels of this client's container and whether it runs."""
        result = self._inspect_named(runtime, f"tunnelboard-{client.name}")
        if result is None:
            return None, False
        state, _image, labels = parse_inspection(result.stdout)
        return labels, state.get("Running") is True

    @staticmethod
    def _owned_by_project(client: Client, labels: object) -> bool:
        """Whether Compose created the container for this connection's project.

        The image is deliberately not compared: Compose itself replaces a container
        of the project whatever image it was created from.
        """
        project = f"tunnelboard-{client.name}"
        return isinstance(labels, dict) and any(
            labels.get(label) == project for label in COMPOSE_PROJECT_LABELS
        )

    def _compose_up(
        self, settings: Settings, client: Client, *, recreate: bool = False
    ) -> None:
        """Run `compose up`, replacing a container another provider left behind.

        Podman delegates Compose to whichever provider is installed. Docker Compose
        does not recognise a container podman-compose created, tries to create it
        again and fails on the name. A running container is replaced only when the
        operator asked for it to be recreated.
        """

        def arguments(runtime: RuntimeAdapter) -> Sequence[str]:
            return runtime.compose_up_arguments(recreate=recreate)

        try:
            self._compose_action(settings, client, arguments)
            return
        except TunnelBoardError as error:
            name = f"tunnelboard-{client.name}"
            conflict = re.search(
                rf'container name "/?{re.escape(name)}" is already in use',
                str(error),
                re.IGNORECASE,
            )
            if conflict is None:
                raise
            runtime = self.runtime_resolver(settings.container_runtime)
            labels, running = self._container_ownership(runtime, client)
            if not self._owned_by_project(client, labels) or (running and not recreate):
                raise
            removed = self.runner(runtime.force_remove_command(name))
            if removed.returncode != 0:
                raise
        self._compose_action(settings, client, arguments)

    def _compose_command(
        self,
        settings: Settings,
        client: Client,
        action: Sequence[str] | Callable[[RuntimeAdapter], Sequence[str]],
    ) -> list[str]:
        """Render the Compose file, then the command that acts on it.

        Rendering it here rather than requiring an earlier `gen` is what makes every
        Compose call reflect the current template and driver descriptor.
        """
        runtime = self.runtime_resolver(settings.container_runtime)
        command = runtime.compose_command(
            f"tunnelboard-{client.name}", write_client_compose(settings, client)
        )
        command.extend(action(runtime) if callable(action) else action)
        return command

    def _compose_action(
        self,
        settings: Settings,
        client: Client,
        action: Sequence[str] | Callable[[RuntimeAdapter], Sequence[str]],
    ) -> None:
        result = self.runner(self._compose_command(settings, client, action))
        if result.returncode != 0:
            raise TunnelBoardError(
                (result.stderr or result.stdout or "container action failed").strip()
            )

    def wait_ready(
        self,
        settings: Settings,
        client: Client,
        timeout: float = 90,
        interval: float = 1,
    ) -> dict[str, object]:
        runtime = self.runtime_resolver(settings.container_runtime)
        name = f"tunnelboard-{client.name}"
        deadline = time.monotonic() + timeout
        last_state: dict[str, object] = {}
        missing = 0
        while time.monotonic() < deadline:
            result = self.runner(runtime.inspect_command(name))
            if result.returncode != 0:
                # Gone: removed while we waited, or never created. Retrying until the
                # timeout and then reporting a proxy that never opened would describe
                # an absent container as a running one.
                missing += 1
                if missing > MISSING_TOLERANCE:
                    raise TunnelBoardError(
                        f"container {name} is no longer present; it was removed while "
                        "this operation was waiting for it to become ready",
                        operator_message=Message(
                            "error.container_removed_while_waiting", {}
                        ),
                    )
                time.sleep(interval)
                continue
            missing = 0
            if result.returncode == 0:
                last_state, _image, _labels = parse_inspection(result.stdout)
                health = last_state.get("Health")
                health_status = health.get("Status") if isinstance(health, dict) else None
                running = last_state.get("Running") is True
                if running:
                    # The driver reports its own health conjunction as soon as it
                    # holds; the runtime's health probe repeats the same check only
                    # every ten seconds. Missing health data proves nothing.
                    driver_status = self.tunnels.status(
                        settings, client, runtime=runtime
                    )
                    driver = driver_status.observation
                    if driver is not None and driver.state is TunnelState.FAILED:
                        raise DriverReportedFailure(driver)
                    driver_healthy = (
                        driver is not None
                        and driver.state is TunnelState.CONNECTED
                        and driver.killswitch_active is True
                    )
                    if (
                        driver_healthy or health_status == "healthy"
                    ) and self._socks_reachable(client, bypass_cache=True):
                        return last_state
                if last_state.get("Status") == "restarting":
                    restart_result = self.runner(
                        runtime.restart_count_command(f"tunnelboard-{client.name}")
                    )
                    try:
                        restart_count = (
                            int(restart_result.stdout.strip())
                            if restart_result.returncode == 0
                            else 0
                        )
                    except ValueError:
                        restart_count = 0
                    if restart_count >= 3:
                        raise TunnelBoardError(
                            f"container kept restarting and did not become ready "
                            f"after {restart_count} retries",
                            operator_message=Message("error.container_restart_loop", {}),
                        )
                if last_state.get("Status") in {"exited", "dead"}:
                    raise TunnelBoardError(
                        f"container stopped before becoming ready: {last_state.get('Status')}",
                        operator_message=Message(
                            "error.container_exited_before_ready", {}
                        ),
                    )
            time.sleep(interval)
        if last_state.get("Running") is True:
            raise TunnelBoardError(
                f"VPN container is running, but its SOCKS5 proxy did not become "
                f"reachable on 127.0.0.1:{client.socks_port} within {timeout:.0f} "
                f"seconds",
                operator_message=Message(
                    "error.socks_not_ready", {"port": client.socks_port}
                ),
            )
        # It never got there. Saying it is running would be describing the failure as
        # something it is not, and sends the operator to the proxy instead of the
        # container.
        raise TunnelBoardError(
            f"container {name} did not become ready within {timeout:.0f} seconds; "
            f"its last reported state was {last_state.get('Status') or 'unknown'}"
        )

    def identify(
        self, settings: Settings, client: Client, runtime: RuntimeAdapter
    ) -> ContainerIdentity:
        """Decide whether the container with this client's name is ours."""
        name = f"tunnelboard-{client.name}"
        result = self._inspect_named(runtime, name)
        if result is None:
            return ContainerIdentity(name, "missing")
        _state, image_id, labels = parse_inspection(result.stdout)
        expected = accepted_image_ids(
            client.driver,
            record_store(settings.source.parent),
            self.release_image_ids,
        )
        return identify_container(name, labels, image_id, expected)

    def _inspect_named(
        self, runtime: RuntimeAdapter, name: str
    ) -> subprocess.CompletedProcess[str] | None:
        """Inspect one container: its result, None when absent, or an error."""
        result = self.runner(runtime.inspect_command(name))
        if result.returncode == 0:
            return result
        if container_missing(result):
            return None
        self.invalidate_runtime_cache()
        detail = (result.stderr or result.stdout or "").strip()
        raise ContainerInspectionError(
            f"the container runtime could not inspect {name}"
            + (f": {detail}" if detail else "")
        )

    def is_running(
        self,
        settings: Settings,
        client: Client,
        runtime: RuntimeAdapter | None = None,
    ) -> bool:
        """Whether the container runs; raises when the runtime cannot tell."""
        runtime = runtime or self.runtime_resolver(settings.container_runtime)
        result = self._inspect_named(runtime, f"tunnelboard-{client.name}")
        if result is None:
            return False
        state, _image, _labels = parse_inspection(result.stdout)
        return state.get("Running") is True

    def running_names(
        self, settings: Settings, clients: Sequence[Client] | None = None
    ) -> tuple[str, ...]:
        """Names of the selected connections whose containers run, in one call.

        Raises like `is_running` when the runtime cannot answer: a failed
        inspection is never read as "nothing is running".
        """
        selected = tuple(settings.clients if clients is None else clients)
        if not selected:
            return ()
        return self._running_names_with(
            self.runtime_resolver(settings.container_runtime), selected
        )

    def observed_running_names(
        self, settings: Settings, clients: Sequence[Client]
    ) -> tuple[str, ...]:
        """`running_names` for display, reusing the runtime the dashboard resolved.

        Detecting the runtime takes several commands and dominates this call. Only
        what the operator is shown may use it: whatever acts on the answer calls
        `running_names`, which detects the runtime again.
        """
        selected = tuple(clients)
        if not selected:
            return ()
        _availability, runtime = self._observation_runtime(settings)
        if runtime is None:
            return self.running_names(settings, selected)
        return self._running_names_with(runtime, selected)

    def _running_names_with(
        self, runtime: RuntimeAdapter, selected: tuple[Client, ...]
    ) -> tuple[str, ...]:
        names = {f"tunnelboard-{client.name}": client for client in selected}
        result = self.runner(runtime.inspect_many_command(tuple(names)))
        batch = parse_batch_inspection(result, tuple(names))
        if batch.failed:
            self.invalidate_runtime_cache()
            detail = (result.stderr or result.stdout or "").strip()
            raise ContainerInspectionError(
                "the container runtime could not inspect the VPN containers"
                + (f": {detail}" if detail else "")
            )
        running: list[str] = []
        for name, client in names.items():
            inspected = batch.containers.get(name)
            if inspected is not None and inspected.state.get("Running") is True:
                running.append(client.name)
        return tuple(running)

    def stop_named_many(self, settings: Settings, clients: Sequence[Client]) -> None:
        """Stop configured container names together without inspecting their images.

        This intentionally supports containers left on an older or locally modified
        driver image. It never enters the containers or sends them credentials; those
        operations retain their stricter image and Compose-project identity checks.
        """

        selected = tuple(clients)
        if not selected:
            return
        self.invalidate_runtime_cache()
        for client in selected:
            self._invalidate_socks_probe(client)
            self.remove_diagnostic_containers(settings, client)
        runtime = self.runtime_resolver(settings.container_runtime)
        names = tuple(f"tunnelboard-{client.name}" for client in selected)
        result = self.runner(runtime.stop_many_command(names))
        if result.returncode != 0:
            raise TunnelBoardError(
                (result.stderr or result.stdout or "could not stop VPN containers").strip()
            )

    def wait_stopped(
        self,
        settings: Settings,
        clients: Sequence[Client],
        *,
        timeout: float = 30,
        interval: float = 0.25,
    ) -> None:
        """Verify that every selected container is down before host routes change."""

        remaining = {client.name for client in clients}
        if not remaining:
            return
        runtime = self.runtime_resolver(settings.container_runtime)
        deadline = time.monotonic() + timeout
        while remaining and time.monotonic() < deadline:
            for name in tuple(remaining):
                result = self.runner(runtime.inspect_command(f"tunnelboard-{name}"))
                if result.returncode != 0:
                    # Only an absent container is stopped; a failed inspection
                    # keeps it in the set until the runtime can answer.
                    if container_missing(result):
                        remaining.discard(name)
                    continue
                state, _image, _labels = parse_inspection(result.stdout)
                if state and state.get("Running") is not True:
                    remaining.discard(name)
            if remaining:
                time.sleep(interval)
        if remaining:
            names = ", ".join(sorted(remaining))
            raise TunnelBoardError(
                f"VPN containers did not stop within {timeout:.0f} seconds: {names}"
            )

    # ------------------------------------------------------------ diagnostics

    def diagnostics_image_id(self, settings: Settings, runtime: RuntimeAdapter) -> str:
        """The content ID of the diagnostics image, verified like a driver image.

        A packaged release trusts only the ID its embedded catalogue names; a
        checkout trusts only the ID it recorded building, on the base it trusts now.
        Nothing is built or imported here: that belongs to an explicit start or
        creation, so a missing image sends the operator there.
        """
        from .drivers import diagnostics_image_reference

        reference = diagnostics_image_reference()
        if self.release_image_ids is not None:
            expected = accepted_image_ids(
                DIAGNOSTICS_IMAGE_KIND,
                record_store(settings.source.parent),
                self.release_image_ids,
            )
            present = inspect_image_id(runtime, self.runner, reference)
            image_id = present if present is not None and present in expected else None
        else:
            trust = verify(
                DIAGNOSTICS_IMAGE_KIND,
                reference,
                record_store(settings.source.parent),
                runtime,
                self.runner,
            )
            image_id = trust.image_id if trust.trusted else None
        if image_id is None:
            raise TunnelBoardError(
                f"{reference} is missing or is not the image TunnelBoard prepared; "
                "restart the connection to prepare it",
                operator_message=Message("error.diagnostics_image_unavailable", {}),
            )
        return image_id

    def _diagnostic_resolver(self, settings: Settings, client: Client) -> Path | None:
        """The client's generated resolver file, if it is a plain file."""
        path = (
            settings.source.parent
            / "generated"
            / "clients"
            / client.name
            / CONTAINER_RESOLV_CONF_NAME
        )
        if path.is_symlink() or not path.is_file():
            return None
        return path.resolve()

    def diagnostic_command(
        self,
        settings: Settings,
        client: Client,
        command: Sequence[str],
        *,
        interactive: bool = False,
    ) -> tuple[list[str], str]:
        """Render one diagnostics container run, and the name it will carry.

        Refused unless the driver container is running and identified as ours, and
        unless the diagnostics image passes the same verification as a driver image.
        """
        runtime = self.runtime_resolver(settings.container_runtime)
        if not self.is_running(settings, client, runtime):
            raise TunnelBoardError(
                "diagnostics are available only while the container is running"
            )
        identity = self.identify(settings, client, runtime)
        if not identity.ours:
            raise TunnelBoardError(
                identity.reason or "the container identity could not be verified"
            )
        image_id = self.diagnostics_image_id(settings, runtime)
        name = f"{DIAGNOSTIC_NAME_PREFIX}{client.name}-{secrets.token_hex(4)}"
        arguments = runtime.diagnostic_run_command(
            network_container=f"tunnelboard-{client.name}",
            image=image_id,
            name=name,
            label=client.name,
            command=command,
            interactive=interactive,
            resolver=self._diagnostic_resolver(settings, client),
        )
        return arguments, name

    def remove_diagnostic_container(self, settings: Settings, name: str) -> None:
        """Remove one diagnostics container by its exact name, if it is still there.

        Runs after every tool, so a timed-out tool or a closed terminal never
        leaves a container behind. A container that already removed itself is the
        normal case and not an error.
        """
        if not name.startswith(DIAGNOSTIC_NAME_PREFIX):
            return
        try:
            runtime = self.runtime_resolver(settings.container_runtime)
            self.runner(runtime.force_remove_command(name))
        except (OSError, TunnelBoardError):
            pass

    def remove_diagnostic_containers(
        self, settings: Settings, client: Client | None = None
    ) -> tuple[str, ...]:
        """Remove leftover diagnostics containers for one client, or for all.

        Best effort by design: it runs before a driver is stopped or removed and at
        application startup, and none of those should fail because a listing did.
        Only containers that carry the diagnostics label and the diagnostics name
        prefix are removed.
        """
        try:
            runtime = self.runtime_resolver(settings.container_runtime)
            listed = self.runner(
                runtime.diagnostic_list_command(client.name if client else None)
            )
        except (OSError, TunnelBoardError):
            return ()
        if listed.returncode != 0:
            return ()
        prefix = DIAGNOSTIC_NAME_PREFIX + (f"{client.name}-" if client else "")
        names = tuple(
            name
            for name in (line.strip() for line in (listed.stdout or "").splitlines())
            if name.startswith(prefix)
        )
        if names:
            try:
                self.runner(runtime.force_remove_many_command(names))
            except (OSError, TunnelBoardError):
                return ()
        return names

    def remove(
        self, settings: Settings, client: Client, *, purge_state: bool = False
    ) -> None:
        """Take the container down, treating one that is already gone as removed.

        This is the operation an operator reaches for when something is wrong, so it
        answers the question "is the container still there?" rather than "did Compose
        succeed?". Nothing answering to the name is success, and a container Compose
        could not take down is removed by name instead. A container TunnelBoard did not
        start is never removed: the name is not proof that it is ours.

        Ordinary recreation preserves reviewed vendor state. ``purge_state`` is
        reserved for deleting the VPN registration itself.
        """
        self.invalidate_runtime_cache()
        self._invalidate_socks_probe(client)
        self.remove_diagnostic_containers(settings, client)
        runtime = self.runtime_resolver(settings.container_runtime)
        name = f"tunnelboard-{client.name}"
        identity = self.identify(settings, client, runtime)
        state_volume = driver_state_volume_name(client) if purge_state else None
        if identity.state == "missing" and state_volume is None:
            return
        down = ["down", "--remove-orphans"]
        if state_volume is not None:
            down.append("--volumes")
        result = self.runner(
            self._compose_command(settings, client, down)
        )
        if result.returncode == 0 and (
            not identity.ours or self._inspect_named(runtime, name) is None
        ):
            return
        # Compose also succeeds without removing a container that another Compose
        # provider created; that one is removed by name below.
        detail = (result.stderr or result.stdout or "container removal failed").strip()
        if identity.state == "missing":
            raise TunnelBoardError(detail)
        if not identity.ours:
            raise TunnelBoardError(
                f"a container named {name} is present that TunnelBoard did not start; "
                f"it was left running: {detail}"
            )
        forced = self.runner(runtime.force_remove_command(name))
        if forced.returncode != 0:
            raise TunnelBoardError((forced.stderr or forced.stdout or detail).strip())
        if state_volume is not None:
            volume = self.runner(runtime.volume_remove_command(state_volume))
            volume_detail = (volume.stderr or volume.stdout or "").strip()
            if volume.returncode != 0 and "no such volume" not in volume_detail.lower():
                raise TunnelBoardError(volume_detail or "driver state volume removal failed")

    def logs(
        self,
        settings: Settings,
        client: Client,
        tail: int = DEFAULT_LOG_TAIL,
    ) -> str:
        if not 1 <= tail <= MAX_LOG_TAIL:
            raise TunnelBoardError(f"log tail must be between 1 and {MAX_LOG_TAIL}")
        result = self.runner(
            self._compose_command(
                settings,
                client,
                ["logs", "--no-color", "--timestamps", "--tail", str(tail)],
            )
        )
        if result.returncode != 0:
            raise TunnelBoardError(
                (result.stderr or result.stdout or "container log read failed").strip()
            )
        parts = [part.rstrip() for part in (result.stdout, result.stderr) if part.strip()]
        output = localize_compose_log_timestamps("\n".join(parts))
        if len(output) > MAX_LOG_CHARACTERS:
            output = (
                "[Earlier Compose log output omitted by TunnelBoard]\n"
                + output[-MAX_LOG_CHARACTERS:]
            )
        return output

    def inspect(
        self,
        settings: Settings,
        client: Client,
        runtime: RuntimeAdapter | None = None,
    ) -> ContainerObservation:
        try:
            runtime = runtime or self.runtime_resolver(settings.container_runtime)
        except TunnelBoardError as error:
            return ContainerObservation("unknown", None, False, None, 0, str(error))
        name = f"tunnelboard-{client.name}"
        result = self.runner(runtime.inspect_command(name))
        if result.returncode != 0:
            return self._missing_observation(client)
        state, image_id, labels = parse_inspection(result.stdout)
        return self._observe(settings, client, runtime, state, image_id, labels)

    @staticmethod
    def _missing_observation(client: Client) -> ContainerObservation:
        return ContainerObservation(
            "stopped", None, False, None, 0, driver=client.driver, identity="missing"
        )

    def _observe(
        self,
        settings: Settings,
        client: Client,
        runtime: RuntimeAdapter,
        state: dict,
        image_id: str | None,
        labels: object,
        restart_count: int | None = None,
    ) -> ContainerObservation:
        """Turn one container's inspection into an observation.

        `restart_count` is the count the inspection already carried, if any; a
        single inspection does not carry it and asks for it separately.
        """
        name = f"tunnelboard-{client.name}"
        if not state:
            return ContainerObservation(
                "unknown", None, False, None, 0, "runtime returned invalid state",
                driver=client.driver,
            )
        expected = accepted_image_ids(
            client.driver,
            record_store(settings.source.parent),
            self.release_image_ids,
        )
        identity = identify_container(name, labels, image_id, expected)
        if not identity.ours:
            # Something is answering to this name that TunnelBoard did not start. Report
            # it rather than reading its health, and never exec into it.
            #
            # "untrusted" rather than "foreign": the container may well be one of ours
            # left on a previous image, which is the everyday case. What is true of all
            # of them is that we cannot establish it is the one we started, which is
            # the same word the image side of this check already uses.
            running = state.get("Running") is True
            return ContainerObservation(
                "untrusted",
                None,
                # Only a loopback connect, never an exec: whether an older image
                # still serves its endpoint decides whether its routes are parked.
                running
                and identity.state == "foreign_image"
                and self._socks_reachable(client),
                None,
                0,
                identity.reason,
                driver=client.driver,
                identity=identity.state,
                identity_reason=identity.reason,
                container_running=running,
            )
        health_value = state.get("Health")
        health = health_value.get("Status") if isinstance(health_value, dict) else None
        running = state.get("Running") is True
        socks = running and self._socks_reachable(client)
        raw_status = state.get("Status")
        if running and health in {None, "healthy"} and socks:
            status = "connected"
        elif running and health == "starting":
            status = "connecting"
        elif running:
            status = "degraded"
        elif raw_status in {"exited", "dead"} and state.get("ExitCode", 0) != 0:
            status = "failed"
        else:
            status = "stopped"
        if not running:
            restart_count = 0
        elif restart_count is None:
            restart_result = self.runner(
                runtime.restart_count_command(f"tunnelboard-{client.name}")
            )
            try:
                restart_count = int(restart_result.stdout.strip()) if restart_result.returncode == 0 else 0
            except ValueError:
                restart_count = 0
        started_at = state.get("StartedAt")
        observation = ContainerObservation(
            status,
            health,
            socks,
            started_at if isinstance(started_at, str) and started_at else None,
            restart_count,
            driver=client.driver,
            identity=identity.state,
            container_running=running,
        )
        if running:
            observation = self._with_driver_status(
                settings, client, observation, runtime
            )
        return observation

    def _with_driver_status(
        self,
        settings: Settings,
        client: Client,
        observation: ContainerObservation,
        runtime: RuntimeAdapter | None = None,
    ) -> ContainerObservation:
        """Overlay what the driver reports about itself.

        The container runtime can only say whether a process is running. Whether
        the kill switch is loaded, which interface carries the tunnel, and whether
        a sign-in is pending are things only the driver knows, and they are the
        difference between "running" and "healthy".
        """
        # The inspection that produced `observation` resolved the runtime and
        # identified this container as ours a moment ago; repeating both before the
        # read-only status command cost five runtime processes per connection.
        status = self.tunnels.status(
            settings, client, runtime=runtime, identified=runtime is not None
        )
        if status.observation is None:
            return observation
        driver = status.observation
        return ContainerObservation(
            status=container_status_from_driver(driver),
            health=observation.health,
            identity=observation.identity,
            socks_reachable=observation.socks_reachable,
            container_started_at=observation.container_started_at,
            restart_count=observation.restart_count + driver.restart_count,
            error=operator_message(driver) or observation.error,
            driver=client.driver,
            driver_state=driver.state.value,
            driver_message_code=driver.message_code,
            driver_message_arguments=dict(driver.message_arguments),
            error_code=driver.error_code.value,
            tunnel_interface=driver.tunnel_interface,
            killswitch_active=driver.killswitch_active,
            challenge=driver.challenge.to_dict() if driver.challenge else None,
            container_running=observation.container_running,
            offered_routes=_offered_routes_summary(driver),
        )

    def inspect_all(
        self, settings: Settings
    ) -> dict[str, ContainerObservation]:
        _availability, observations = self.inspect_all_with_runtime(settings)
        return observations

    def inspect_all_with_runtime(
        self, settings: Settings
    ) -> tuple[RuntimeAvailability, dict[str, ContainerObservation]]:
        """Inspect every connection and report runtime availability once per poll."""

        availability, runtime = self._observation_runtime(settings)
        if runtime is None:
            return availability, {
                client.name: ContainerObservation(
                    "stopped",
                    None,
                    False,
                    None,
                    0,
                    driver=client.driver,
                    identity="unknown",
                )
                for client in settings.clients
            }
        return availability, self._inspect_batch(settings, runtime)

    def _inspect_batch(
        self, settings: Settings, runtime: RuntimeAdapter
    ) -> dict[str, ContainerObservation]:
        """Observe every configured container with one runtime call.

        Each result is matched to its connection by the name the runtime reported,
        and the identity of each container is checked on its own, exactly as a
        single inspection checks it.
        """
        if not settings.clients:
            return {}
        names = {f"tunnelboard-{client.name}": client for client in settings.clients}
        result = self.runner(runtime.inspect_many_command(tuple(names)))
        batch = parse_batch_inspection(result, tuple(names))
        if batch.failed:
            self.invalidate_runtime_cache()
        observations: dict[str, ContainerObservation] = {}
        for name, client in names.items():
            if name not in batch.containers:
                observations[client.name] = (
                    self._unconfirmed_observation(client)
                    if batch.failed
                    else self._missing_observation(client)
                )
                continue
            inspected = batch.containers[name]
            if inspected is None:
                observations[client.name] = ContainerObservation(
                    "unknown", None, False, None, 0, "runtime returned invalid state",
                    driver=client.driver,
                )
                continue
            observations[client.name] = self._observe(
                settings,
                client,
                runtime,
                inspected.state,
                inspected.image,
                inspected.labels,
                inspected.restart_count,
            )
        with self._confirmed_observations_lock:
            for name, observation in observations.items():
                if not observation.inspection_failed:
                    self._confirmed_observations[name] = (observation, 0)
            for name in tuple(self._confirmed_observations):
                if name not in observations:
                    del self._confirmed_observations[name]
        return observations

    def _unconfirmed_observation(self, client: Client) -> ContainerObservation:
        """What to report for a connection a failed batch inspection did not cover.

        A failed batch says nothing about the container: reporting it as missing
        published false "stopped" transitions, reset uptime, discarded pending
        credential saves and parked healthy connections. The last confirmed
        observation is repeated, marked as unconfirmed, for a bounded number of
        polls; after that, or with nothing to repeat, the state is unknown.
        """
        with self._confirmed_observations_lock:
            confirmed = self._confirmed_observations.get(client.name)
            if confirmed is not None and confirmed[1] < FAILED_INSPECTION_TOLERANCE:
                self._confirmed_observations[client.name] = (confirmed[0], confirmed[1] + 1)
                return replace(confirmed[0], inspection_failed=True)
        return ContainerObservation(
            "unknown",
            None,
            False,
            None,
            0,
            "the container runtime could not inspect this container",
            driver=client.driver,
            identity="unknown",
            inspection_failed=True,
        )
