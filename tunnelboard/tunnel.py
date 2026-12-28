# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The host adapter: the one generic component that drives every tunnel driver.

It is not vendor-specific and there is one of it. What it owns is host integration
only — resolving endpoints, writing the driver document, invoking the versioned
commands through the container runtime adapter, and turning the driver's JSON into
the state model the API and UI already speak. Protocol-specific behaviour stays
inside the driver image; nothing here branches on a vendor.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from tunnelboard_tunnel_contract import (
    COMMAND_AUTH_CANCEL,
    COMMAND_AUTH_SUBMIT,
    COMMAND_ROUTES,
    COMMAND_STATUS,
    COMMAND_STOP,
    DRIVER_ENTRYPOINT,
    ENDPOINT_ROLE_GATEWAY,
    ENDPOINT_ROLE_IDENTITY,
    AuthMethod,
    ContractError,
    Endpoint,
    ErrorCode,
    Observation,
    TunnelState,
)

from .core import (
    Client,
    Settings,
    prepare_openvpn_runtime_profile,
    write_client_runtime,
    write_driver_config,
)
from .core import resolve_host as core_resolve_host
from .endpoints import (
    DEFAULT_FORTINET_PORT,
    azure_endpoint,
    azure_endpoints,
    configured_endpoint,
    endpoint_host,
    endpoint_port,
    profile_endpoints,
    profile_gateways,
    profile_transport_endpoints,
    url_host,
)
from .errors import TunnelBoardError
from .localization import Message
from .process import run
from .transport_exclusion import write_runtime_record
from .images import accepted_image_ids, identify_container, record_store
from .runtime import RuntimeAdapter, resolve_runtime, runtime_command_timeout


STATUS_TIMEOUT = 15.0
MAX_ROUTES_DOCUMENT_BYTES = 256 * 1024
AUTH_TIMEOUT = 30.0
# The answers a driver may give to a sign-in submission or cancellation that the
# operator can act on. Each is also a catalogue key, so it reaches the interface as
# a localized message. A driver's code is untrusted input: any other value stays
# the generic error and never becomes a message key.
DRIVER_AUTH_ERROR_CODES = frozenset(
    {
        "control.auth.already_answered",
        "control.auth.challenge_mismatch",
        "control.auth.expired",
        "control.auth.failed",
        "control.auth.invalid_response",
        "control.auth.not_pending",
        "control.auth.rejected",
        "control.auth.retry_required",
    }
)
MAX_ADDRESSES_PER_HOST = 8
# How long a resolved runtime is reused for driver commands. Resolving it costs
# several runtime processes; doing that before every status poll of every running
# connection made each observation scale with the number of connections.
RUNTIME_REUSE_SECONDS = 10.0
MAX_ENDPOINTS = 16
# Fortinet gateways dictate the browser redirect target from their own /remote/info,
# so two connections whose gateways both use the common 8020 cannot sign in at the
# same time. That is a property of the protocol, not of this implementation, so the
# host serialises interactive sign-ins rather than pretending it can avoid it.
_interactive_sign_in = threading.Lock()


Runner = Callable[..., subprocess.CompletedProcess[str]]


def run_command(
    arguments: Sequence[str],
    *,
    stdin: str | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    if timeout is None:
        timeout = runtime_command_timeout(arguments)
    return run(arguments, timeout=timeout, stdin=stdin, timeout_message="timed out")


# --------------------------------------------------------------- endpoints


def resolve_host(hostname: str) -> tuple[str, ...]:
    """Resolve one endpoint name, preferring broadly supported IPv4 addresses."""
    return core_resolve_host(hostname)[:MAX_ADDRESSES_PER_HOST]


def resolve_endpoints(
    settings: Settings,
    client: Client,
    resolver: Callable[[str], Sequence[str]] = resolve_host,
) -> tuple[Endpoint, ...]:
    """Resolve the addresses the driver's kill switch may open a hole for.

    The host does this so the container can install a default-deny policy before
    anything in it resolves a name. A driver whose vendor client dials the gateway by
    name may still ask the runtime's own resolver, but it can connect only to the
    addresses approved here.

    Where the endpoint is read from is declared by the driver's profile format, not
    decided by its name here. An endpoint the profile names that does not carry the
    tunnel, such as Azure's Entra token service, is marked with the identity role,
    so the driver reaches it through exactly the addresses approved here instead of
    resolving its name again behind a kill switch that only knows these.
    """
    descriptor = client.descriptor
    endpoints: list[Endpoint] = []
    if descriptor.needs_profile and client.config:
        profile = settings.source.parent / "clients" / client.name / client.config
        transport = set(profile_transport_endpoints(descriptor, profile))
        for host, port, protocol in profile_gateways(descriptor, profile):
            role = (
                ENDPOINT_ROLE_GATEWAY
                if (host, port, protocol) in transport
                else ENDPOINT_ROLE_IDENTITY
            )
            for address in _addresses(host, resolver):
                endpoints.append(Endpoint(address, port, protocol, role))
    else:
        host, port, protocol = configured_endpoint(
            descriptor, client.driver_options
        )
        for address in _addresses(host, resolver):
            endpoints.append(Endpoint(address, port, protocol))
    unique: list[Endpoint] = []
    for endpoint in endpoints:
        if endpoint not in unique:
            unique.append(endpoint)
    return tuple(unique[:MAX_ENDPOINTS])


def _addresses(host: str, resolver: Callable[[str], Sequence[str]]) -> tuple[str, ...]:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return tuple(resolver(host))
    return (host,)


def prepare_runtime_configuration(
    settings: Settings,
    client: Client,
    resolver: Callable[[str], Sequence[str]] = resolve_host,
) -> list[str]:
    """Regenerate the ignored runtime artefacts immediately before a container starts.

    Everything the container mounts or is started from is derived, so all of it is
    written here from current sources rather than trusted from whenever `gen` last
    ran. A start therefore reflects the profile, the driver descriptor and the
    Compose template as they are now, and a generated tree that is missing or stale
    is no longer something the operator has to repair by hand.

    Endpoints are resolved here rather than at generation time because the firewall
    must open holes for the addresses that are current *now*.
    """
    destination = write_client_runtime(settings, client) / "config"
    # One answer per name, shared by the runtime profile, the kill switch and the
    # transport record: two lookups of a round-robin name could give the profile
    # an address the kill switch never opened.
    answers: dict[str, tuple[str, ...]] = {}

    def remembered(host: str) -> tuple[str, ...]:
        if host not in answers:
            answers[host] = tuple(resolver(host))
        return answers[host]

    warnings = list(prepare_openvpn_runtime_profile(settings, client, remembered))
    endpoints = resolve_endpoints(settings, client, remembered)
    if not endpoints:
        raise TunnelBoardError(
            f"no VPN endpoint could be resolved for {client.name}; the kill switch "
            "would have nothing to allow"
        )
    write_driver_config(destination, client, endpoints)
    write_runtime_record(settings, client, remembered)
    return warnings


# --------------------------------------------------------------- observation


@dataclass(frozen=True)
class DriverStatus:
    """A driver observation as the host sees it, plus why it may be absent."""

    observation: Observation | None
    error: str | None = None

    @property
    def reachable(self) -> bool:
        return self.observation is not None

    def to_dict(self) -> dict[str, Any]:
        if self.observation is None:
            return {"reachable": False, "error": self.error}
        return {"reachable": True, "error": None, **self.observation.to_dict()}


class TunnelAdapter:
    """Invokes the versioned driver commands through the container runtime."""

    def __init__(
        self,
        runner: Runner = run_command,
        runtime_resolver: Callable[[str], RuntimeAdapter] = resolve_runtime,
        release_image_ids: Mapping[str, str | tuple[str, ...]] | None = None,
    ) -> None:
        self.runner = runner
        self.runtime_resolver = runtime_resolver
        self.release_image_ids = (
            dict(release_image_ids) if release_image_ids is not None else None
        )
        self.clock = time.monotonic
        self._runtime_memo: tuple[str, float, RuntimeAdapter] | None = None
        self._runtime_memo_lock = threading.Lock()

    def _runtime(self, settings: Settings) -> RuntimeAdapter:
        """The runtime for a driver command, reused for a few seconds."""
        preference = settings.container_runtime
        with self._runtime_memo_lock:
            memo = self._runtime_memo
            if (
                memo is not None
                and memo[0] == preference
                and 0 <= self.clock() - memo[1] < RUNTIME_REUSE_SECONDS
            ):
                return memo[2]
        runtime = self.runtime_resolver(preference)
        with self._runtime_memo_lock:
            self._runtime_memo = (preference, self.clock(), runtime)
        return runtime

    def forget_runtime(self) -> None:
        with self._runtime_memo_lock:
            self._runtime_memo = None

    def _identify(
        self, settings: Settings, client: Client, runtime: RuntimeAdapter
    ):
        """Refuse to speak to a container that is not the one we started.

        A container name is not proof of anything: whatever can reach the daemon
        can create `tunnelboard-<client>`. This matters most one line below, where a
        credential is piped into `exec` — doing that to somebody else's container
        would hand it to them.
        """
        name = f"tunnelboard-{client.name}"
        result = self.runner(runtime.inspect_command(name))
        if result.returncode != 0:
            return identify_container(name, None, None, None)
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError:
            return identify_container(name, None, None, None)
        expected = accepted_image_ids(
            client.driver,
            record_store(settings.source.parent),
            self.release_image_ids,
        )
        image = document.get("image") if isinstance(document, dict) else None
        labels = document.get("labels") if isinstance(document, dict) else None
        return identify_container(
            name, labels, image if isinstance(image, str) and image else None, expected
        )

    def _exec(
        self,
        settings: Settings,
        client: Client,
        command: Sequence[str],
        *,
        stdin: str | None = None,
        timeout: float = STATUS_TIMEOUT,
        runtime: RuntimeAdapter | None = None,
        identified: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run one driver command inside the connection's container.

        `identified` skips the identity inspection only when the caller has just
        identified this container as ours from the same runtime; it is accepted for
        the read-only status command alone, never for one that carries input.
        """
        runtime = runtime or self._runtime(settings)
        if not identified or stdin is not None:
            identity = self._identify(settings, client, runtime)
            if not identity.ours:
                raise TunnelBoardError(
                    identity.reason or "the container could not be identified"
                )
        arguments = runtime.exec_command(
            f"tunnelboard-{client.name}",
            [DRIVER_ENTRYPOINT, *command],
            False,
            attach_stdin=stdin is not None,
        )
        return self.runner(arguments, stdin=stdin, timeout=timeout)

    def status(
        self,
        settings: Settings,
        client: Client,
        *,
        runtime: RuntimeAdapter | None = None,
        identified: bool = False,
    ) -> DriverStatus:
        """Ask the running driver what it is doing. Bounded, typed JSON only.

        An observation that already resolved the runtime and identified the
        container passes both, so a poll costs one `exec` per running connection.
        """
        try:
            result = self._exec(
                settings,
                client,
                [COMMAND_STATUS, "--json"],
                runtime=runtime,
                identified=identified,
            )
        except TunnelBoardError as error:
            return DriverStatus(None, str(error))
        if result.returncode != 0:
            if runtime is None:
                self.forget_runtime()
            return DriverStatus(
                None,
                _sanitize(result.stderr or result.stdout)
                or "the driver did not answer on its control socket",
            )
        try:
            observation = Observation.from_dict(json.loads(result.stdout))
        except (json.JSONDecodeError, ContractError, TypeError) as error:
            # A driver whose wire format this build does not implement is refused
            # rather than degraded into a guess.
            return DriverStatus(None, f"the driver returned an unusable status: {error}")
        return DriverStatus(observation)

    def stopped(self, settings: Settings, client: Client) -> bool:
        """Whether the runtime itself reports that this container has ended."""
        try:
            runtime = self._runtime(settings)
        except TunnelBoardError:
            return False
        result = self.runner(runtime.inspect_command(f"tunnelboard-{client.name}"))
        try:
            document = json.loads(result.stdout) if result.returncode == 0 else None
        except json.JSONDecodeError:
            return False
        state = document.get("state") if isinstance(document, dict) else None
        return isinstance(state, dict) and state.get("Status") in {"exited", "dead"}

    def routes(self, settings: Settings, client: Client) -> object:
        """Read the offered-route list from a verified container.

        The command takes no arguments and no stdin. The returned document is
        untrusted: the caller validates and re-normalizes every value.
        """
        result = self._exec(settings, client, [COMMAND_ROUTES, "--json"])
        if result.returncode != 0:
            raise TunnelBoardError("the driver did not return its offered routes")
        if len(result.stdout) > MAX_ROUTES_DOCUMENT_BYTES:
            raise TunnelBoardError("the offered routes document is too large")
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise TunnelBoardError("the offered routes document is not JSON") from error

    def submit_auth(
        self,
        settings: Settings,
        client: Client,
        challenge_id: str,
        fields: Mapping[str, str],
    ) -> None:
        """Deliver the operator's answer on stdin, in memory only.

        Never an argument: an argument list is readable through `/proc` and lands in
        every diagnostic that records a command line. The body is never echoed back
        and never logged.
        """
        if not fields:
            raise TunnelBoardError("an authentication response cannot be empty")
        payload = json.dumps({name: str(value) for name, value in fields.items()})
        result = self._exec(
            settings,
            client,
            # Joined: a random identifier may start with a dash, which the driver's
            # parser would otherwise read as another option.
            [COMMAND_AUTH_SUBMIT, f"--challenge={challenge_id}"],
            stdin=payload,
            timeout=AUTH_TIMEOUT,
        )
        del payload
        if result.returncode != 0:
            raise _driver_auth_error(
                result, "the driver rejected the authentication response"
            )

    def cancel_auth(self, settings: Settings, client: Client, challenge_id: str) -> None:
        result = self._exec(
            settings, client, [COMMAND_AUTH_CANCEL, f"--challenge={challenge_id}"]
        )
        if result.returncode != 0:
            raise _driver_auth_error(result, "the driver could not cancel the sign-in")

    def stop(self, settings: Settings, client: Client) -> None:
        """Ask the driver to close the endpoint and stop the tunnel, in that order."""
        with contextlib.suppress(TunnelBoardError):
            self._exec(settings, client, [COMMAND_STOP])

    def sign_in_url(self, client: Client) -> str | None:
        """Build the gateway sign-in URL, for a driver that cannot build its own.

        Some drivers supply the address themselves, because only they know what it
        must contain — an OAuth authorize URL embeds a PKCE challenge the driver
        generated. Those arrive on the challenge and this is not consulted. This
        covers the other case, where the address is derivable from configuration the
        host already holds and nothing vendor-specific has to be scraped.
        """
        if client.authentication is not AuthMethod.SAML:
            return None
        gateway = str(client.driver_options.get("gateway", "")).strip()
        if not gateway:
            return None
        try:
            host = endpoint_host(gateway, "driver_config.gateway")
            port = endpoint_port(
                client.driver_options.get("port"), DEFAULT_FORTINET_PORT, "driver_config.port"
            )
        except TunnelBoardError:
            return None
        return f"https://{url_host(host)}:{port}/remote/saml/start?redirect=1"


def interactive_sign_in_lock() -> threading.Lock:
    """The host-wide serialisation for interactive sign-ins. See the note above."""
    return _interactive_sign_in


def container_status_from_driver(observation: Observation) -> str:
    """Map the driver's state onto the status the dashboard already renders."""
    if observation.healthy:
        return "connected"
    if observation.state in {TunnelState.STARTING, TunnelState.CONNECTING}:
        return "connecting"
    if observation.state is TunnelState.AUTH_REQUIRED:
        return "auth_required"
    if observation.state is TunnelState.FAILED:
        return "failed"
    if observation.state in {TunnelState.STOPPED, TunnelState.STOPPING}:
        return "stopped"
    # Connected but without a live kill switch or an accepting endpoint is degraded,
    # not connected. That distinction is the whole reason `healthy` is a conjunction.
    return "degraded"


def operator_message(observation: Observation) -> str:
    """A sanitized, stable explanation of a fault, built from the driver's error code.

    Only a fault has one. A driver's `message` is prose about whatever it is doing,
    and "Tunnel established" is one of those: returning it here put a healthy
    connection's own good news into a field called `error`, which the interface
    renders in red under a green badge.
    """
    if observation.error_code is ErrorCode.NONE:
        return ""
    explanations = {
        ErrorCode.CONFIG_INVALID: "The driver configuration was rejected.",
        ErrorCode.ENDPOINT_UNREACHABLE: "The VPN endpoint could not be reached.",
        ErrorCode.CERTIFICATE_REJECTED: "The gateway certificate was not trusted.",
        ErrorCode.CREDENTIALS_REJECTED: "The gateway rejected the sign-in.",
        ErrorCode.AUTH_TIMEOUT: "The sign-in was not completed in time.",
        ErrorCode.AUTH_CANCELLED: "The sign-in was cancelled.",
        ErrorCode.TUNNEL_SETUP_FAILED: "The tunnel could not be established.",
        ErrorCode.TUNNEL_LOST: "The established tunnel was lost.",
        ErrorCode.KILLSWITCH_FAILED: (
            "The kill switch is no longer active, so the local endpoint was closed."
        ),
        ErrorCode.PROXY_FAILED: "The local SOCKS5 endpoint could not be opened.",
        ErrorCode.VENDOR_PROCESS_FAILED: "The tunnel client stopped responding.",
        ErrorCode.UNSUPPORTED_PROFILE: "This driver cannot run the supplied profile.",
        ErrorCode.INTERNAL: "The driver failed unexpectedly.",
    }
    return explanations.get(observation.error_code, "The driver failed unexpectedly.")


def _driver_auth_error(
    result: subprocess.CompletedProcess[str], fallback: str
) -> TunnelBoardError:
    """A refused sign-in request, carrying the driver's code when it is known."""
    detail = _sanitize(result.stderr or result.stdout) or fallback
    operator_message = (
        Message(detail, {}) if detail in DRIVER_AUTH_ERROR_CODES else None
    )
    return TunnelBoardError(detail, operator_message=operator_message)


def _sanitize(value: str | None) -> str:
    text = " ".join((value or "").replace("\x00", "").split())
    if not text:
        return ""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return text[:500]
    if isinstance(document, dict) and isinstance(document.get("code"), str):
        return str(document["code"])[:128]
    return text[:500]
