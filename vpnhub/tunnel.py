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
import re
import shlex
import socket
import subprocess
import threading
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from vpnhub_tunnel_contract import (
    COMMAND_AUTH_CANCEL,
    COMMAND_AUTH_SUBMIT,
    COMMAND_STATUS,
    COMMAND_STOP,
    DRIVER_ENTRYPOINT,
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
from .drivers import DriverDescriptor
from .errors import VpnHubError
from .images import identify_container, record_store
from .runtime import RuntimeAdapter, resolve_runtime


DEFAULT_OPENVPN_PORT = 1194
DEFAULT_FORTINET_PORT = 443
# Azure point-to-site gateways are OpenVPN over TCP 443, from `<transportprotocol>`
# in the client configuration package.
DEFAULT_AZURE_PORT = 443
AZURE_FQDN_RE = re.compile(r"<fqdn>(.*?)</fqdn>", re.S)
AZURE_PROTOCOL_RE = re.compile(r"<transportprotocol>(.*?)</transportprotocol>", re.S)
AZURE_TENANT_RE = re.compile(r"<tenant>(.*?)</tenant>", re.S)
STATUS_TIMEOUT = 15.0
AUTH_TIMEOUT = 30.0
MAX_ADDRESSES_PER_HOST = 8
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
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(arguments), 124, "", "timed out")
    except OSError as error:
        return subprocess.CompletedProcess(list(arguments), 127, "", str(error))


# --------------------------------------------------------------- endpoints


def resolve_host(hostname: str) -> tuple[str, ...]:
    """Resolve one endpoint name, preferring broadly supported IPv4 addresses."""
    try:
        results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise VpnHubError(f"could not resolve VPN endpoint {hostname!r}: {error}") from error
    addresses: list[str] = []
    for result in results:
        address = result[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise VpnHubError(f"could not resolve VPN endpoint {hostname!r}")
    return tuple(
        sorted(addresses, key=lambda item: ipaddress.ip_address(item).version)
    )[:MAX_ADDRESSES_PER_HOST]


def profile_endpoints(profile: Path) -> tuple[tuple[str, int, str], ...]:
    """Read every `remote` from an OpenVPN profile, as host, port and protocol."""
    try:
        text = profile.read_text(encoding="utf-8-sig")
    except FileNotFoundError as error:
        raise VpnHubError(f"OpenVPN profile not found: {profile}") from error
    found: list[tuple[str, int, str]] = []
    inline = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("<") and not stripped.startswith("</") and stripped.endswith(">"):
            inline = True
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            inline = False
            continue
        if inline or not stripped or stripped.startswith(("#", ";")):
            continue
        try:
            parts = shlex.split(stripped, comments=False, posix=True)
        except ValueError:
            continue
        if len(parts) >= 2 and parts[0].lower() == "remote":
            port = DEFAULT_OPENVPN_PORT
            if len(parts) >= 3 and parts[2].isdigit():
                port = int(parts[2])
            protocol = parts[3].lower() if len(parts) >= 4 else "udp"
            found.append((parts[1], port, "tcp" if protocol.startswith("tcp") else "udp"))
    if not found:
        raise VpnHubError(f"OpenVPN profile has no remote directive: {profile}")
    return tuple(found)


def azure_endpoints(profile: Path) -> tuple[tuple[str, int, str], ...]:
    """Read the VPN gateway and Entra token service from an Azure profile."""
    try:
        raw = profile.read_text(encoding="utf-8-sig")
    except FileNotFoundError as error:
        raise VpnHubError(f"Azure profile not found: {profile}") from error
    match = AZURE_FQDN_RE.search(raw)
    if not match or not match.group(1).strip():
        raise VpnHubError(f"Azure profile has no <fqdn>: {profile}")
    protocol = AZURE_PROTOCOL_RE.search(raw)
    transport = (protocol.group(1).strip().lower() if protocol else "tcp")
    tenant = AZURE_TENANT_RE.search(raw)
    if not tenant or not tenant.group(1).strip():
        raise VpnHubError(f"Azure profile has no <tenant>: {profile}")
    identity = urllib.parse.urlsplit(tenant.group(1).strip())
    try:
        identity_port = identity.port or 443
    except ValueError as error:
        raise VpnHubError(f"Azure profile has an invalid <tenant>: {profile}") from error
    if (
        identity.scheme.lower() != "https"
        or not identity.hostname
        or identity.username is not None
        or identity.password is not None
    ):
        raise VpnHubError(f"Azure profile has an invalid <tenant>: {profile}")
    return (
        (
            match.group(1).strip(),
            DEFAULT_AZURE_PORT,
            "tcp" if transport.startswith("tcp") else "udp",
        ),
        (identity.hostname, identity_port, "tcp"),
    )


def azure_endpoint(profile: Path) -> tuple[str, int, str]:
    """Return the Azure VPN gateway, retained for callers needing only that value."""
    return azure_endpoints(profile)[0]


def profile_gateways(
    descriptor: DriverDescriptor, profile: Path
) -> tuple[tuple[str, int, str], ...]:
    """Read the endpoints a driver's own profile format declares.

    Which reader applies is declared by the format, not decided by the driver name,
    and the same reader is used when the profile is imported and when the kill
    switch is rendered. A profile that names no gateway is rejected by both.
    """
    if descriptor.profile_format == "openvpn":
        return profile_endpoints(profile)
    return azure_endpoints(profile)


def resolve_endpoints(
    settings: Settings,
    client: Client,
    resolver: Callable[[str], Sequence[str]] = resolve_host,
) -> tuple[Endpoint, ...]:
    """Resolve the addresses the driver's kill switch may open a hole for.

    The host does this so the container can install a default-deny policy before it
    has any way to resolve a name. Without it the driver would need a pre-tunnel DNS
    hole, which is a wider policy than it should ever run with.

    Where the endpoint is read from is declared by the driver's profile format, not
    decided by its name here.
    """
    descriptor = client.descriptor
    endpoints: list[Endpoint] = []
    if descriptor.needs_profile and client.config:
        profile = settings.source.parent / "clients" / client.name / client.config
        for host, port, protocol in profile_gateways(descriptor, profile):
            for address in _addresses(host, resolver):
                endpoints.append(Endpoint(address, port, protocol))
    else:
        gateway = str(client.driver_options.get("gateway", "")).strip()
        if not gateway:
            raise VpnHubError(f"client {client.name} has no configured gateway")
        raw_port = client.driver_options.get("port", DEFAULT_FORTINET_PORT)
        port = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) else DEFAULT_FORTINET_PORT
        for address in _addresses(gateway, resolver):
            endpoints.append(Endpoint(address, port, "tcp"))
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
    warnings = list(prepare_openvpn_runtime_profile(settings, client))
    endpoints = resolve_endpoints(settings, client, resolver)
    if not endpoints:
        raise VpnHubError(
            f"no VPN endpoint could be resolved for {client.name}; the kill switch "
            "would have nothing to allow"
        )
    write_driver_config(destination, client, endpoints)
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
    ) -> None:
        self.runner = runner
        self.runtime_resolver = runtime_resolver

    def _identify(
        self, settings: Settings, client: Client, runtime: RuntimeAdapter
    ):
        """Refuse to speak to a container that is not the one we started.

        A container name is not proof of anything: whatever can reach the daemon
        can create `vpnhub-<client>`. This matters most one line below, where a
        credential is piped into `exec` — doing that to somebody else's container
        would hand it to them.
        """
        name = f"vpnhub-{client.name}"
        result = self.runner(runtime.inspect_command(name))
        if result.returncode != 0:
            return identify_container(name, None, None, None)
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError:
            return identify_container(name, None, None, None)
        trusted, _ = record_store(settings.source.parent).recorded(client.driver)
        image = document.get("image") if isinstance(document, dict) else None
        labels = document.get("labels") if isinstance(document, dict) else None
        return identify_container(
            name, labels, image if isinstance(image, str) and image else None, trusted
        )

    def _exec(
        self,
        settings: Settings,
        client: Client,
        command: Sequence[str],
        *,
        stdin: str | None = None,
        timeout: float = STATUS_TIMEOUT,
    ) -> subprocess.CompletedProcess[str]:
        runtime = self.runtime_resolver(settings.container_runtime)
        identity = self._identify(settings, client, runtime)
        if not identity.ours:
            raise VpnHubError(identity.reason or "the container could not be identified")
        arguments = runtime.exec_command(
            f"vpnhub-{client.name}",
            [DRIVER_ENTRYPOINT, *command],
            False,
            attach_stdin=stdin is not None,
        )
        return self.runner(arguments, stdin=stdin, timeout=timeout)

    def status(self, settings: Settings, client: Client) -> DriverStatus:
        """Ask the running driver what it is doing. Bounded, typed JSON only."""
        try:
            result = self._exec(settings, client, [COMMAND_STATUS, "--json"])
        except VpnHubError as error:
            return DriverStatus(None, str(error))
        if result.returncode != 0:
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
            raise VpnHubError("an authentication response cannot be empty")
        payload = json.dumps({name: str(value) for name, value in fields.items()})
        result = self._exec(
            settings,
            client,
            [COMMAND_AUTH_SUBMIT, "--challenge", challenge_id],
            stdin=payload,
            timeout=AUTH_TIMEOUT,
        )
        del payload
        if result.returncode != 0:
            raise VpnHubError(
                _sanitize(result.stderr or result.stdout)
                or "the driver rejected the authentication response"
            )

    def cancel_auth(self, settings: Settings, client: Client, challenge_id: str) -> None:
        result = self._exec(
            settings, client, [COMMAND_AUTH_CANCEL, "--challenge", challenge_id]
        )
        if result.returncode != 0:
            raise VpnHubError(
                _sanitize(result.stderr or result.stdout)
                or "the driver could not cancel the sign-in"
            )

    def stop(self, settings: Settings, client: Client) -> None:
        """Ask the driver to close the endpoint and stop the tunnel, in that order."""
        with contextlib.suppress(VpnHubError):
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
        port = client.driver_options.get("port", DEFAULT_FORTINET_PORT)
        if not isinstance(port, int) or isinstance(port, bool):
            port = DEFAULT_FORTINET_PORT
        return f"https://{gateway}:{port}/remote/saml/start?redirect=1"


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
    explanation = explanations.get(observation.error_code)
    if explanation and observation.message:
        return f"{explanation} {observation.message}"
    return explanation or observation.message


def _sanitize(value: str | None) -> str:
    text = " ".join((value or "").replace("\x00", "").split())
    if not text:
        return ""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return text[:500]
    if isinstance(document, dict) and document.get("error"):
        return str(document["error"])[:500]
    return text[:500]
