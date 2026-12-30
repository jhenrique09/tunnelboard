# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read-only, staged diagnosis of one operator-supplied destination."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
import threading
import time
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Protocol, Sequence
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from .containers import ContainerObservation, ContainerService
from .core import (
    Client,
    Settings,
    build_sing_box_config,
    clash_api_headers,
    client_routing_domains,
)
from .errors import TunnelBoardError
from .network_probes import dns_query_via_socks_endpoint, socks5_connect
from .route_apply import client_config_slice
from .routing_service import routing_service_config_sha256


MAX_DESTINATION_BYTES = 2_048
MAX_MESSAGE_ARGUMENT_LENGTH = 128
MAX_CNAME_RESULTS = 16
MAX_CONTROLLER_BYTES = 256 * 1_024
MAX_CONTROLLER_RECORDS = 256
DEFAULT_STAGE_TIMEOUT = 3.0
DEFAULT_OVERALL_TIMEOUT = 18.0

InputKind = Literal["domain", "ip", "url"]
StageStatus = Literal["passed", "failed", "blocked", "warning", "not_run"]
EvidenceKind = Literal["configured", "installed", "observed"]
DiagnosticOutcome = Literal["reachable", "degraded", "unreachable", "inconclusive"]
ActionKind = Literal[
    "open_route_editor",
    "apply_routes",
    "open_connection",
    "open_routing_setup",
    "retry",
    "open_advanced_diagnostics",
]


@dataclass(frozen=True)
class DestinationSpec:
    input_kind: InputKind
    host: str
    port: int | None
    scheme: str | None
    display_target: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    @property
    def host_is_address(self) -> bool:
        """Whether the host is an IP literal, whatever form the input took.

        ``input_kind`` records the input form: ``http://10.20.0.5:8080/`` is a
        ``url`` whose host is an address, routed by CIDR and never resolved.
        """
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True


@dataclass(frozen=True)
class DiagnosticAction:
    kind: ActionKind
    client: str | None = None
    route_kind: str | None = None
    route_value: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {key: value for key, value in asdict(self).items() if value is not None}


@dataclass(frozen=True)
class DiagnosticStage:
    id: str
    status: StageStatus
    message_code: str
    message_arguments: Mapping[str, str | int | bool]
    evidence: EvidenceKind
    next_action: DiagnosticAction | None = None
    elapsed_ms: int | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "id": self.id,
            "status": self.status,
            "message_code": self.message_code,
            "message_arguments": dict(self.message_arguments),
            "evidence": self.evidence,
            "next_action": self.next_action.to_dict() if self.next_action else None,
            "elapsed_ms": self.elapsed_ms,
        }
        return result


@dataclass(frozen=True)
class DestinationDiagnosis:
    destination: DestinationSpec
    selected_client: str
    owner_client: str | None
    outcome: DiagnosticOutcome
    stages: tuple[DiagnosticStage, ...]
    primary_action: DiagnosticAction | None

    def to_dict(self) -> dict[str, object]:
        return {
            "destination": self.destination.to_dict(),
            "selected_client": self.selected_client,
            "owner_client": self.owner_client,
            "outcome": self.outcome,
            "stages": [stage.to_dict() for stage in self.stages],
            "primary_action": self.primary_action.to_dict() if self.primary_action else None,
        }


@dataclass(frozen=True)
class RouteOwnership:
    client: Client | None
    match: str


@dataclass(frozen=True)
class InstalledRouteState:
    state: Literal["current", "missing", "drifted"]


@dataclass(frozen=True)
class DnsProbeResult:
    category: Literal["answered", "no_records"]
    address_count: int
    cnames: tuple[str, ...] = ()


@dataclass(frozen=True)
class HostDnsResult:
    address_count: int
    addresses: tuple[str, ...] = ()


class HostConnection(Protocol):
    def close(self) -> None: ...


@dataclass(frozen=True)
class ControllerObservation:
    state: Literal["matched", "missing", "ambiguous", "wrong_outbound", "unavailable"]
    outbound: str | None = None


class RouteIntentInspector(Protocol):
    def inspect(self, settings: Settings, destination: DestinationSpec) -> RouteOwnership: ...


class InstalledRouteInspector(Protocol):
    def inspect(self, settings: Settings, client: Client) -> InstalledRouteState: ...


class ConnectionInspector(Protocol):
    def inspect(self, settings: Settings, client: Client) -> ContainerObservation: ...


class SocksProbe(Protocol):
    def dns(self, client: Client, hostname: str, timeout: float) -> DnsProbeResult: ...
    def tcp(self, client: Client, host: str, port: int, timeout: float) -> None: ...


class HostProbe(Protocol):
    def dns(self, hostname: str, timeout: float) -> HostDnsResult: ...
    def tcp(self, host: str, port: int, timeout: float) -> HostConnection: ...


class ObservedPathInspector(Protocol):
    def snapshot(self, settings: Settings, timeout: float) -> frozenset[str]: ...
    def correlate(
        self,
        settings: Settings,
        destination: DestinationSpec,
        expected_outbound: str,
        previous: frozenset[str],
        started_at: float,
        timeout: float,
    ) -> ControllerObservation: ...


def _domain(value: str) -> str:
    try:
        ascii_value = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise TunnelBoardError("Destination domain is invalid") from error
    labels = ascii_value.split(".")
    if (
        not ascii_value
        or len(ascii_value) > 253
        or len(labels) < 2
        or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(character.isalnum() or character == "-" for character in label)
            for label in labels
        )
    ):
        raise TunnelBoardError("Destination domain is invalid")
    return ascii_value


def _port(value: object) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise TunnelBoardError("Destination port must be between 1 and 65535")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise TunnelBoardError("Destination port must be between 1 and 65535") from error
    if str(parsed) != str(value).strip() or not 1 <= parsed <= 65_535:
        raise TunnelBoardError("Destination port must be between 1 and 65535")
    return parsed


def parse_destination(value: str, port: object = None) -> DestinationSpec:
    if not isinstance(value, str):
        raise TunnelBoardError("Destination must be text")
    candidate = value.strip()
    if (
        not candidate
        or len(candidate.encode("utf-8")) > MAX_DESTINATION_BYTES
        or any(ord(character) < 32 or ord(character) == 127 for character in candidate)
    ):
        raise TunnelBoardError("Destination is invalid")
    supplied_port = _port(port)
    if "://" in candidate:
        try:
            parsed = urlsplit(candidate)
            parsed_port = parsed.port
        except ValueError as error:
            raise TunnelBoardError("Destination URL has an invalid or ambiguous port") from error
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise TunnelBoardError("Destination URL must use HTTP or HTTPS")
        if parsed.username is not None or parsed.password is not None:
            raise TunnelBoardError("Credentials are not accepted in a destination URL")
        if supplied_port is not None:
            raise TunnelBoardError("A separate port is not accepted with a destination URL")
        host = _normalize_host(parsed.hostname)
        scheme = parsed.scheme.lower()
        resolved_port = parsed_port or (443 if scheme == "https" else 80)
        display_host = f"[{host}]" if ":" in host else host
        default_port = 443 if scheme == "https" else 80
        suffix = f":{resolved_port}" if resolved_port != default_port else ""
        return DestinationSpec("url", host, resolved_port, scheme, f"{scheme}://{display_host}{suffix}")
    if candidate.startswith("[") or candidate.endswith("]"):
        raise TunnelBoardError("Bracketed addresses are accepted only in HTTP or HTTPS URLs")
    if ":" in candidate:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError as error:
            raise TunnelBoardError("Destination ports must use the separate port field") from error
        return DestinationSpec("ip", str(address), supplied_port, None, str(address))
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        host = _domain(candidate)
        return DestinationSpec("domain", host, supplied_port, None, host)
    return DestinationSpec("ip", str(address), supplied_port, None, str(address))


def _normalize_host(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return _domain(value)


class DefaultRouteIntentInspector:
    def inspect(self, settings: Settings, destination: DestinationSpec) -> RouteOwnership:
        if not destination.host_is_address:
            host = destination.host
            for client in settings.clients:
                for alias in client.aliases:
                    if alias.name == host:
                        return RouteOwnership(client, "alias")
            for client in settings.clients:
                domains = client_routing_domains(client)
                if host in domains:
                    return RouteOwnership(client, "exact_domain")
                if any(
                    pattern.startswith("*.") and host.endswith(f".{pattern[2:]}")
                    for pattern in domains
                ):
                    return RouteOwnership(client, "wildcard_domain")
            return RouteOwnership(None, "direct")
        address = ipaddress.ip_address(destination.host)
        matches = [
            (network.prefixlen, client)
            for client in settings.clients
            for network in client.subnets
            if network.version == address.version and address in network
        ]
        if matches:
            _, owner = max(matches, key=lambda item: item[0])
            return RouteOwnership(owner, "ip_route")
        return RouteOwnership(None, "private_direct" if address.is_private else "direct")


class DefaultInstalledRouteInspector:
    def inspect(self, settings: Settings, client: Client) -> InstalledRouteState:
        desired = client_config_slice(build_sing_box_config(settings), client)
        try:
            installed_document = json.loads(settings.install_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return InstalledRouteState("missing")
        installed = client_config_slice(installed_document, client)
        if desired == installed:
            return InstalledRouteState("current")
        return InstalledRouteState("drifted")


class DefaultConnectionInspector:
    def __init__(self, containers: ContainerService) -> None:
        self.containers = containers

    def inspect(self, settings: Settings, client: Client) -> ContainerObservation:
        return self.containers.inspect(settings, client)


class DefaultSocksProbe:
    def dns(self, client: Client, hostname: str, timeout: float) -> DnsProbeResult:
        if not client.internal_dns:
            return DnsProbeResult("no_records", 0)
        addresses: list[str] = []
        cnames: list[str] = []
        failures: list[Exception] = []
        for query_type in (1, 28):
            try:
                found, found_cnames = dns_query_via_socks_endpoint(
                    client.socks_port,
                    client.internal_dns,
                    hostname,
                    query_type,
                    timeout=max(0.05, timeout / 2),
                )
                addresses.extend(found)
                cnames.extend(found_cnames)
            except (OSError, TunnelBoardError) as error:
                failures.append(error)
        if failures and len(failures) == 2:
            raise TunnelBoardError("Container DNS query failed") from failures[0]
        unique_addresses = tuple(dict.fromkeys(addresses))
        unique_cnames = tuple(dict.fromkeys(cnames))[:MAX_CNAME_RESULTS]
        # A CNAME chain that ends without an address cannot be connected to.
        return DnsProbeResult(
            "answered" if unique_addresses else "no_records",
            len(unique_addresses),
            unique_cnames,
        )

    def tcp(self, client: Client, host: str, port: int, timeout: float) -> None:
        with socks5_connect(client.socks_port, host, port, timeout=timeout):
            return


class SocketHostConnection:
    def __init__(self, stream: socket.socket) -> None:
        self.stream = stream

    def close(self) -> None:
        self.stream.close()


class DefaultHostProbe:
    def dns(self, hostname: str, timeout: float) -> HostDnsResult:
        # getaddrinfo cannot be cancelled. A daemon thread lets a lookup that
        # outlives its timeout finish on its own without holding interpreter exit,
        # which a ThreadPoolExecutor worker would.
        outcome: dict[str, Any] = {}
        finished = threading.Event()

        def lookup() -> None:
            try:
                outcome["answers"] = socket.getaddrinfo(
                    hostname, None, 0, socket.SOCK_STREAM
                )
            except Exception as error:  # reported to the waiting caller
                outcome["error"] = error
            finally:
                finished.set()

        threading.Thread(target=lookup, name="destination-dns", daemon=True).start()
        if not finished.wait(timeout):
            raise TunnelBoardError("Host DNS resolution timed out")
        error = outcome.get("error")
        if isinstance(error, (OSError, socket.gaierror)):
            raise TunnelBoardError("Host DNS resolution failed") from error
        if error is not None:
            raise error
        answers = outcome.get("answers") or []
        addresses = {answer[4][0] for answer in answers if answer[4]}
        bounded = tuple(sorted(addresses))[:32]
        return HostDnsResult(len(bounded), bounded)

    def tcp(self, host: str, port: int, timeout: float) -> HostConnection:
        try:
            return SocketHostConnection(socket.create_connection((host, port), timeout=timeout))
        except OSError as error:
            raise TunnelBoardError("Host TCP connection failed") from error


def _controller_url(settings: Settings) -> str:
    host, port = settings.clash_api.rsplit(":", 1)
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise TunnelBoardError("Controller is not bound to loopback")
    rendered_host = f"[{host}]" if ":" in host else host
    return f"http://{rendered_host}:{int(port)}/connections"


class ClashObservedPathInspector:
    """Read only the bounded connection view exposed by the pinned sing-box controller."""

    def _records(self, settings: Settings, timeout: float) -> tuple[dict[str, Any], ...]:
        request = Request(
            _controller_url(settings),
            headers={"Accept": "application/json", **clash_api_headers(settings)},
        )
        try:
            with build_opener(ProxyHandler({})).open(request, timeout=timeout) as response:
                encoded = response.read(MAX_CONTROLLER_BYTES + 1)
        except (OSError, URLError, ValueError) as error:
            raise TunnelBoardError("Controller observation is unavailable") from error
        if len(encoded) > MAX_CONTROLLER_BYTES:
            raise TunnelBoardError("Controller response exceeds the diagnostic limit")
        try:
            document = json.loads(encoded)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise TunnelBoardError("Controller response is invalid") from error
        connections = document.get("connections") if isinstance(document, dict) else None
        if not isinstance(connections, list):
            raise TunnelBoardError("Controller response is invalid")
        return tuple(item for item in connections[:MAX_CONTROLLER_RECORDS] if isinstance(item, dict))

    def snapshot(self, settings: Settings, timeout: float) -> frozenset[str]:
        return frozenset(
            str(record.get("id"))
            for record in self._records(settings, timeout)
            if isinstance(record.get("id"), str)
        )

    def correlate(
        self,
        settings: Settings,
        destination: DestinationSpec,
        expected_outbound: str,
        previous: frozenset[str],
        started_at: float,
        timeout: float,
    ) -> ControllerObservation:
        candidates: list[dict[str, Any]] = []
        for record in self._records(settings, timeout):
            identifier = record.get("id")
            metadata = record.get("metadata")
            if not isinstance(identifier, str) or identifier in previous or not isinstance(metadata, dict):
                continue
            try:
                destination_port = int(metadata.get("destinationPort"))
            except (TypeError, ValueError):
                continue
            observed_host = str(metadata.get("host") or metadata.get("destinationIP") or "").lower().rstrip(".")
            if destination_port != destination.port or observed_host != destination.host:
                continue
            if not _record_started_after(record.get("start"), started_at):
                continue
            candidates.append(record)
        if not candidates:
            return ControllerObservation("missing")
        if len(candidates) > 1:
            process_matches = [
                record
                for record in candidates
                if _record_matches_probe_process(record.get("metadata"))
            ]
            if len(process_matches) != 1:
                return ControllerObservation("ambiguous")
            candidates = process_matches
        chains = candidates[0].get("chains")
        bounded = [str(value)[:128] for value in chains[:16]] if isinstance(chains, list) else []
        return chain_observation(bounded, expected_outbound)


def chain_observation(chain: Sequence[str], expected_outbound: str) -> ControllerObservation:
    """Accept a chain only when every hop is the connection's own tunnel path.

    The routed outbound is a selector (``vpn-<name>``) whose members are the
    container's SOCKS5 outbound (``socks-<name>``) and the unavailable page.
    sing-box lists the hops of a connection through it, so the selector alone
    proves nothing: a chain that also names the page, or any other outbound,
    did not reach the tunnel. The check does not depend on the hop order.
    """
    allowed = {expected_outbound}
    if expected_outbound.startswith("vpn-"):
        allowed.add(f"socks-{expected_outbound[4:]}")
    foreign = next((hop for hop in chain if hop not in allowed), None)
    if not chain or expected_outbound not in chain or foreign is not None:
        return ControllerObservation(
            "wrong_outbound", foreign if foreign is not None else (chain[0] if chain else None)
        )
    return ControllerObservation("matched", expected_outbound)


def _record_started_after(value: object, started_at: float) -> bool:
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp() >= started_at - 1.0


def _record_matches_probe_process(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    process_id = value.get("processID")
    if isinstance(process_id, int) and process_id == os.getpid():
        return True
    executable = Path(sys.executable).name.lower()
    process_path = value.get("processPath")
    return (
        isinstance(process_path, str)
        and len(process_path) <= 1_024
        and Path(process_path).name.lower() == executable
    )


class DestinationDiagnosticService:
    def __init__(
        self,
        route_intent: RouteIntentInspector,
        installed_routes: InstalledRouteInspector,
        provider_inspector: Callable[[Settings], object],
        connections: ConnectionInspector,
        socks: SocksProbe,
        host: HostProbe,
        observed_path: ObservedPathInspector,
        *,
        stage_timeout: float = DEFAULT_STAGE_TIMEOUT,
        overall_timeout: float = DEFAULT_OVERALL_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.route_intent = route_intent
        self.installed_routes = installed_routes
        self.provider_inspector = provider_inspector
        self.connections = connections
        self.socks = socks
        self.host = host
        self.observed_path = observed_path
        self.stage_timeout = stage_timeout
        self.overall_timeout = overall_timeout
        self.clock = clock

    def diagnose(
        self,
        settings: Settings,
        selected: Client,
        destination_value: str,
        port: object = None,
        *,
        cancelled: threading.Event | None = None,
    ) -> DestinationDiagnosis:
        cancellation = cancelled or threading.Event()
        started = self.clock()
        deadline = started + self.overall_timeout
        stages: list[DiagnosticStage] = []
        destination = parse_destination(destination_value, port)
        stages.append(self._stage("input", "passed", "diagnostics.stage.input.valid", {}, "configured", started))
        self._check(cancellation, deadline)

        ownership = self.route_intent.inspect(settings, destination)
        owner = ownership.client
        routed_address: str | None = None
        if owner is None and not destination.host_is_address:
            owner, routed_address = self._owner_by_address(settings, destination, deadline)
        if owner is None:
            action = DiagnosticAction(
                "open_route_editor",
                selected.name,
                "ip" if destination.host_is_address else "domain",
                destination.host,
            )
            stages.append(self._instant("configured_ownership", "failed", "diagnostics.stage.ownership.direct", {}, "configured", action))
            return self._result(destination, selected, None, stages, "unreachable")
        mismatch = owner.name != selected.name
        stages.append(self._instant(
            "configured_ownership",
            "warning" if mismatch else "passed",
            "diagnostics.stage.ownership.mismatch" if mismatch else "diagnostics.stage.ownership.vpn",
            {"client": owner.name},
            "configured",
            DiagnosticAction("open_connection", owner.name) if mismatch else None,
        ))
        self._check(cancellation, deadline)

        installed_started = self.clock()
        installed = self.installed_routes.inspect(settings, owner)
        if installed.state != "current":
            stages.append(self._stage(
                "installed_state", "failed",
                "diagnostics.stage.installed.missing" if installed.state == "missing" else "diagnostics.stage.installed.drifted",
                {"client": owner.name}, "installed", installed_started,
                DiagnosticAction("apply_routes", owner.name),
            ))
            return self._result(destination, selected, owner, stages, "unreachable")
        stages.append(self._stage("installed_state", "passed", "diagnostics.stage.installed.current", {"client": owner.name}, "installed", installed_started))
        self._check(cancellation, deadline)

        provider_started = self.clock()
        provider = self.provider_inspector(settings)
        provider_details = getattr(provider, "details", {})
        provider_ready = (
            getattr(provider, "ready", False)
            and provider_details.get("config_sha256") == self._installed_hash(settings.install_path)
            and provider_details.get("tun_ready") is True
            and provider_details.get("controller_ready") is True
            and provider_details.get("endpoint_ready") is True
        )
        if not destination.host_is_address and provider_details.get("resolver_warning_code"):
            provider_ready = False
        if not provider_ready:
            stages.append(self._stage("host_routing_provider", "failed", "diagnostics.stage.provider.not_ready", {}, "installed", provider_started, DiagnosticAction("open_routing_setup")))
            return self._result(destination, selected, owner, stages, "unreachable")
        stages.append(self._stage("host_routing_provider", "passed", "diagnostics.stage.provider.ready", {}, "installed", provider_started))
        self._check(cancellation, deadline)

        connection_started = self.clock()
        observation = self.connections.inspect(settings, owner)
        connection_ready = (
            observation.ours
            and observation.container_running
            and observation.driver_state == "connected"
            and observation.killswitch_active is True
            and observation.socks_reachable
        )
        if not connection_ready:
            stages.append(self._stage("connection", "failed", "diagnostics.stage.connection.not_ready", {"client": owner.name}, "observed", connection_started, DiagnosticAction("open_connection", owner.name)))
            return self._result(destination, selected, owner, stages, "unreachable")
        stages.append(self._stage("connection", "passed", "diagnostics.stage.connection.ready", {"client": owner.name}, "observed", connection_started))
        self._check(cancellation, deadline)

        if not destination.host_is_address:
            if owner.internal_dns:
                dns_started = self.clock()
                try:
                    dns_result = self.socks.dns(owner, destination.host, self._timeout(deadline))
                except (OSError, TunnelBoardError, TimeoutError):
                    stages.append(self._stage("container_dns", "failed", "diagnostics.stage.container_dns.failed", {}, "observed", dns_started, DiagnosticAction("open_advanced_diagnostics", owner.name)))
                    return self._result(destination, selected, owner, stages, "unreachable")
                if dns_result.category != "answered":
                    stages.append(self._stage("container_dns", "failed", "diagnostics.stage.container_dns.empty", {}, "observed", dns_started, DiagnosticAction("open_advanced_diagnostics", owner.name)))
                    return self._result(destination, selected, owner, stages, "unreachable")
                stages.append(self._stage("container_dns", "passed", "diagnostics.stage.container_dns.ready", {"count": dns_result.address_count, "cnames": len(dns_result.cnames)}, "observed", dns_started))
            else:
                stages.append(self._instant("container_dns", "not_run", "diagnostics.stage.container_dns.not_configured", {}, "configured"))
        else:
            stages.append(self._instant("container_dns", "not_run", "diagnostics.stage.dns.not_needed", {}, "configured"))
        self._check(cancellation, deadline)

        if destination.port is None:
            stages.extend([
                self._instant("container_tcp", "not_run", "diagnostics.stage.tcp.port_needed", {}, "configured"),
                self._instant("host_dns", "not_run", "diagnostics.stage.host.not_run", {}, "observed"),
                self._instant("host_tcp", "not_run", "diagnostics.stage.host.not_run", {}, "observed"),
                self._instant("observed_outbound", "not_run", "diagnostics.stage.observed.not_run", {}, "observed"),
            ])
            return self._result(destination, selected, owner, stages, "inconclusive")

        container_tcp_started = self.clock()
        try:
            self.socks.tcp(owner, destination.host, destination.port, self._timeout(deadline))
        except (OSError, TunnelBoardError, TimeoutError):
            stages.append(self._stage("container_tcp", "failed", "diagnostics.stage.container_tcp.failed", {"port": destination.port}, "observed", container_tcp_started, DiagnosticAction("open_advanced_diagnostics", owner.name)))
            return self._result(destination, selected, owner, stages, "unreachable")
        stages.append(self._stage("container_tcp", "passed", "diagnostics.stage.container_tcp.ready", {"port": destination.port}, "observed", container_tcp_started))
        self._check(cancellation, deadline)

        if not destination.host_is_address:
            host_dns_started = self.clock()
            try:
                host_dns = self.host.dns(destination.host, self._timeout(deadline))
                if host_dns.address_count < 1:
                    raise TunnelBoardError("Host DNS returned no addresses")
            except (OSError, TunnelBoardError, TimeoutError):
                stages.append(self._stage("host_dns", "failed", "diagnostics.stage.host_dns.failed", {}, "observed", host_dns_started, DiagnosticAction("retry", owner.name)))
                return self._result(destination, selected, owner, stages, "unreachable")
            stages.append(self._stage("host_dns", "passed", "diagnostics.stage.host_dns.ready", {"count": host_dns.address_count}, "observed", host_dns_started))
        else:
            stages.append(self._instant("host_dns", "not_run", "diagnostics.stage.dns.not_needed", {}, "observed"))
        self._check(cancellation, deadline)

        controller_started = self.clock()
        try:
            previous = self.observed_path.snapshot(settings, self._timeout(deadline))
        except (OSError, TunnelBoardError, TimeoutError):
            previous = frozenset()
            controller_available = False
        else:
            controller_available = True
        host_tcp_started = self.clock()
        host_tcp_started_at = time.time()
        connection: HostConnection | None = None
        try:
            connection = self.host.tcp(destination.host, destination.port, self._timeout(deadline))
        except (OSError, TunnelBoardError, TimeoutError):
            stages.append(self._stage("host_tcp", "failed", "diagnostics.stage.host_tcp.failed_after_container", {"port": destination.port}, "observed", host_tcp_started, DiagnosticAction("retry", owner.name)))
            stages.append(self._instant("observed_outbound", "not_run", "diagnostics.stage.observed.not_run", {}, "observed"))
            return self._result(destination, selected, owner, stages, "unreachable")
        try:
            stages.append(self._stage("host_tcp", "passed", "diagnostics.stage.host_tcp.ready", {"port": destination.port}, "observed", host_tcp_started))
            self._check(cancellation, deadline)
            if not controller_available:
                controller = ControllerObservation("unavailable")
            else:
                try:
                    controller = self.observed_path.correlate(
                        settings, destination, owner.tag, previous, host_tcp_started_at, self._timeout(deadline)
                    )
                    if controller.state == "missing" and routed_address is not None:
                        # Routed by its network, the connection is recorded by address.
                        controller = self.observed_path.correlate(
                            settings,
                            replace(destination, host=routed_address),
                            owner.tag,
                            previous,
                            host_tcp_started_at,
                            self._timeout(deadline),
                        )
                except (OSError, TunnelBoardError, TimeoutError):
                    controller = ControllerObservation("unavailable")
                self._check(cancellation, deadline)
        finally:
            connection.close()

        if controller.state == "matched":
            stages.append(self._stage("observed_outbound", "passed", "diagnostics.stage.observed.confirmed", {"client": owner.name}, "observed", controller_started))
            outcome: DiagnosticOutcome = "degraded" if mismatch else "reachable"
        elif controller.state == "wrong_outbound":
            stages.append(self._stage("observed_outbound", "failed", "diagnostics.stage.observed.wrong", {}, "observed", controller_started, DiagnosticAction("retry", owner.name)))
            outcome = "unreachable"
        else:
            code = "diagnostics.stage.observed.ambiguous" if controller.state == "ambiguous" else "diagnostics.stage.observed.unverified"
            stages.append(self._stage("observed_outbound", "warning", code, {}, "observed", controller_started, DiagnosticAction("retry", owner.name)))
            outcome = "inconclusive"
        return self._result(destination, selected, owner, stages, outcome)

    def _owner_by_address(
        self, settings: Settings, destination: DestinationSpec, deadline: float
    ) -> tuple[Client | None, str | None]:
        """The connection whose saved networks hold a name no saved domain claims.

        That is how a name found through a VPN's own DNS is routed.
        """
        try:
            addresses = self.host.dns(destination.host, self._timeout(deadline)).addresses
        except (OSError, TunnelBoardError, TimeoutError):
            return None, None
        for value in addresses:
            owner = self.route_intent.inspect(
                settings, DestinationSpec("ip", value, None, None, value)
            ).client
            if owner is not None:
                return owner, value
        return None, None

    def _timeout(self, deadline: float) -> float:
        remaining = deadline - self.clock()
        if remaining <= 0:
            raise TunnelBoardError("Destination diagnostic deadline exceeded")
        return max(0.05, min(self.stage_timeout, remaining))

    def _check(self, cancelled: threading.Event, deadline: float) -> None:
        if cancelled.is_set():
            raise TunnelBoardError("Destination diagnostic was cancelled")
        self._timeout(deadline)

    def _installed_hash(self, path: Path) -> str | None:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        return routing_service_config_sha256(document) if isinstance(document, dict) else None

    def _stage(
        self,
        identifier: str,
        status: StageStatus,
        code: str,
        arguments: Mapping[str, str | int | bool],
        evidence: EvidenceKind,
        started: float,
        action: DiagnosticAction | None = None,
    ) -> DiagnosticStage:
        bounded = {
            key[:64]: value[:MAX_MESSAGE_ARGUMENT_LENGTH] if isinstance(value, str) else value
            for key, value in list(arguments.items())[:12]
        }
        return DiagnosticStage(identifier, status, code, bounded, evidence, action, max(0, round((self.clock() - started) * 1_000)))

    def _instant(
        self,
        identifier: str,
        status: StageStatus,
        code: str,
        arguments: Mapping[str, str | int | bool],
        evidence: EvidenceKind,
        action: DiagnosticAction | None = None,
    ) -> DiagnosticStage:
        return self._stage(identifier, status, code, arguments, evidence, self.clock(), action)

    @staticmethod
    def _result(
        destination: DestinationSpec,
        selected: Client,
        owner: Client | None,
        stages: Sequence[DiagnosticStage],
        outcome: DiagnosticOutcome,
    ) -> DestinationDiagnosis:
        primary = next(
            (
                stage.next_action
                for stage in stages
                if stage.status == "failed" and stage.next_action
            ),
            None,
        ) or next((stage.next_action for stage in stages if stage.next_action), None)
        return DestinationDiagnosis(destination, selected.name, owner.name if owner else None, outcome, tuple(stages), primary)


def default_destination_diagnostic_service(
    containers: ContainerService,
    provider_factory: Callable[[Settings], object],
) -> DestinationDiagnosticService:
    return DestinationDiagnosticService(
        DefaultRouteIntentInspector(),
        DefaultInstalledRouteInspector(),
        lambda settings: provider_factory(settings).inspect(),
        DefaultConnectionInspector(containers),
        DefaultSocksProbe(),
        DefaultHostProbe(),
        ClashObservedPathInspector(),
    )
