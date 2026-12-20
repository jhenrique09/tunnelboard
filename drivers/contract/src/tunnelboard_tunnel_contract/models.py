# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Typed wire models shared by the host adapter and every driver agent.

This module is the only code both sides import, so it stays free of I/O, of
third-party dependencies, and of vendor knowledge. Everything here is part of the
versioned wire format: changing a field is a contract change for every image.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Mapping


CONTRACT_VERSION = "1"

# The container side of the seam. Every driver publishes here and the host maps it
# to the per-client loopback port; neither side may pick a different number.
CONTAINER_SOCKS_PORT = 1080
CONFIG_MOUNT = "/tunnelboard/config"
RUNTIME_DIRECTORY = "/run/tunnelboard"
CONTROL_SOCKET = f"{RUNTIME_DIRECTORY}/control.sock"

CLIENT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
DRIVER_KIND_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
CHALLENGE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
SHA256_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
MESSAGE_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
SAFE_MESSAGE_ARGUMENT_NAMES = frozenset(
    {"count", "driver", "duration", "exit_code", "port", "state", "version"}
)
MAX_MESSAGE_CODE_LENGTH = 96
MAX_MESSAGE_ARGUMENTS = 8
MAX_MESSAGE_ARGUMENT_STRING_LENGTH = 80
MAX_MESSAGE_PAYLOAD_BYTES = 1024
# What an approved endpoint is for. Every endpoint is a kill-switch hole either way;
# the role only tells the driver which holes reach which service. `gateway` carries
# the tunnel. `identity` is a sign-in service the driver itself must call before or
# beside the tunnel, such as a token endpoint: the host resolved its name, so the
# driver connects to exactly these addresses and keeps the real name for TLS.
ENDPOINT_ROLE_GATEWAY = "gateway"
ENDPOINT_ROLE_IDENTITY = "identity"
ENDPOINT_ROLES = frozenset({ENDPOINT_ROLE_GATEWAY, ENDPOINT_ROLE_IDENTITY})


class ContractError(ValueError):
    """A payload did not satisfy the versioned wire format."""


class TunnelState(str, Enum):
    """The common observation model every driver maps its vendor state onto."""

    STOPPED = "stopped"
    STARTING = "starting"
    AUTH_REQUIRED = "auth_required"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    FAILED = "failed"
    STOPPING = "stopping"
    UNKNOWN = "unknown"


class AuthMethod(str, Enum):
    """The closed set of authentication methods a driver may declare."""

    PASSWORD = "password"
    CERTIFICATE = "certificate"
    OTP = "otp"
    SAML = "saml"
    # OAuth 2.0 authorization code with PKCE, which is what Microsoft Entra ID
    # actually speaks. It is kept distinct from `saml` rather than folded into it
    # because the value is written into clients.json and published by the API:
    # calling an OAuth flow "saml" would be a durable factual error in the
    # operator's own configuration, for no gain.
    OIDC = "oidc"
    # OAuth 2.0 device authorization. The browser receives a short-lived public
    # user code while the client polls the authorization server inside its own
    # container; no callback listener or submitted secret crosses the boundary.
    DEVICE = "device"

    @property
    def interactive(self) -> bool:
        """Whether using this method can pause an operation for the operator.

        Derived rather than declared: `interactive_auth` was removed from the
        capability declaration precisely because it is a property of the method.
        """
        return self in {
            AuthMethod.OTP,
            AuthMethod.SAML,
            AuthMethod.OIDC,
            AuthMethod.DEVICE,
        }


class ErrorCode(str, Enum):
    """Stable codes the driver boundary emits instead of raw vendor errors.

    Raw D-Bus, openfortivpn, pppd, nftables, and proxy failures are sanitized into
    one of these before they can reach the API or the UI.
    """

    NONE = "none"
    CONFIG_INVALID = "config_invalid"
    ENDPOINT_UNREACHABLE = "endpoint_unreachable"
    CERTIFICATE_REJECTED = "certificate_rejected"
    CREDENTIALS_REJECTED = "credentials_rejected"
    AUTH_TIMEOUT = "auth_timeout"
    AUTH_CANCELLED = "auth_cancelled"
    TUNNEL_SETUP_FAILED = "tunnel_setup_failed"
    TUNNEL_LOST = "tunnel_lost"
    KILLSWITCH_FAILED = "killswitch_failed"
    PROXY_FAILED = "proxy_failed"
    VENDOR_PROCESS_FAILED = "vendor_process_failed"
    UNSUPPORTED_PROFILE = "unsupported_profile"
    INTERNAL = "internal"


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContractError(f"{label} must be an object")
    return value


def _require_str(value: Any, label: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{label} must be a non-empty string")
    text = value.strip()
    if pattern is not None and not pattern.fullmatch(text):
        raise ContractError(f"{label} has an invalid value")
    return text


def _require_port(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ContractError(f"{label} must be a port between 1 and 65535")
    return value


def _require_int(value: Any, label: str, minimum: int = 0) -> int:
    # Exactly an integer: `int()` would accept "2", True and 1.5, and raise a plain
    # ValueError for "many" that a caller catching ContractError does not expect.
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ContractError(f"{label} must be an integer of at least {minimum}")
    return value


def _require_version(value: Any, label: str) -> str:
    version = _require_str(value, label)
    if version != CONTRACT_VERSION:
        raise ContractError(
            f"{label} is {version!r}; this build implements contract version "
            f"{CONTRACT_VERSION!r}"
        )
    return version


def _require_message_code(value: Any, label: str) -> str:
    code = _require_str(value, label, MESSAGE_CODE_RE)
    if len(code) > MAX_MESSAGE_CODE_LENGTH:
        raise ContractError(f"{label} is too long")
    return code


def _require_message_arguments(value: Any, label: str) -> dict[str, Any]:
    data = _require_mapping(value, label)
    if len(data) > MAX_MESSAGE_ARGUMENTS:
        raise ContractError(f"{label} has too many fields")
    clean: dict[str, Any] = {}
    for name, argument in data.items():
        if name not in SAFE_MESSAGE_ARGUMENT_NAMES:
            raise ContractError(f"{label} contains an unreviewed field")
        if not isinstance(argument, (str, int, float, bool)):
            raise ContractError(f"{label}.{name} must be a scalar value")
        if isinstance(argument, str) and len(argument) > MAX_MESSAGE_ARGUMENT_STRING_LENGTH:
            raise ContractError(f"{label}.{name} is too long")
        if isinstance(argument, float) and not math.isfinite(argument):
            raise ContractError(f"{label}.{name} must be finite")
        clean[name] = argument
    if len(json.dumps(clean, ensure_ascii=False).encode("utf-8")) > MAX_MESSAGE_PAYLOAD_BYTES:
        raise ContractError(f"{label} is too large")
    return clean


@dataclass(frozen=True)
class ValidationWarning:
    """A non-fatal finding from driver configuration validation."""

    code: str
    message_code: str
    message_arguments: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_message_code(self.message_code, "warning.message_code")
        object.__setattr__(
            self,
            "message_arguments",
            _require_message_arguments(self.message_arguments, "warning.message_arguments"),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Endpoint:
    """One approved VPN endpoint the kill switch may open a hole for.

    Addresses, not hostnames: the firewall is installed before any name can be
    resolved, so the host resolves them and the driver only widens its policy to
    exactly what it was given.
    """

    address: str
    port: int
    protocol: str = "tcp"
    # Added within contract version 1. A document without it means `gateway`, which
    # is how every endpoint was treated before the field existed, and an older agent
    # ignores it, so neither side of a mixed host and image fails because of it.
    role: str = ENDPOINT_ROLE_GATEWAY

    def __post_init__(self) -> None:
        try:
            ipaddress.ip_address(self.address)
        except ValueError as error:
            raise ContractError(
                f"endpoint address must be a literal IP: {self.address!r}"
            ) from error
        _require_port(self.port, "endpoint.port")
        if self.protocol not in {"tcp", "udp"}:
            raise ContractError("endpoint.protocol must be tcp or udp")
        if self.role not in ENDPOINT_ROLES:
            raise ContractError("endpoint.role must be gateway or identity")

    @property
    def version(self) -> int:
        return ipaddress.ip_address(self.address).version

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: Any, label: str = "endpoint") -> "Endpoint":
        data = _require_mapping(payload, label)
        return cls(
            address=_require_str(data.get("address"), f"{label}.address"),
            port=_require_port(data.get("port"), f"{label}.port"),
            protocol=str(data.get("protocol", "tcp")),
            role=str(data.get("role", ENDPOINT_ROLE_GATEWAY)),
        )


@dataclass(frozen=True)
class Capabilities:
    """What the host cannot already know and what actually varies per driver.

    Isolation and the kill switch are absent on purpose: they are mandatory
    contract requirements, not declarations a driver may opt out of.
    """

    kind: str
    auth_methods: tuple[AuthMethod, ...]
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_str(self.kind, "capabilities.kind", DRIVER_KIND_RE)
        _require_version(self.contract_version, "capabilities.contract_version")
        if not self.auth_methods:
            raise ContractError("capabilities.auth_methods must not be empty")
        if len(set(self.auth_methods)) != len(self.auth_methods):
            raise ContractError("capabilities.auth_methods contains duplicates")

    def supports(self, method: AuthMethod) -> bool:
        return method in self.auth_methods

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "kind": self.kind,
            "auth_methods": [method.value for method in self.auth_methods],
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "capabilities") -> "Capabilities":
        data = _require_mapping(payload, label)
        raw_methods = data.get("auth_methods")
        if not isinstance(raw_methods, list):
            raise ContractError(f"{label}.auth_methods must be an array")
        methods: list[AuthMethod] = []
        for offset, value in enumerate(raw_methods):
            try:
                methods.append(AuthMethod(value))
            except ValueError as error:
                raise ContractError(
                    f"{label}.auth_methods[{offset}] is not a known method: {value!r}"
                ) from error
        return cls(
            kind=_require_str(data.get("kind"), f"{label}.kind", DRIVER_KIND_RE),
            auth_methods=tuple(methods),
            contract_version=_require_version(
                data.get("contract_version"), f"{label}.contract_version"
            ),
        )


@dataclass(frozen=True)
class DriverConfig:
    """The read-only bundle mounted at `/tunnelboard/config/driver.json`.

    Secrets are deliberately absent. Credentials arrive on stdin or a protected
    descriptor at the moment they are needed and are never written here.
    """

    kind: str
    client: str
    authentication: AuthMethod
    endpoints: tuple[Endpoint, ...] = ()
    options: Mapping[str, Any] = field(default_factory=dict)
    internal_probe: tuple[str, int] | None = None
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_str(self.kind, "driver.kind", DRIVER_KIND_RE)
        _require_str(self.client, "driver.client", CLIENT_NAME_RE)
        _require_version(self.contract_version, "driver.contract_version")
        if not isinstance(self.options, dict):
            raise ContractError("driver.options must be an object")
        if self.internal_probe is not None:
            host, port = self.internal_probe
            _require_str(host, "driver.internal_probe.host")
            _require_port(port, "driver.internal_probe.port")

    def option(self, name: str, default: Any = None) -> Any:
        return self.options.get(name, default)

    def require_option(self, name: str) -> Any:
        if name not in self.options:
            raise ContractError(f"driver.options.{name} is required by {self.kind}")
        return self.options[name]

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "kind": self.kind,
            "client": self.client,
            "authentication": self.authentication.value,
            "endpoints": [endpoint.to_dict() for endpoint in self.endpoints],
            "options": dict(self.options),
            "internal_probe": (
                {"host": self.internal_probe[0], "port": self.internal_probe[1]}
                if self.internal_probe
                else None
            ),
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "driver") -> "DriverConfig":
        data = _require_mapping(payload, label)
        raw_endpoints = data.get("endpoints", [])
        if not isinstance(raw_endpoints, list):
            raise ContractError(f"{label}.endpoints must be an array")
        try:
            authentication = AuthMethod(data.get("authentication"))
        except ValueError as error:
            raise ContractError(
                f"{label}.authentication is not a known method: "
                f"{data.get('authentication')!r}"
            ) from error
        probe_value = data.get("internal_probe")
        probe: tuple[str, int] | None = None
        if probe_value is not None:
            probe_data = _require_mapping(probe_value, f"{label}.internal_probe")
            probe = (
                _require_str(probe_data.get("host"), f"{label}.internal_probe.host"),
                _require_port(probe_data.get("port"), f"{label}.internal_probe.port"),
            )
        return cls(
            kind=_require_str(data.get("kind"), f"{label}.kind", DRIVER_KIND_RE),
            client=_require_str(data.get("client"), f"{label}.client", CLIENT_NAME_RE),
            authentication=authentication,
            endpoints=tuple(
                Endpoint.from_dict(item, f"{label}.endpoints[{offset}]")
                for offset, item in enumerate(raw_endpoints)
            ),
            options=_require_mapping(data.get("options", {}), f"{label}.options"),
            internal_probe=probe,
            contract_version=_require_version(
                data.get("contract_version"), f"{label}.contract_version"
            ),
        )


@dataclass(frozen=True)
class Challenge:
    """An authentication request the driver cannot answer on its own.

    It never carries the material needed to complete the login. What travels here is
    the fact that a sign-in is pending, where its callback must land, and — only when
    the driver is the one that can build it — where the operator must go.
    """

    id: str
    method: AuthMethod
    prompt_code: str = "driver.auth.waiting"
    prompt_arguments: Mapping[str, Any] = field(default_factory=dict)
    # How long this request still has, not how long it was given. A plugin declares
    # the initial window when it asks; the agent recomputes this on every observation,
    # because it is the only number a poller can act on — counting down from the
    # initial window promises time that may already be gone.
    expires_in: int = 300
    callback_port: int | None = None
    # Set only by a driver whose sign-in address it alone can construct, such as an
    # OAuth authorize URL carrying a PKCE challenge the driver generated. It is not a
    # credential: PKCE assumes the authorize request is public, and the verifier that
    # redeems it never leaves the container. It is still shown only to the active
    # local UI and dropped from the operation record once the sign-in settles.
    sign_in_url: str | None = None
    # A public certificate identity that needs explicit operator confirmation.
    # Keeping it typed avoids scraping a vendor error or embedding presentation
    # copy in the driver contract.
    gateway_certificate_sha256: str | None = None

    def __post_init__(self) -> None:
        _require_str(self.id, "challenge.id", CHALLENGE_ID_RE)
        _require_message_code(self.prompt_code, "challenge.prompt_code")
        object.__setattr__(
            self,
            "prompt_arguments",
            _require_message_arguments(self.prompt_arguments, "challenge.prompt_arguments"),
        )
        if not 1 <= self.expires_in <= 900:
            raise ContractError("challenge.expires_in must be between 1 and 900 seconds")
        if self.callback_port is not None:
            _require_port(self.callback_port, "challenge.callback_port")
        if self.sign_in_url is not None:
            url = _require_str(self.sign_in_url, "challenge.sign_in_url")
            if not url.startswith("https://") or len(url) > 2048:
                raise ContractError(
                    "challenge.sign_in_url must be an HTTPS address of at most 2048 "
                    "characters"
                )
        if self.gateway_certificate_sha256 is not None:
            _require_str(
                self.gateway_certificate_sha256,
                "challenge.gateway_certificate_sha256",
                SHA256_DIGEST_RE,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "method": self.method.value,
            "prompt_code": self.prompt_code,
            "prompt_arguments": dict(self.prompt_arguments),
            "expires_in": self.expires_in,
            "callback_port": self.callback_port,
            "sign_in_url": self.sign_in_url,
            "gateway_certificate_sha256": self.gateway_certificate_sha256,
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "challenge") -> "Challenge":
        data = _require_mapping(payload, label)
        try:
            method = AuthMethod(data.get("method"))
        except ValueError as error:
            raise ContractError(
                f"{label}.method is not a known method: {data.get('method')!r}"
            ) from error
        port = data.get("callback_port")
        return cls(
            id=_require_str(data.get("id"), f"{label}.id", CHALLENGE_ID_RE),
            method=method,
            prompt_code=_require_message_code(
                data.get("prompt_code"), f"{label}.prompt_code"
            ),
            prompt_arguments=_require_message_arguments(
                data.get("prompt_arguments", {}), f"{label}.prompt_arguments"
            ),
            expires_in=_require_int(data.get("expires_in", 300), f"{label}.expires_in", 1),
            callback_port=_require_port(port, f"{label}.callback_port")
            if port is not None
            else None,
            sign_in_url=data.get("sign_in_url") or None,
            gateway_certificate_sha256=(
                _require_str(
                    data.get("gateway_certificate_sha256"),
                    f"{label}.gateway_certificate_sha256",
                    SHA256_DIGEST_RE,
                )
                if data.get("gateway_certificate_sha256") is not None
                else None
            ),
        )


@dataclass(frozen=True)
class ChallengeResponse:
    """The operator's answer, matched by challenge ID and never persisted."""

    challenge_id: str
    fields: Mapping[str, str]

    def __post_init__(self) -> None:
        _require_str(self.challenge_id, "response.challenge_id", CHALLENGE_ID_RE)
        if not isinstance(self.fields, dict) or not self.fields:
            raise ContractError("response.fields must be a non-empty object")
        for name, value in self.fields.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ContractError("response.fields must map strings to strings")

    def to_dict(self) -> dict[str, Any]:
        return {"challenge_id": self.challenge_id, "fields": dict(self.fields)}

    @classmethod
    def from_dict(cls, payload: Any, label: str = "response") -> "ChallengeResponse":
        data = _require_mapping(payload, label)
        return cls(
            challenge_id=_require_str(
                data.get("challenge_id"), f"{label}.challenge_id", CHALLENGE_ID_RE
            ),
            fields=_require_mapping(data.get("fields"), f"{label}.fields"),
        )

    def __repr__(self) -> str:  # pragma: no cover - defensive against log leaks
        return f"ChallengeResponse(challenge_id={self.challenge_id!r}, fields=<redacted>)"


@dataclass(frozen=True)
class Observation:
    """The bounded status document the host polls through the control socket.

    Nothing secret may appear here, including complete SAML URLs: the same
    document reaches operation records and the UI.
    """

    state: TunnelState
    kind: str
    client: str
    killswitch_active: bool = False
    proxy_listening: bool = False
    tunnel_interface: str | None = None
    connected_since: str | None = None
    restart_count: int = 0
    last_health_at: str | None = None
    error_code: ErrorCode = ErrorCode.NONE
    message_code: str = "driver.state.unknown"
    message_arguments: Mapping[str, Any] = field(default_factory=dict)
    challenge: Challenge | None = None
    gateway_certificate_sha256: str | None = None
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _require_message_code(self.message_code, "observation.message_code")
        object.__setattr__(
            self,
            "message_arguments",
            _require_message_arguments(
                self.message_arguments, "observation.message_arguments"
            ),
        )

    @property
    def healthy(self) -> bool:
        """Health is the conjunction, never "the process is running".

        A driver that reports `connected` without a live kill switch and an
        accepting proxy is not healthy; that is the whole point of the invariant.
        """
        return (
            self.state is TunnelState.CONNECTED
            and self.killswitch_active
            and self.proxy_listening
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "state": self.state.value,
            "kind": self.kind,
            "client": self.client,
            "killswitch_active": self.killswitch_active,
            "proxy_listening": self.proxy_listening,
            "tunnel_interface": self.tunnel_interface,
            "connected_since": self.connected_since,
            "restart_count": self.restart_count,
            "last_health_at": self.last_health_at,
            "error_code": self.error_code.value,
            "message_code": self.message_code,
            "message_arguments": dict(self.message_arguments),
            "challenge": self.challenge.to_dict() if self.challenge else None,
            "gateway_certificate_sha256": self.gateway_certificate_sha256,
            "healthy": self.healthy,
        }

    @classmethod
    def from_dict(cls, payload: Any, label: str = "observation") -> "Observation":
        data = _require_mapping(payload, label)
        allowed_fields = {
            "contract_version",
            "state",
            "kind",
            "client",
            "killswitch_active",
            "proxy_listening",
            "tunnel_interface",
            "connected_since",
            "restart_count",
            "last_health_at",
            "error_code",
            "message_code",
            "message_arguments",
            "challenge",
            "gateway_certificate_sha256",
            "healthy",
        }
        if set(data) - allowed_fields:
            raise ContractError(f"{label} contains unsupported fields")
        try:
            state = TunnelState(data.get("state"))
        except ValueError as error:
            raise ContractError(
                f"{label}.state is not a known state: {data.get('state')!r}"
            ) from error
        try:
            error_code = ErrorCode(data.get("error_code", ErrorCode.NONE.value))
        except ValueError as error:
            raise ContractError(
                f"{label}.error_code is not a known code: {data.get('error_code')!r}"
            ) from error
        challenge = data.get("challenge")
        return cls(
            state=state,
            kind=_require_str(data.get("kind"), f"{label}.kind", DRIVER_KIND_RE),
            client=_require_str(data.get("client"), f"{label}.client", CLIENT_NAME_RE),
            killswitch_active=bool(data.get("killswitch_active", False)),
            proxy_listening=bool(data.get("proxy_listening", False)),
            tunnel_interface=data.get("tunnel_interface") or None,
            connected_since=data.get("connected_since") or None,
            restart_count=_require_int(
                data.get("restart_count", 0), f"{label}.restart_count"
            ),
            last_health_at=data.get("last_health_at") or None,
            error_code=error_code,
            message_code=_require_message_code(
                data.get("message_code"), f"{label}.message_code"
            ),
            message_arguments=_require_message_arguments(
                data.get("message_arguments", {}), f"{label}.message_arguments"
            ),
            challenge=Challenge.from_dict(challenge, f"{label}.challenge")
            if challenge
            else None,
            gateway_certificate_sha256=(
                _require_str(
                    data.get("gateway_certificate_sha256"),
                    f"{label}.gateway_certificate_sha256",
                    SHA256_DIGEST_RE,
                )
                if data.get("gateway_certificate_sha256") is not None
                else None
            ),
            contract_version=_require_version(
                data.get("contract_version"), f"{label}.contract_version"
            ),
        )
