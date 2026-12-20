# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Versioned tunnel driver contract.

The host application and every driver image import this package and nothing else
of each other. Keep it small: a change here is a breaking change for every image.
"""

from .models import (
    CONFIG_MOUNT,
    CONTAINER_SOCKS_PORT,
    CONTRACT_VERSION,
    CONTROL_SOCKET,
    ENDPOINT_ROLE_GATEWAY,
    ENDPOINT_ROLE_IDENTITY,
    ENDPOINT_ROLES,
    RUNTIME_DIRECTORY,
    AuthMethod,
    Capabilities,
    Challenge,
    ChallengeResponse,
    ContractError,
    DriverConfig,
    Endpoint,
    ErrorCode,
    Observation,
    TunnelState,
    ValidationWarning,
)
from .protocol import (
    COMMAND_AUTH_CANCEL,
    COMMAND_AUTH_SUBMIT,
    COMMAND_CAPABILITIES,
    COMMAND_HEALTH,
    COMMAND_SERVE,
    COMMAND_STATUS,
    COMMAND_STOP,
    DRIVER_ENTRYPOINT,
    EXIT_HEALTHY,
    EXIT_UNAVAILABLE,
    EXIT_UNHEALTHY,
    EventSink,
    TunnelDriver,
)

__all__ = [
    "AuthMethod",
    "COMMAND_AUTH_CANCEL",
    "COMMAND_AUTH_SUBMIT",
    "COMMAND_CAPABILITIES",
    "COMMAND_HEALTH",
    "COMMAND_SERVE",
    "COMMAND_STATUS",
    "COMMAND_STOP",
    "CONFIG_MOUNT",
    "CONTAINER_SOCKS_PORT",
    "CONTRACT_VERSION",
    "CONTROL_SOCKET",
    "Capabilities",
    "Challenge",
    "ChallengeResponse",
    "ContractError",
    "DRIVER_ENTRYPOINT",
    "DriverConfig",
    "ENDPOINT_ROLES",
    "ENDPOINT_ROLE_GATEWAY",
    "ENDPOINT_ROLE_IDENTITY",
    "EXIT_HEALTHY",
    "EXIT_UNAVAILABLE",
    "EXIT_UNHEALTHY",
    "Endpoint",
    "ErrorCode",
    "EventSink",
    "Observation",
    "RUNTIME_DIRECTORY",
    "TunnelDriver",
    "TunnelState",
    "ValidationWarning",
]
