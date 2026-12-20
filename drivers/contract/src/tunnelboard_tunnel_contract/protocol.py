# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The driver interface and the external command contract built on it.

Callers must not branch on vendor process details. Everything a host needs is
either in `Capabilities`, in `Observation`, or in the exit status of one of the
versioned commands below.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from .models import (
    MAX_OFFERED_NETWORKS,  # noqa: F401  the routes command's list bound
    Capabilities,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    Observation,
    ValidationWarning,
)


# The versioned commands the host invokes through the container runtime adapter,
# always as argument arrays and never as a shell string. Status and auth talk to
# the long-lived `serve` process over a root-owned Unix socket; logs are not the
# control protocol.
DRIVER_ENTRYPOINT = "tunnelboard-driver"
COMMAND_SERVE = "serve"
COMMAND_CAPABILITIES = "capabilities"
COMMAND_STATUS = "status"
COMMAND_HEALTH = "health"
COMMAND_AUTH_SUBMIT = "auth-submit"
COMMAND_AUTH_CANCEL = "auth-cancel"
COMMAND_STOP = "stop"
# Prints the bounded `routes-1.json` document. It takes no arguments and no stdin;
# the host runs it only when the observation reports a new ready fingerprint.
COMMAND_ROUTES = "routes"

# `health` is also the container HEALTHCHECK, so its exit codes are part of the
# contract rather than an implementation detail. It exits only with the first two:
# Docker reserves health check status 2. The other commands use EXIT_UNAVAILABLE
# when the driver's control socket does not answer.
EXIT_HEALTHY = 0
EXIT_UNHEALTHY = 1
EXIT_UNAVAILABLE = 2


class EventSink(Protocol):
    """How a running driver reports progress without inventing a transport."""

    def state(self, observation: Observation) -> None:
        """Publish the current observation; the host polls, it is not pushed to."""

    def challenge(self, challenge: Challenge) -> None:
        """Announce that the operation is paused awaiting the operator."""

    def log(self, message: str) -> None:
        """Emit an already-sanitized operator-facing line."""


@runtime_checkable
class TunnelDriver(Protocol):
    """One vendor implementation, installed alone in exactly one driver image."""

    @property
    def kind(self) -> str: ...

    def capabilities(self) -> Capabilities: ...

    def validate(self, config: DriverConfig) -> Sequence[ValidationWarning]:
        """Reject a configuration this driver cannot serve, before any container work."""

    async def start(self, config: DriverConfig, events: EventSink) -> None:
        """Bring the vendor tunnel up. The caller has already installed the firewall."""

    async def observe(self) -> Observation: ...

    async def submit_auth(self, response: ChallengeResponse) -> None:
        """Answer the active challenge. Responses are single-use and never stored."""

    async def stop(self) -> None:
        """Terminate every child process, leaving nothing to reap."""
