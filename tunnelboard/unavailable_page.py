# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The page a routed website shows while its connection is not healthy.

The routing service owns the listener, the certificate authority, and the selector
positions. This module only reports, under a short lease, which connections are
not healthy and why, and asks the operator to trust the authority for HTTPS in the
user's own keychain. Without a renewed lease the service returns every selector to
its connection, so a closed or crashed application leaves the previous behavior.
"""

from __future__ import annotations

import hashlib
import os
import platform
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .errors import TunnelBoardError


LEASE_TTL_SECONDS = 30
RENEW_INTERVAL_SECONDS = 10.0
# After a failed request while a lease parks something, try again well before it
# lapses; the ttl leaves room for the renewal and two such retries.
LEASE_RETRY_SECONDS = 5.0
# A service older than this application cannot take a lease at all.
UNAVAILABLE_RETRY_SECONDS = 30.0
TRUST_CACHE_SECONDS = 300.0
SECURITY = "/usr/bin/security"

REASONS = frozenset(
    {
        "stopped",
        "starting",
        "reconnecting",
        "sign_in_required",
        "credentials_required",
        "code_required",
        "browser_sign_in_required",
        "device_authorization_required",
        "certificate_confirmation_required",
        "update_required",
        "runtime_unavailable",
        "failed",
    }
)

CHALLENGE_REASONS = {
    "password": "credentials_required",
    "otp": "code_required",
    "saml": "browser_sign_in_required",
    "oidc": "browser_sign_in_required",
    "device": "device_authorization_required",
    "certificate": "certificate_confirmation_required",
}

RECONNECTING_MESSAGE_CODE = "driver.state.reconnecting"


def _healthy(observation: Any) -> bool:
    return (
        getattr(observation, "status", None) == "connected"
        and getattr(observation, "killswitch_active", None) is True
        and getattr(observation, "socks_reachable", None) is True
    )


def parked_reason(status: str, observation: Any, runtime_ready: bool) -> str | None:
    """Why a connection's routed websites should show the page, or None when healthy.

    ``status`` is the state the dashboard shows, which already hides a stored
    password being answered; ``observation`` is the driver's own report.
    """
    if not runtime_ready:
        return "runtime_unavailable"
    identity = getattr(observation, "identity", None)
    if identity == "foreign_image":
        # A container left on an older or locally rebuilt image may well carry a
        # working tunnel: park it only when it is down or its endpoint refuses.
        if getattr(observation, "container_running", False) and getattr(
            observation, "socks_reachable", False
        ):
            return None
        return "update_required"
    if status == "connected" and _healthy(observation):
        return None
    if identity in {"foreign_project", "unknown"} and getattr(
        observation, "container_running", False
    ):
        return "failed"
    if status == "stopped":
        return "stopped"
    if status in {"connecting", "starting"}:
        return "starting"
    if status == "connected":
        # The driver reports a tunnel, but the health conjunction is not met yet.
        return "starting"
    if status == "auth_required":
        challenge = getattr(observation, "challenge", None) or {}
        return CHALLENGE_REASONS.get(str(challenge.get("method", "")), "sign_in_required")
    if (
        status == "degraded"
        and getattr(observation, "driver_message_code", None) == RECONNECTING_MESSAGE_CODE
    ):
        return "reconnecting"
    return "failed"


# Consecutive unhealthy observations before a connection last seen healthy is
# parked. Parking resets every live session through the selector, so one failed
# poll (a busy runtime, an unanswered driver status) must never cause it.
PARK_AFTER_UNHEALTHY_OBSERVATIONS = 3
# Consecutive inconclusive observations after which their reason is believed.
INCONCLUSIVE_OBSERVATION_LIMIT = 10


def inconclusive(observation: Any) -> bool:
    """Whether an observation cannot confirm the connection's state.

    Either the runtime did not answer for the container on this poll, or the
    container is ours and running but its driver did not report, so the health
    conjunction could not be evaluated.
    """
    if getattr(observation, "inspection_failed", False):
        return True
    return bool(
        getattr(observation, "container_running", False)
        and getattr(observation, "identity", None) == "ours"
        and getattr(observation, "driver_state", None) is None
    )


class ParkingTracker:
    """Decide which connections to park from successive observations.

    A connection is unparked as soon as it is healthy. One that was last healthy
    is parked only after several consecutive confirmed unhealthy observations; an
    inconclusive observation keeps the previous decision.
    """

    def __init__(
        self,
        *,
        threshold: int = PARK_AFTER_UNHEALTHY_OBSERVATIONS,
        inconclusive_limit: int = INCONCLUSIVE_OBSERVATION_LIMIT,
    ) -> None:
        self.threshold = threshold
        self.inconclusive_limit = inconclusive_limit
        self._lock = threading.Lock()
        # tag -> [parked reason, last healthy, unhealthy count, inconclusive count]
        self._entries: dict[str, list[Any]] = {}

    def reset(self) -> None:
        with self._lock:
            self._entries.clear()

    def reasons(
        self,
        clients: Sequence[Any],
        statuses: Mapping[str, Any],
        observations: Mapping[str, Any],
        *,
        runtime_ready: bool,
    ) -> dict[str, str]:
        parked: dict[str, str] = {}
        entries: dict[str, list[Any]] = {}
        with self._lock:
            for client in clients:
                state = statuses.get(client.name)
                observation = observations.get(client.name)
                if state is None or observation is None:
                    continue
                entry = self._entries.get(client.tag) or [None, False, 0, 0]
                reason = parked_reason(str(state.status), observation, runtime_ready)
                if reason is None:
                    entry = [None, True, 0, 0]
                elif (
                    runtime_ready
                    and inconclusive(observation)
                    and entry[3] + 1 < self.inconclusive_limit
                ):
                    entry = [entry[0], entry[1], entry[2], entry[3] + 1]
                elif entry[0] is None and entry[1] and entry[2] + 1 < self.threshold:
                    entry = [None, True, entry[2] + 1, 0]
                else:
                    entry = [reason, False, 0, 0]
                entries[client.tag] = entry
                if entry[0] is not None:
                    parked[client.tag] = entry[0]
            self._entries = entries
        return parked


def lease_document(
    clients: Sequence[Any],
    statuses: Mapping[str, Any],
    observations: Mapping[str, Any],
    *,
    runtime_ready: bool,
    locale: str,
    https: bool,
    enabled: bool,
    tracker: ParkingTracker | None = None,
) -> dict[str, Any]:
    parked: dict[str, str] = {}
    if enabled and tracker is not None:
        parked = tracker.reasons(
            clients, statuses, observations, runtime_ready=runtime_ready
        )
    elif enabled:
        for client in clients:
            state = statuses.get(client.name)
            observation = observations.get(client.name)
            if state is None or observation is None:
                continue
            reason = parked_reason(str(state.status), observation, runtime_ready)
            if reason is not None:
                parked[client.tag] = reason
    elif tracker is not None:
        tracker.reset()
    return {
        "ttl_seconds": LEASE_TTL_SECONDS,
        "locale": locale if locale in {"en", "pt-BR"} else "en",
        "https": bool(https and enabled),
        "parked": parked,
    }


ClientFactory = Callable[[Any], Any]


class UnavailablePagePublisher:
    """Renew the lease from the connection monitor, and only when it matters."""

    def __init__(
        self,
        client_factory: ClientFactory,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.client_factory = client_factory
        self.clock = clock
        self._lock = threading.Lock()
        self._last_document: dict[str, Any] | None = None
        self._last_sent = float("-inf")
        self._retry_after = float("-inf")
        self.last_status: dict[str, Any] | None = None
        # Why the last attempt failed, or None after a success.
        self.last_error: str | None = None

    def publish(self, settings: Any, document: dict[str, Any]) -> bool:
        with self._lock:
            now = self.clock()
            if now < self._retry_after:
                return False
            changed = document != self._last_document
            if not changed and now - self._last_sent < RENEW_INTERVAL_SECONDS:
                return False
            if not changed and not document["parked"] and self._last_document is not None:
                # Nothing is parked and the service already knows; the lease may
                # simply lapse, which has the same effect.
                return False
            try:
                status = self.client_factory(settings).request(
                    "unavailable-lease", lease=document
                )
            except TunnelBoardError as error:
                # Not installed, not running, or older than this application. The
                # previous behavior holds until the service can take a lease. A
                # transient failure is retried soon while something is parked, so
                # one lost renewal does not let the lease lapse and flap selectors.
                outstanding = bool(document["parked"]) or bool(
                    self._last_document and self._last_document.get("parked")
                )
                unsupported = getattr(error, "code", None) == "unsupported_action"
                self._retry_after = now + (
                    LEASE_RETRY_SECONDS
                    if outstanding and not unsupported
                    else UNAVAILABLE_RETRY_SECONDS
                )
                self._last_document = None
                self.last_error = str(error)
                return False
            self.last_error = None
            self._last_document = document
            self._last_sent = now
            self.last_status = status if isinstance(status, dict) else None
            return True

    def reset(self) -> None:
        with self._lock:
            self._last_document = None
            self._last_sent = float("-inf")
            self._retry_after = float("-inf")


Runner = Callable[..., subprocess.CompletedProcess]


def _run(arguments: Sequence[str], **options: Any) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(arguments),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=options.pop("timeout", 120),
        check=False,
        **options,
    )


class UnavailablePageTrust:
    """Trust the service's authority for SSL in the user's login keychain (macOS).

    The user trust domain needs the operator's own confirmation and no
    administrator rights. Verification asks the operating system to evaluate a
    probe certificate issued for a reserved name, so it reflects exactly what a
    browser using the system trust store would decide.
    """

    def __init__(
        self,
        client_factory: ClientFactory,
        *,
        system: str | None = None,
        runner: Runner = _run,
        clock: Callable[[], float] = time.monotonic,
        temporary_root: Path | None = None,
    ) -> None:
        self.client_factory = client_factory
        self.system = system or platform.system()
        self.runner = runner
        self.clock = clock
        self.temporary_root = temporary_root
        self._lock = threading.Lock()
        self._cached: tuple[float, bool] | None = None
        # Bumped whenever trust changes, so a verification that started before
        # the change never stores its outdated answer.
        self._generation = 0
        self._refreshing = False

    @property
    def supported(self) -> bool:
        return self.system == "Darwin"

    def _certificate(self, settings: Any, operation: str) -> dict[str, Any]:
        result = self.client_factory(settings).request(
            "unavailable-certificate", operation=operation
        )
        if not isinstance(result, dict):
            raise TunnelBoardError("the routing service returned an invalid certificate")
        certificate = result.get("certificate")
        if certificate is not None and (
            not isinstance(certificate, str)
            or not certificate.startswith("-----BEGIN CERTIFICATE-----")
            or len(certificate) > 16_384
        ):
            raise TunnelBoardError("the routing service returned an invalid certificate")
        return result

    def _files(self, documents: Mapping[str, str]):
        directory = tempfile.TemporaryDirectory(
            prefix="tunnelboard-unavailable-", dir=self.temporary_root
        )
        paths = {}
        for name, content in documents.items():
            path = Path(directory.name) / f"{name}.pem"
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as stream:
                stream.write(content)
            paths[name] = str(path)
        return directory, paths

    def _login_keychain(self) -> str:
        result = self.runner([SECURITY, "login-keychain"], timeout=10)
        candidate = result.stdout.strip().strip('"') if result.returncode == 0 else ""
        if candidate.endswith(".keychain-db") or candidate.endswith(".keychain"):
            return candidate
        return str(Path.home() / "Library/Keychains/login.keychain-db")

    def _verify(self, settings: Any) -> bool:
        result = self._certificate(settings, "probe")
        certificate, probe, name = (
            result.get("certificate"),
            result.get("probe"),
            result.get("probe_name"),
        )
        if not certificate or not isinstance(probe, str) or not isinstance(name, str):
            return False
        directory, paths = self._files({"probe": probe, "authority": certificate})
        with directory:
            verification = self.runner(
                [
                    SECURITY,
                    "verify-cert",
                    "-c",
                    paths["probe"],
                    "-c",
                    paths["authority"],
                    "-p",
                    "ssl",
                    "-n",
                    name,
                    "-L",
                    "-q",
                ],
                timeout=20,
            )
        return verification.returncode == 0

    def trusted(self, settings: Any, *, refresh: bool = False) -> bool:
        """Whether the system trusts the authority; may take seconds on a miss.

        The verification runs without the lock, so a reader never waits behind
        a service request and `security verify-cert`.
        """
        if not self.supported:
            return False
        with self._lock:
            now = self.clock()
            if not refresh and self._cached is not None and now - self._cached[0] < TRUST_CACHE_SECONDS:
                return self._cached[1]
            generation = self._generation
        try:
            value = self._verify(settings)
        except (TunnelBoardError, OSError, subprocess.SubprocessError, ValueError):
            value = False
        with self._lock:
            if generation == self._generation:
                self._cached = (self.clock(), value)
        return value

    def trusted_cached(self, settings: Any) -> bool:
        """The last known answer, never blocking; a stale one refreshes off-thread.

        Connection monitoring reads this on every poll. Until the first
        verification finishes the page is served over HTTP only, which is the safe
        answer.
        """
        if not self.supported:
            return False
        with self._lock:
            cached = self._cached
            stale = cached is None or self.clock() - cached[0] >= TRUST_CACHE_SECONDS
            start = stale and not self._refreshing
            if start:
                self._refreshing = True
        if start:
            threading.Thread(
                target=self._refresh,
                args=(settings,),
                name="tunnelboard-unavailable-trust",
                daemon=True,
            ).start()
        return cached[1] if cached is not None else False

    def _refresh(self, settings: Any) -> None:
        try:
            self.trusted(settings, refresh=True)
        finally:
            with self._lock:
                self._refreshing = False

    def _forget(self) -> None:
        with self._lock:
            self._cached = None
            self._generation += 1

    def status(self, settings: Any) -> dict[str, Any]:
        if not self.supported:
            return {"supported": False, "installed": False, "trusted": False}
        try:
            installed = self._certificate(settings, "read").get("certificate") is not None
        except TunnelBoardError as error:
            return {
                "supported": True,
                "installed": False,
                "trusted": False,
                "available": False,
                # Lets the interface ask for a service update rather than for
                # routing to be set up.
                "service_outdated": getattr(error, "code", None) == "unsupported_action",
            }
        return {
            "supported": True,
            "available": True,
            "installed": installed,
            "trusted": installed and self.trusted(settings),
        }

    def install(self, settings: Any) -> dict[str, Any]:
        if not self.supported:
            raise TunnelBoardError("HTTPS for the unavailable page is available only on macOS")
        certificate = self._certificate(settings, "create").get("certificate")
        if not certificate:
            raise TunnelBoardError("the routing service did not create the certificate")
        directory, paths = self._files({"authority": certificate})
        with directory:
            result = self.runner(
                [
                    SECURITY,
                    "add-trusted-cert",
                    "-r",
                    "trustRoot",
                    "-p",
                    "ssl",
                    "-k",
                    self._login_keychain(),
                    paths["authority"],
                ]
            )
        self._forget()
        if result.returncode != 0:
            raise TunnelBoardError("the certificate was not trusted; the request was cancelled or refused")
        if not self.trusted(settings, refresh=True):
            raise TunnelBoardError("macOS did not confirm trust in the certificate")
        return self.status(settings)

    def remove(self, settings: Any) -> dict[str, Any]:
        if not self.supported:
            return {"supported": False, "installed": False, "trusted": False}
        certificate = self._certificate(settings, "read").get("certificate")
        if certificate:
            self._untrust(certificate)
        self._forget()
        self._certificate(settings, "remove")
        self._forget()
        return self.status(settings)

    def _untrust(self, certificate: str) -> None:
        der = ssl.PEM_cert_to_DER_cert(certificate)
        fingerprint = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
        directory, paths = self._files({"authority": certificate})
        with directory:
            self.runner([SECURITY, "remove-trusted-cert", paths["authority"]])
        self.runner(
            [SECURITY, "delete-certificate", "-Z", fingerprint, self._login_keychain()],
            timeout=20,
        )
