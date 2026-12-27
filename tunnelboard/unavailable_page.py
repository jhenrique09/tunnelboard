# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The page a routed website shows while its connection is not healthy.

The routing service owns the listener, the certificate authority, and the selector
positions. This module only reports, under a short lease, which connections are
not healthy and why, and trusts the authority for HTTPS in the user's own trust
store: the login keychain on macOS, the browsers' databases on Linux
(`unavailable_page_linux.py`), and the user's root store on Windows
(`unavailable_page_windows.py`). Without a renewed lease the service returns every
selector to its connection, so a closed or crashed application leaves the previous
behavior.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import platform
import re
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
# A freshly installed service needs a moment before its socket accepts requests.
SERVICE_READY_TIMEOUT_SECONDS = 20.0
SERVICE_READY_INTERVAL_SECONDS = 0.5
SECURITY = "/usr/bin/security"
# The subject the routing service gives its authority (authority.go).
AUTHORITY_COMMON_NAME = "TunnelBoard Local Unavailable Page"
AUTHORITY_ORGANIZATION = "TunnelBoard"
_PEM_CERTIFICATE_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END CERTIFICATE-----"
)
_OID_COMMON_NAME = bytes.fromhex("550403")
_OID_ORGANIZATION = bytes.fromhex("55040a")
_OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")


def _tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """One DER element at `offset`: its tag, where its value starts and ends."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER element")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER element")
    return tag, offset, end


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """The elements inside a constructed value: (tag, element start, value start, end)."""
    items = []
    offset = start
    while offset < end:
        tag, value_start, value_end = _tlv(data, offset)
        items.append((tag, offset, value_start, value_end))
        offset = value_end
    if offset != end:
        raise ValueError("invalid DER structure")
    return items


def _name_attributes(data: bytes, start: int, end: int) -> dict[bytes, list[str]]:
    attributes: dict[bytes, list[str]] = {}
    for _set_tag, _element, set_start, set_end in _children(data, start, end):
        for _tag, _item, pair_start, pair_end in _children(data, set_start, set_end):
            pair = _children(data, pair_start, pair_end)
            if len(pair) != 2 or pair[0][0] != 0x06:
                raise ValueError("invalid name attribute")
            oid = data[pair[0][2] : pair[0][3]]
            value = data[pair[1][2] : pair[1][3]].decode("utf-8", "strict")
            attributes.setdefault(oid, []).append(value)
    return attributes


def _not_found(result: subprocess.CompletedProcess) -> bool:
    """Whether `security` failed only because the item is not there."""
    detail = f"{result.stdout or ''} {result.stderr or ''}".lower()
    return "could not be found" in detail or "not found" in detail


def validate_authority_certificate(certificate: str) -> bytes:
    """Accept exactly the routing service's own root, and return its DER.

    One PEM certificate and nothing else; self-issued with the authority's
    subject; a CA by its basic constraints. Anything else the service might return
    is refused before it can reach the trust store.
    """
    if not isinstance(certificate, str) or len(certificate) > 16_384:
        raise TunnelBoardError("the routing service returned an invalid certificate")
    blocks = _PEM_CERTIFICATE_RE.findall(certificate)
    if len(blocks) != 1 or _PEM_CERTIFICATE_RE.sub("", certificate).strip():
        raise TunnelBoardError("the routing service must return exactly one certificate")
    try:
        der = base64.b64decode("".join(blocks[0].split()), validate=True)
        tag, start, end = _tlv(der, 0)
        if tag != 0x30 or end != len(der):
            raise ValueError("not a certificate")
        tbs_tag, _tbs, tbs_start, tbs_end = _children(der, start, end)[0]
        if tbs_tag != 0x30:
            raise ValueError("not a certificate")
        fields = _children(der, tbs_start, tbs_end)
        if fields and fields[0][0] == 0xA0:
            fields = fields[1:]
        # serial, signature algorithm, issuer, validity, subject, key, extras
        if len(fields) < 6:
            raise ValueError("incomplete certificate")
        issuer, subject = fields[2], fields[4]
        if der[issuer[1] : issuer[3]] != der[subject[1] : subject[3]]:
            raise ValueError("not self-issued")
        names = _name_attributes(der, subject[2], subject[3])
        if names.get(_OID_COMMON_NAME) != [AUTHORITY_COMMON_NAME] or names.get(
            _OID_ORGANIZATION
        ) != [AUTHORITY_ORGANIZATION]:
            raise ValueError("unexpected subject")
        is_authority = False
        for field_tag, _element, field_start, field_end in fields[6:]:
            if field_tag != 0xA3:
                continue
            (_seq, _e, extensions_start, extensions_end), = _children(
                der, field_start, field_end
            )
            for _tag, _ext, ext_start, ext_end in _children(
                der, extensions_start, extensions_end
            ):
                parts = _children(der, ext_start, ext_end)
                if der[parts[0][2] : parts[0][3]] != _OID_BASIC_CONSTRAINTS:
                    continue
                octets = parts[-1]
                (_c, _ce, constraints_start, constraints_end), = _children(
                    der, octets[2], octets[3]
                )
                values = _children(der, constraints_start, constraints_end)
                is_authority = bool(
                    values
                    and values[0][0] == 0x01
                    and der[values[0][2] : values[0][3]] == b"\xff"
                )
        if not is_authority:
            raise ValueError("not a certificate authority")
    except (ValueError, IndexError, binascii.Error, UnicodeDecodeError) as error:
        raise TunnelBoardError(
            "the routing service returned a certificate that is not its authority"
        ) from error
    return der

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


def pem_certificates(text: str | None) -> list[str]:
    """Every PEM certificate in a tool's output."""
    return [
        match.group(0) + "\n" for match in _PEM_CERTIFICATE_RE.finditer(text or "")
    ]


class UnavailablePageTrustDeclined(TunnelBoardError):
    """The operator cancelled or refused the system's trust confirmation."""


class UnavailablePageTrust:
    """Trust the service's authority for SSL in the user's login keychain (macOS).

    The user trust domain needs the operator's own confirmation and no
    administrator rights. Verification asks the operating system to evaluate a
    probe certificate issued for a reserved name, so it reflects exactly what a
    browser using the system trust store would decide.
    """

    # What the trust covers, for the interface: the whole system or the browsers.
    store = "system"

    def __init__(
        self,
        client_factory: ClientFactory,
        *,
        system: str | None = None,
        runner: Runner = _run,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        temporary_root: Path | None = None,
    ) -> None:
        self.client_factory = client_factory
        self.system = system or platform.system()
        self.runner = runner
        self.clock = clock
        self.sleep = sleep
        self.temporary_root = temporary_root
        self._lock = threading.Lock()
        # One trust change at a time, so the operator never answers two prompts.
        self._change_lock = threading.RLock()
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
        if certificate is not None:
            validate_authority_certificate(certificate)
        return result

    @staticmethod
    def _record_path(settings: Any) -> Path:
        return Path(settings.source).parent / "data/runtime/unavailable-page/trusted-authority.pem"

    @staticmethod
    def _decline_path(settings: Any) -> Path:
        return Path(settings.source).parent / "data/runtime/unavailable-page/trust-declined"

    def declined(self, settings: Any) -> bool:
        """Whether the operator turned down trust and has not asked for it since."""
        try:
            return self._decline_path(settings).is_file()
        except (OSError, TypeError):
            return False

    def remember_decline(self, settings: Any, declined: bool) -> None:
        """Stop, or resume, trusting the authority whenever the service comes up.

        Only an explicit request from Settings clears a remembered decline.
        """
        path = self._decline_path(settings)
        if not declined:
            path.unlink(missing_ok=True)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        # Windows has no O_NOFOLLOW.
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, 0o600)
        os.close(descriptor)

    def wait_until_available(
        self, settings: Any, timeout: float = SERVICE_READY_TIMEOUT_SECONDS
    ) -> bool:
        """Wait until the service answers certificate requests, or give up.

        A service that answers but does not know the action is outdated, and
        waiting longer would not change that.
        """
        if not self.supported:
            return False
        deadline = self.clock() + timeout
        while True:
            try:
                self._certificate(settings, "read")
                return True
            except TunnelBoardError as error:
                if getattr(error, "code", None) == "unsupported_action":
                    return False
            except (OSError, ValueError):
                pass
            if self.clock() >= deadline:
                return False
            self.sleep(SERVICE_READY_INTERVAL_SECONDS)

    def _recorded(self, settings: Any) -> str | None:
        """The authority this application last added to the trust store, if any."""
        try:
            path = self._record_path(settings)
            if path.is_symlink():
                return None
            certificate = path.read_text(encoding="ascii")
            validate_authority_certificate(certificate)
        except (OSError, TypeError, UnicodeDecodeError, TunnelBoardError):
            return None
        return certificate

    def _record(self, settings: Any, certificate: str | None) -> None:
        path = self._record_path(settings)
        if certificate is None:
            path.unlink(missing_ok=True)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, name = tempfile.mkstemp(prefix=".trusted-authority.", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="ascii") as stream:
                stream.write(certificate)
            os.chmod(name, 0o600)
            os.replace(name, path)
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise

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
            outdated = getattr(error, "code", None) == "unsupported_action"
            return {
                "supported": True,
                "installed": False,
                "trusted": False,
                "available": False,
                # Lets the interface ask for a service update rather than for
                # routing to be set up. `service_outdated` is kept for clients
                # that predate `reason`.
                "reason": "service_outdated" if outdated else "service_unavailable",
                "service_outdated": outdated,
            }
        return {
            "supported": True,
            "available": True,
            "store": self.store,
            "installed": installed,
            "trusted": installed and self.trusted(settings),
        }

    def _add(self, authority: str) -> bool:
        """Trust the certificate in this file; false when the operator refused."""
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
                authority,
            ]
        )
        return result.returncode == 0

    def ensure(self, settings: Any, before: Callable[[], None] | None = None) -> str:
        """Trust the authority of a service that is up, unless the operator said no.

        `before` runs only when trust is about to change, which may show the
        system's own confirmation. A decline is remembered and never asked again.
        """
        with self._change_lock:
            if self.trusted(settings, refresh=True):
                return "trusted"
            if self.declined(settings):
                return "declined"
            if before is not None:
                before()
            self.install(settings)
            return "installed"

    def claim_new_browsers(self) -> bool:
        """Whether a browser with its own trust store appeared since the last call."""
        return False

    def install(self, settings: Any) -> dict[str, Any]:
        with self._change_lock:
            return self._install(settings)

    def _install(self, settings: Any) -> dict[str, Any]:
        if not self.supported:
            raise TunnelBoardError(
                "HTTPS for the unavailable page is not supported on this system"
            )
        certificate = self._certificate(settings, "create").get("certificate")
        if not certificate:
            raise TunnelBoardError("the routing service did not create the certificate")
        directory, paths = self._files({"authority": certificate})
        with directory:
            accepted = self._add(paths["authority"])
        self._forget()
        if not accepted:
            # Remembered so a later service update does not ask again; asking
            # from Settings always prompts.
            self.remember_decline(settings, True)
            raise UnavailablePageTrustDeclined(
                "the certificate was not trusted; the request was cancelled or refused"
            )
        self.remember_decline(settings, False)
        previous = self._recorded(settings)
        # Remembered so the trust can be removed later even when the service, or
        # its authority, is already gone.
        self._record(settings, certificate)
        if previous is not None and previous.strip() != certificate.strip():
            # The service replaced its authority; the old root is no longer used.
            try:
                self._untrust(previous)
            except (TunnelBoardError, OSError, subprocess.SubprocessError, ValueError):
                pass
        if not self.trusted(settings, refresh=True):
            raise TunnelBoardError("the system did not confirm trust in the certificate")
        return self.status(settings)

    def remove(self, settings: Any) -> dict[str, Any]:
        """Untrust the authority, then let the service delete it.

        The trust is removed first and every step is checked: deleting the
        authority while its root stays trusted would leave an orphaned root in the
        login keychain. The authority this application recorded trusting is
        untrusted even when the service is not running; with neither, roots with
        the authority's subject are looked up by name. A failure stops before the
        service deletes anything.
        """
        with self._change_lock:
            return self._remove(settings)

    def _remove(self, settings: Any) -> dict[str, Any]:
        if not self.supported:
            return {"supported": False, "installed": False, "trusted": False}
        try:
            certificate = self._certificate(settings, "read").get("certificate")
            service_available = True
        except TunnelBoardError:
            certificate, service_available = None, False
        recorded = self._recorded(settings)
        candidates = []
        for candidate in (certificate, recorded):
            if candidate and candidate.strip() not in {item.strip() for item in candidates}:
                candidates.append(candidate)
        if not candidates:
            candidates = self._certificates_by_name()
        for candidate in candidates:
            self._untrust(candidate)
        self._record(settings, None)
        self._forget()
        if service_available:
            self._certificate(settings, "remove")
        self._forget()
        return self.status(settings)

    def _certificates_by_name(self) -> list[str]:
        """Authorities with the service's subject in the login keychain."""
        result = self.runner(
            [
                SECURITY,
                "find-certificate",
                "-a",
                "-p",
                "-c",
                AUTHORITY_COMMON_NAME,
                self._login_keychain(),
            ],
            timeout=20,
        )
        if result.returncode != 0:
            return []
        found = []
        for candidate in pem_certificates(result.stdout):
            try:
                validate_authority_certificate(candidate)
            except TunnelBoardError:
                continue
            found.append(candidate)
        return found

    def _untrust(self, certificate: str) -> None:
        der = validate_authority_certificate(certificate)
        fingerprint = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
        directory, paths = self._files({"authority": certificate})
        with directory:
            untrusted = self.runner(
                [SECURITY, "remove-trusted-cert", paths["authority"]], timeout=120
            )
        if untrusted.returncode != 0 and not _not_found(untrusted):
            raise TunnelBoardError(
                "the certificate is still trusted; the request was cancelled or refused"
            )
        keychain = self._login_keychain()
        deleted = self.runner(
            [SECURITY, "delete-certificate", "-Z", fingerprint, keychain], timeout=20
        )
        if deleted.returncode != 0 and self._present(fingerprint, keychain):
            raise TunnelBoardError("the certificate could not be deleted from the keychain")

    def _present(self, fingerprint: str, keychain: str) -> bool:
        listed = self.runner(
            [SECURITY, "find-certificate", "-a", "-Z", "-c", AUTHORITY_COMMON_NAME, keychain],
            timeout=20,
        )
        if listed.returncode != 0:
            return _not_found(listed) is False
        return fingerprint in (listed.stdout or "").upper()
