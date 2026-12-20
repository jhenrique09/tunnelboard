# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Operating-system credential vault boundary for durable VPN passwords.

The optional ``keyring`` dependency is deliberately imported only by the concrete
adapter.  Importing TunnelBoard's standard-library CLI must never discover or select a
keyring backend as a side effect.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import secrets
import sys
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from .errors import TunnelBoardError
from .localization import Message


SERVICE_NAME = "app.tunnelboard.credentials"
PAYLOAD_SCHEMA = 1
REFERENCE_RE = re.compile(r"^vpn_[A-Za-z0-9_-]{32,64}$")
MAX_USERNAME_CHARS = 1024
MAX_PASSWORD_CHARS = 4096
# Windows generic credential blobs are limited to 2,560 bytes. keyring's Windows
# backend writes text as UTF-16, so enforce the same portable bound everywhere.
MAX_WINDOWS_BLOB_BYTES = 2560


class CredentialStoreReadiness(str, Enum):
    AVAILABLE = "available"
    DEPENDENCY_MISSING = "dependency_missing"
    SERVICE_UNAVAILABLE = "service_unavailable"
    LOCKED_OR_DENIED = "locked_or_denied"
    OPERATION_FAILED = "operation_failed"


class CredentialStoreOutcome(str, Enum):
    NOT_FOUND = "not_found"
    CORRUPT = "corrupt"
    OPERATION_FAILED = "operation_failed"


@dataclass(frozen=True, repr=False)
class VpnCredential:
    username: str
    password: str


class CredentialStoreError(TunnelBoardError):
    """A stable, secret-free failure at the credential store boundary."""

    def __init__(
        self,
        outcome: CredentialStoreReadiness | CredentialStoreOutcome,
        operation: str,
        reference: str | None = None,
    ) -> None:
        self.outcome = outcome
        self.operation = operation
        self.reference_hint = _reference_hint(reference)
        super().__init__(
            f"credential store {outcome.value} during {operation}",
            operator_message=Message(f"error.credential_store.{outcome.value}", {}),
        )

    def __repr__(self) -> str:
        return (
            f"CredentialStoreError(outcome={self.outcome.value!r}, "
            f"operation={self.operation!r}, reference_hint={self.reference_hint!r})"
        )


class CredentialStore(Protocol):
    def readiness(self) -> CredentialStoreReadiness: ...

    def get(self, reference: str) -> VpnCredential | None: ...

    def replace(self, reference: str, credential: VpnCredential) -> None: ...

    def delete(self, reference: str) -> None: ...


def new_credential_reference() -> str:
    return "vpn_" + secrets.token_urlsafe(24)


def validate_credential_reference(reference: str) -> str:
    if not isinstance(reference, str) or REFERENCE_RE.fullmatch(reference) is None:
        raise CredentialStoreError(CredentialStoreOutcome.OPERATION_FAILED, "validate")
    return reference


def _reference_hint(reference: str | None) -> str | None:
    if not reference:
        return None
    return hashlib.sha256(reference.encode("utf-8", errors="replace")).hexdigest()[:12]


def encode_credential(credential: VpnCredential) -> str:
    if not isinstance(credential.username, str) or not isinstance(credential.password, str):
        raise CredentialStoreError(CredentialStoreOutcome.OPERATION_FAILED, "encode")
    if len(credential.username) > MAX_USERNAME_CHARS:
        raise CredentialStoreError(CredentialStoreOutcome.OPERATION_FAILED, "encode")
    if not credential.password or len(credential.password) > MAX_PASSWORD_CHARS:
        raise CredentialStoreError(CredentialStoreOutcome.OPERATION_FAILED, "encode")
    try:
        payload = json.dumps(
            {
                "schema": PAYLOAD_SCHEMA,
                "username": credential.username,
                "password": credential.password,
            },
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        payload_size = len(payload.encode("utf-16-le"))
    except (TypeError, UnicodeEncodeError) as error:
        raise CredentialStoreError(
            CredentialStoreOutcome.OPERATION_FAILED, "encode"
        ) from error
    if payload_size > MAX_WINDOWS_BLOB_BYTES:
        raise CredentialStoreError(CredentialStoreOutcome.OPERATION_FAILED, "encode")
    return payload


def decode_credential(payload: str) -> VpnCredential:
    try:
        value = json.loads(payload)
    except (TypeError, json.JSONDecodeError) as error:
        raise CredentialStoreError(CredentialStoreOutcome.CORRUPT, "decode") from error
    if (
        not isinstance(value, dict)
        or set(value) != {"schema", "username", "password"}
        or value.get("schema") != PAYLOAD_SCHEMA
        or not isinstance(value.get("username"), str)
        or not isinstance(value.get("password"), str)
    ):
        raise CredentialStoreError(CredentialStoreOutcome.CORRUPT, "decode")
    credential = VpnCredential(value["username"], value["password"])
    try:
        canonical = encode_credential(credential)
    except CredentialStoreError as error:
        raise CredentialStoreError(CredentialStoreOutcome.CORRUPT, "decode") from error
    if canonical != payload:
        raise CredentialStoreError(CredentialStoreOutcome.CORRUPT, "decode")
    return credential


def _classify_backend_error(error: BaseException) -> CredentialStoreReadiness:
    name = type(error).__name__.lower()
    module = type(error).__module__.lower()
    safe_type = f"{module}.{name}"
    if any(
        token in safe_type
        for token in ("locked", "denied", "cancel", "dismiss", "permission", "auth")
    ):
        return CredentialStoreReadiness.LOCKED_OR_DENIED
    if any(
        token in safe_type
        for token in ("dbus", "secretservice", "nosuch", "initerror", "unavailable")
    ):
        return CredentialStoreReadiness.SERVICE_UNAVAILABLE
    return CredentialStoreReadiness.OPERATION_FAILED


class SystemCredentialStore:
    """Serialized adapter around exactly one approved native keyring backend."""

    def __init__(self, platform: str | None = None) -> None:
        self.platform = platform or sys.platform
        self._lock = threading.Lock()
        self._backend: object | None = None
        self._readiness = CredentialStoreReadiness.AVAILABLE
        try:
            self._backend = self._construct_backend(self.platform)
            # Backend priority performs only its native availability probe. In
            # particular, Secret Service checks the current D-Bus session without
            # opening, unlocking, or creating an item.
            _ = self._backend.priority
        except (ImportError, ModuleNotFoundError) as error:
            self._readiness = CredentialStoreReadiness.DEPENDENCY_MISSING
            self._initialization_error = error
        except Exception as error:
            self._readiness = _classify_backend_error(error)
            self._initialization_error = error

    @staticmethod
    def _construct_backend(platform: str) -> object:
        if platform == "darwin":
            module = importlib.import_module("keyring.backends.macOS")
            backend_type = module.Keyring
            backend = backend_type()
            backend.keychain = None
        elif platform == "win32":
            module = importlib.import_module("keyring.backends.Windows")
            backend_type = module.WinVaultKeyring
            backend = backend_type()
            backend.persist = "local machine"
            if backend.persist != module.win32cred.CRED_PERSIST_LOCAL_MACHINE:
                raise RuntimeError("Windows credential persistence was not constrained")
        elif platform == "linux":
            module = importlib.import_module("keyring.backends.SecretService")
            backend_type = module.Keyring
            backend = backend_type()
            backend.appid = "TunnelBoard"
            backend.scheme = "default"
        else:
            raise RuntimeError("unsupported credential store platform")
        if type(backend) is not backend_type:
            raise RuntimeError("unexpected credential store backend")
        return backend

    def readiness(self) -> CredentialStoreReadiness:
        return self._readiness

    def backend_identity(self) -> str | None:
        if self._backend is None:
            return None
        return {
            "darwin": "macos-keychain",
            "win32": "windows-credential-manager-local-machine",
            "linux": "freedesktop-secret-service",
        }.get(self.platform)

    def _require_backend(self, operation: str, reference: str) -> object:
        validate_credential_reference(reference)
        if self._backend is None:
            raise CredentialStoreError(self._readiness, operation, reference)
        return self._backend

    def get(self, reference: str) -> VpnCredential | None:
        backend = self._require_backend("get", reference)
        try:
            with self._lock:
                payload = backend.get_password(SERVICE_NAME, reference)
        except Exception as error:
            self._readiness = _classify_backend_error(error)
            raise CredentialStoreError(self._readiness, "get", reference) from error
        self._readiness = CredentialStoreReadiness.AVAILABLE
        if payload is None:
            return None
        try:
            return decode_credential(payload)
        except CredentialStoreError as error:
            raise CredentialStoreError(error.outcome, "get", reference) from error

    def replace(self, reference: str, credential: VpnCredential) -> None:
        backend = self._require_backend("replace", reference)
        payload = encode_credential(credential)
        try:
            with self._lock:
                backend.set_password(SERVICE_NAME, reference, payload)
        except Exception as error:
            self._readiness = _classify_backend_error(error)
            raise CredentialStoreError(self._readiness, "replace", reference) from error
        self._readiness = CredentialStoreReadiness.AVAILABLE

    def delete(self, reference: str) -> None:
        backend = self._require_backend("delete", reference)
        try:
            with self._lock:
                backend.delete_password(SERVICE_NAME, reference)
        except Exception as error:
            # The macOS backend raises PasswordDeleteError for any failure, not
            # only for a missing item, so absence is confirmed with a read.
            if type(error).__name__ == "PasswordDeleteError" and self._absent(
                backend, reference
            ):
                self._readiness = CredentialStoreReadiness.AVAILABLE
                return
            self._readiness = _classify_backend_error(error)
            raise CredentialStoreError(self._readiness, "delete", reference) from error
        self._readiness = CredentialStoreReadiness.AVAILABLE


    def _absent(self, backend: object, reference: str) -> bool:
        try:
            with self._lock:
                return backend.get_password(SERVICE_NAME, reference) is None
        except Exception:
            return False


class MemoryCredentialStore:
    """Deterministic fake used by automated tests; never touches a system vault."""

    def __init__(self) -> None:
        self.items: dict[str, str] = {}
        self.read_count = 0
        self._lock = threading.Lock()

    def readiness(self) -> CredentialStoreReadiness:
        return CredentialStoreReadiness.AVAILABLE

    def get(self, reference: str) -> VpnCredential | None:
        validate_credential_reference(reference)
        with self._lock:
            self.read_count += 1
            payload = self.items.get(reference)
        return None if payload is None else decode_credential(payload)

    def replace(self, reference: str, credential: VpnCredential) -> None:
        validate_credential_reference(reference)
        payload = encode_credential(credential)
        with self._lock:
            self.items[reference] = payload

    def delete(self, reference: str) -> None:
        validate_credential_reference(reference)
        with self._lock:
            self.items.pop(reference, None)


def create_credential_store(platform: str | None = None) -> CredentialStore:
    return SystemCredentialStore(platform)
