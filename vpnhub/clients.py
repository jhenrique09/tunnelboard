"""Transactional local client onboarding, for every driver that imports a profile."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .core import (
    CLIENT_NAME_RE,
    DEFAULT_DRIVER,
    Client,
    generate,
    load_settings,
    normalize_openvpn_profile,
    parse_clients,
)
from .drivers import DriverDescriptor, driver_for, parse_authentication, resolve_driver_kind
from .errors import VpnHubError
from .endpoints import profile_gateways
from .storage import ConfigDocument, ConfigRepository


MAX_PROFILE_BYTES = 10 * 1024 * 1024
MAX_BUNDLE_BYTES = 10 * 1024 * 1024
MAX_SUPPORT_FILES = 32


@dataclass(frozen=True)
class ClientImport:
    name: str
    profile_filename: str = ""
    profile: bytes = b""
    username: str = ""
    password: str = ""
    support_files: tuple[tuple[str, bytes], ...] = ()
    driver: str = DEFAULT_DRIVER
    authentication: str | None = None
    driver_options: Mapping[str, Any] = field(default_factory=dict)

    @property
    def descriptor(self):
        return driver_for(self.driver)


def _safe_bundle_filename(filename: str) -> str:
    if (
        not filename
        or len(filename) > 255
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or Path(filename).name != filename
        or filename.startswith(".")
    ):
        raise VpnHubError(f"bundle filename must be a safe base name: {filename!r}")
    return filename


def _dotenv_value(value: str, label: str) -> str:
    if "\x00" in value or "\n" in value or "\r" in value:
        raise VpnHubError(f"{label} cannot contain line breaks or NUL bytes")
    return json.dumps(value, ensure_ascii=False)


def next_client_index(document: ConfigDocument) -> int:
    clients = parse_clients(document.get("clients", []))
    used = {client.index for client in clients}
    for index in range(1, 64001):
        if index not in used and 1080 + index <= 65535:
            return index
    raise VpnHubError("no client index is available")


class ClientFileStore:
    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root.resolve()
        self.clients_root = self.project_root / "clients"
        self.staging_root = self.project_root / "data" / "staging"
        self.trash_root = self.project_root / "data" / "trash"

    def stage(self, imported: ClientImport) -> Path:
        if not CLIENT_NAME_RE.fullmatch(imported.name):
            raise VpnHubError(
                "client name must start with a lowercase letter and contain only "
                "lowercase letters, digits, and hyphens"
            )
        if not imported.descriptor.needs_profile:
            return self._stage_without_profile(imported)
        profile_filename = _safe_bundle_filename(imported.profile_filename)
        suffix = imported.descriptor.profile_suffix
        if Path(profile_filename).suffix.lower() != suffix:
            raise VpnHubError(f"the imported profile must use the {suffix} extension")
        if not imported.profile or len(imported.profile) > MAX_PROFILE_BYTES:
            raise VpnHubError("the imported profile must be between 1 byte and 10 MiB")
        if bool(imported.username) != bool(imported.password):
            raise VpnHubError("username and password must both be provided or both be empty")
        if len(imported.support_files) > MAX_SUPPORT_FILES:
            raise VpnHubError(f"an imported bundle can contain at most {MAX_SUPPORT_FILES} files")
        filenames = {profile_filename.casefold()}
        total_bytes = len(imported.profile)
        validated_support: list[tuple[str, bytes]] = []
        for filename, content in imported.support_files:
            safe_name = _safe_bundle_filename(filename)
            folded = safe_name.casefold()
            if folded in filenames or folded == f"{imported.name}{suffix}".casefold():
                raise VpnHubError(f"duplicate bundle filename: {safe_name}")
            if not content:
                raise VpnHubError(f"bundle file cannot be empty: {safe_name}")
            filenames.add(folded)
            total_bytes += len(content)
            validated_support.append((safe_name, content))
        if total_bytes > MAX_BUNDLE_BYTES:
            raise VpnHubError("the complete imported bundle must not exceed 10 MiB")
        self.staging_root.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix=f"{imported.name}-", dir=self.staging_root)
        )
        staging.chmod(0o700)
        try:
            uploaded = staging / profile_filename
            uploaded.write_bytes(imported.profile)
            uploaded.chmod(0o600)
            for filename, content in validated_support:
                support_file = staging / filename
                support_file.write_bytes(content)
                support_file.chmod(0o600)
            output = staging / f"{imported.name}{suffix}"
            self._store_profile(imported.descriptor, uploaded, output, staging)
            output.chmod(0o600)
            self._write_credentials(staging, imported)
            return staging
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    @staticmethod
    def _store_profile(
        descriptor: DriverDescriptor, uploaded: Path, output: Path, staging: Path
    ) -> None:
        """Store the imported profile under the client's own name.

        Only an `.ovpn` is normalised, because it is the only format the host itself
        reads and rewrites. A vendor profile is kept exactly as it was downloaded and
        is parsed by the driver that understands it; running the OpenVPN normaliser
        over an Azure XML would reject a perfectly good file for having no `remote`
        directive. Either way the gateway is read here, so a profile that names none
        is refused at import instead of at the first connection attempt.
        """
        if descriptor.normalises_openvpn_profile:
            normalize_openvpn_profile(uploaded, output, staging, rewrite_paths=False)
        elif uploaded != output:
            shutil.copyfile(uploaded, output)
        if uploaded != output:
            uploaded.unlink()
        profile_gateways(descriptor, output)

    def _stage_without_profile(self, imported: ClientImport) -> Path:
        """Stage a gateway-configured driver, which imports no file at all.

        Its whole configuration is typed fields in clients.json; the only thing
        that can land here is the credential store, and only if one was given.
        """
        if imported.profile or imported.support_files:
            raise VpnHubError(
                f"{imported.driver} is configured by fields rather than an "
                "imported profile"
            )
        if bool(imported.username) != bool(imported.password):
            raise VpnHubError("username and password must both be provided or both be empty")
        self.staging_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f"{imported.name}-", dir=self.staging_root))
        staging.chmod(0o700)
        try:
            self._write_credentials(staging, imported)
            return staging
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    @staticmethod
    def _write_credentials(staging: Path, imported: ClientImport) -> None:
        if not imported.username:
            return
        # No driver ever reads this file: it stays on the host, which answers the
        # driver's own credential challenge on stdin when one arrives.
        username_key, password_key = "VPN_USERNAME", "VPN_PASSWORD"
        credentials = staging / ".env"
        credentials.write_text(
            f"{username_key}={_dotenv_value(imported.username, 'username')}\n"
            f"{password_key}={_dotenv_value(imported.password, 'password')}\n",
            encoding="utf-8",
            newline="\n",
        )
        credentials.chmod(0o600)

    def commit(self, name: str, staging: Path) -> Path:
        target = self.clients_root / name
        if target.exists():
            raise VpnHubError(f"client directory already exists: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(staging, target)
        return target

    def discard(self, staging: Path) -> None:
        if staging.parent.resolve() != self.staging_root.resolve():
            raise VpnHubError("refusing to discard an unexpected staging directory")
        shutil.rmtree(staging, ignore_errors=True)

    def quarantine(self, name: str) -> Path | None:
        target = self.clients_root / name
        if target.is_symlink():
            raise VpnHubError(f"refusing to remove symlinked client directory: {name}")
        if not target.exists():
            return None
        if target.parent.resolve() != self.clients_root.resolve() or not target.is_dir():
            raise VpnHubError(f"refusing to remove an unexpected client path: {name}")
        self.trash_root.mkdir(parents=True, exist_ok=True)
        quarantine = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=self.trash_root))
        quarantine.rmdir()
        os.replace(target, quarantine)
        return quarantine

    def restore(self, name: str, quarantine: Path) -> None:
        target = self.clients_root / name
        if quarantine.parent.resolve() != self.trash_root.resolve():
            raise VpnHubError("refusing to restore an unexpected quarantine directory")
        if target.exists() or target.is_symlink():
            raise VpnHubError(f"cannot restore client directory because it exists: {name}")
        os.replace(quarantine, target)

    def purge(self, quarantine: Path) -> None:
        if quarantine.parent.resolve() != self.trash_root.resolve():
            raise VpnHubError("refusing to purge an unexpected quarantine directory")
        shutil.rmtree(quarantine)


class ClientService:
    def __init__(
        self,
        repository: ConfigRepository,
        files: ClientFileStore,
        generator=generate,
    ) -> None:
        self.repository = repository
        self.files = files
        self.generator = generator
        self._lock = threading.Lock()

    def create(self, imported: ClientImport) -> tuple[Client, list[str]]:
        with self._lock:
            return self._create_locked(imported)

    def update_gateway(
        self,
        name: str,
        authentication: str,
        driver_options: Mapping[str, Any],
    ) -> tuple[Client, list[str]]:
        """Update a field-configured connection without touching routes or secrets."""
        with self._lock:
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            current = next((client for client in parsed if client.name == name), None)
            if current is None:
                raise VpnHubError(f"unknown client: {name}")
            if current.descriptor.needs_profile:
                raise VpnHubError(
                    f"{current.descriptor.label} is configured by an imported profile"
                )

            method = parse_authentication(
                authentication, current.driver, "authentication"
            )
            candidate = json.loads(json.dumps(original))
            entry = next(
                item
                for item in candidate["clients"]
                if isinstance(item, dict) and item.get("name") == name
            )
            entry["authentication"] = method.value
            entry["driver_config"] = dict(driver_options)
            updated_clients = parse_clients(candidate["clients"])
            updated = next(client for client in updated_clients if client.name == name)

            try:
                self.repository.replace(candidate)
                warnings = self.generator(
                    load_settings(self.repository.path), skip_host_checks=True
                )
            except Exception:
                self.repository.replace(original)
                # Generation may have replaced part of the ignored runtime tree
                # before it failed. Restore it from the source of truth as well.
                try:
                    self.generator(
                        load_settings(self.repository.path), skip_host_checks=True
                    )
                except Exception:
                    pass
                raise
            return updated, warnings

    def _create_locked(self, imported: ClientImport) -> tuple[Client, list[str]]:
        original = self.repository.read()
        clients = original.get("clients")
        if not isinstance(clients, list):
            raise VpnHubError("clients must be a JSON array")
        if any(isinstance(item, dict) and item.get("name") == imported.name for item in clients):
            raise VpnHubError(f"client already exists: {imported.name}")
        index = next_client_index(original)
        kind = resolve_driver_kind(imported.driver)
        descriptor = driver_for(kind)
        authentication = parse_authentication(
            imported.authentication, kind, "authentication"
        )
        entry: dict[str, Any] = {
            "name": imported.name,
            "index": index,
            # New entries are written with `driver`. Existing `type` entries keep
            # working; nothing rewrites a file that already has one.
            "driver": kind,
            "authentication": authentication.value,
            "config": f"{imported.name}{descriptor.profile_suffix}"
            if descriptor.needs_profile
            else None,
            "driver_config": dict(imported.driver_options),
            "domains": [],
            "internal_dns": None,
            "subnets": [],
            "aliases": [],
            "test_hosts": [],
            "databases": [],
        }
        if entry["config"] is None:
            del entry["config"]
        candidate = json.loads(json.dumps(original))
        candidate_clients = candidate["clients"]
        candidate_clients.append(entry)
        parsed = parse_clients(candidate_clients)
        selected = next(client for client in parsed if client.name == imported.name)
        staging = self.files.stage(imported)
        committed: Path | None = None
        try:
            committed = self.files.commit(imported.name, staging)
            self.repository.replace(candidate)
            warnings = self.generator(
                load_settings(self.repository.path), skip_host_checks=True
            )
        except Exception:
            if committed:
                shutil.rmtree(committed, ignore_errors=True)
            elif staging.exists():
                self.files.discard(staging)
            self.repository.replace(original)
            raise
        return selected, warnings

    def remove(self, name: str) -> tuple[Client, list[str]]:
        with self._lock:
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            selected = next((client for client in parsed if client.name == name), None)
            if selected is None:
                raise VpnHubError(f"unknown client: {name}")

            candidate = json.loads(json.dumps(original))
            candidate["clients"] = [
                item
                for item in candidate["clients"]
                if not (isinstance(item, dict) and item.get("name") == name)
            ]
            parse_clients(candidate["clients"])
            quarantine = self.files.quarantine(name)
            try:
                self.repository.replace(candidate)
                warnings = self.generator(
                    load_settings(self.repository.path), skip_host_checks=True
                )
            except Exception:
                self.repository.replace(original)
                if quarantine is not None and quarantine.exists():
                    self.files.restore(name, quarantine)
                raise
            if quarantine is not None:
                self.files.purge(quarantine)
            return selected, warnings
