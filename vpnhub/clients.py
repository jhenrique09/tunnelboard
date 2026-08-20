"""Transactional local client onboarding, for every driver that imports a profile."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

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


@dataclass(frozen=True)
class ClientUpdate:
    """Editable connection metadata and credential-store intent.

    The driver itself and the allocated index are deliberately absent. Changing
    either would turn an edit into a different connection or silently move its
    loopback endpoint. Credentials use an explicit action so an empty browser
    field can never erase the existing protected store by accident.
    """

    name: str
    authentication: str
    driver_options: Mapping[str, Any] = field(default_factory=dict)
    credentials: str = "keep"
    username: str = ""
    password: str = ""
    profile_filename: str | None = None
    profile: bytes | None = None
    support_files: tuple[tuple[str, bytes], ...] = ()

    @property
    def replaces_profile(self) -> bool:
        return self.profile_filename is not None or self.profile is not None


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

    def rename_bundle(
        self,
        current_name: str,
        new_name: str,
        current_config: str | None,
        new_config: str | None,
    ) -> bool:
        """Rename one managed client directory and its primary profile atomically.

        Supporting certificates and keys keep their names because the imported
        profile can refer to them. Only the primary profile is named after the
        connection by the importer and follows a connection rename.
        """
        if current_name == new_name:
            return True
        if not CLIENT_NAME_RE.fullmatch(new_name):
            raise VpnHubError(
                "client name must start with a lowercase letter and contain only "
                "lowercase letters, digits, and hyphens"
            )
        source = self.clients_root / current_name
        target = self.clients_root / new_name
        if source.is_symlink():
            raise VpnHubError(f"client directory is missing or unsafe: {current_name}")
        if target.exists() or target.is_symlink():
            raise VpnHubError(f"client directory already exists: {new_name}")
        if not source.exists() and current_config is None and new_config is None:
            target.mkdir(parents=True, mode=0o700)
            return False
        if not source.is_dir():
            raise VpnHubError(f"client directory is missing or unsafe: {current_name}")
        os.replace(source, target)
        profile_renamed = False
        try:
            if current_config != new_config:
                if current_config is None or new_config is None:
                    raise VpnHubError("a profile-backed connection must keep its profile")
                current_profile = target / current_config
                new_profile = target / new_config
                target_root = target.resolve()
                if (
                    not current_profile.resolve().is_relative_to(target_root)
                    or current_profile.is_symlink()
                    or not current_profile.is_file()
                ):
                    raise VpnHubError(
                        f"client profile is missing or unsafe: {current_config}"
                    )
                if (
                    not new_profile.resolve().is_relative_to(target_root)
                    or new_profile.exists()
                    or new_profile.is_symlink()
                ):
                    raise VpnHubError(
                        f"the renamed profile would replace an existing file: {new_config}"
                    )
                new_profile.parent.mkdir(parents=True, exist_ok=True)
                os.replace(current_profile, new_profile)
                profile_renamed = True
        except Exception:
            if profile_renamed and current_config is not None and new_config is not None:
                os.replace(target / new_config, target / current_config)
            os.replace(target, source)
            raise
        return True

    def credentials_snapshot(self, name: str) -> tuple[bytes, int] | None:
        directory = self.clients_root / name
        if directory.is_symlink():
            raise VpnHubError(f"client directory is missing or unsafe: {name}")
        if not directory.exists():
            return None
        if not directory.is_dir():
            raise VpnHubError(f"client directory is missing or unsafe: {name}")
        credentials = directory / ".env"
        if credentials.is_symlink():
            raise VpnHubError(f"refusing to read symlinked credentials for {name}")
        if not credentials.exists():
            return None
        if not credentials.is_file():
            raise VpnHubError(f"credentials path is not a regular file for {name}")
        return credentials.read_bytes(), stat.S_IMODE(credentials.stat().st_mode)

    def replace_credentials(self, name: str, content: bytes | None) -> None:
        directory = self.clients_root / name
        if directory.is_symlink():
            raise VpnHubError(f"client directory is missing or unsafe: {name}")
        if not directory.exists():
            directory.mkdir(parents=True, mode=0o700)
        if not directory.is_dir():
            raise VpnHubError(f"client directory is missing or unsafe: {name}")
        credentials = directory / ".env"
        if credentials.is_symlink():
            raise VpnHubError(f"refusing to replace symlinked credentials for {name}")
        if content is None:
            credentials.unlink(missing_ok=True)
            return
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".credentials-", dir=directory
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(0o600)
            os.replace(temporary, credentials)
        finally:
            temporary.unlink(missing_ok=True)

    def preserve_credentials_in_staging(
        self, staging: Path, snapshot: tuple[bytes, int] | None
    ) -> None:
        """Copy an opaque protected credential store into a replacement bundle."""
        if snapshot is None:
            return
        if staging.parent.resolve() != self.staging_root.resolve():
            raise VpnHubError("refusing to modify an unexpected staging directory")
        credentials = staging / ".env"
        if credentials.exists() or credentials.is_symlink():
            raise VpnHubError("replacement staging already contains credentials")
        credentials.write_bytes(snapshot[0])
        credentials.chmod(snapshot[1])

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

    def update(
        self,
        current_name: str,
        update: ClientUpdate,
        before_commit: Callable[[Client], None] | None = None,
    ) -> tuple[Client, list[str]]:
        """Update one stopped connection's editable local registration.

        The API owns the runtime precondition. This transaction owns the source of
        truth, protected credential file, imported bundle name and generated tree;
        if validation or generation fails, all four return to their prior state.
        """
        with self._lock:
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            current = next(
                (client for client in parsed if client.name == current_name), None
            )
            if current is None:
                raise VpnHubError(f"unknown client: {current_name}")
            if not CLIENT_NAME_RE.fullmatch(update.name):
                raise VpnHubError(
                    "client name must start with a lowercase letter and contain only "
                    "lowercase letters, digits, and hyphens"
                )
            if update.credentials not in {"keep", "replace", "remove"}:
                raise VpnHubError("credentials must be keep, replace, or remove")
            if update.replaces_profile:
                if not current.descriptor.needs_profile:
                    raise VpnHubError(
                        f"{current.descriptor.label} is configured by fields rather "
                        "than an imported profile"
                    )
                if update.profile_filename is None or update.profile is None:
                    raise VpnHubError(
                        "profile filename and content must both be provided"
                    )
            elif update.support_files:
                raise VpnHubError(
                    "support files can be replaced only with a new primary profile"
                )
            if update.credentials == "replace":
                if not update.username or not update.password:
                    raise VpnHubError(
                        "username and password must both be provided when replacing credentials"
                    )
                credential_content = (
                    f"VPN_USERNAME={_dotenv_value(update.username, 'username')}\n"
                    f"VPN_PASSWORD={_dotenv_value(update.password, 'password')}\n"
                ).encode("utf-8")
            else:
                if update.username or update.password:
                    raise VpnHubError(
                        "username and password are accepted only when replacing credentials"
                    )
                credential_content = None

            method = parse_authentication(
                update.authentication, current.driver, "authentication"
            )
            candidate = json.loads(json.dumps(original))
            entry = next(
                item
                for item in candidate["clients"]
                if isinstance(item, dict) and item.get("name") == current_name
            )
            new_config = current.config
            if current.descriptor.needs_profile and current_name != update.name:
                new_config = f"{update.name}{current.descriptor.profile_suffix}"
                entry["config"] = new_config
            entry["name"] = update.name
            entry["authentication"] = method.value
            entry["driver_config"] = dict(update.driver_options)
            updated_clients = parse_clients(candidate["clients"])
            updated = next(
                client for client in updated_clients if client.name == update.name
            )

            credentials_before = self.files.credentials_snapshot(current_name)
            directory_existed = (self.files.clients_root / current_name).is_dir()
            replacement_staging: Path | None = None
            if update.replaces_profile:
                replacement_staging = self.files.stage(
                    ClientImport(
                        name=update.name,
                        profile_filename=update.profile_filename or "",
                        profile=update.profile or b"",
                        username=update.username if update.credentials == "replace" else "",
                        password=update.password if update.credentials == "replace" else "",
                        support_files=update.support_files,
                        driver=current.driver,
                        authentication=method.value,
                        driver_options=update.driver_options,
                    )
                )
                if update.credentials == "keep":
                    self.files.preserve_credentials_in_staging(
                        replacement_staging, credentials_before
                    )
            if before_commit is not None:
                # Runtime cleanup belongs to the caller, but happens only after the
                # complete candidate and protected store have passed validation.
                # A failure here leaves every persistent source untouched.
                try:
                    before_commit(current)
                except Exception:
                    if replacement_staging is not None and replacement_staging.exists():
                        self.files.discard(replacement_staging)
                    raise
            if replacement_staging is not None:
                previous_bundle: Path | None = None
                replacement_committed = False
                try:
                    previous_bundle = self.files.quarantine(current_name)
                    self.files.commit(update.name, replacement_staging)
                    replacement_committed = True
                    self.repository.replace(candidate)
                    warnings = self.generator(
                        load_settings(self.repository.path), skip_host_checks=True
                    )
                except Exception:
                    self.repository.replace(original)
                    if replacement_committed:
                        failed_bundle = self.files.quarantine(update.name)
                        if failed_bundle is not None:
                            self.files.purge(failed_bundle)
                    elif replacement_staging.exists():
                        self.files.discard(replacement_staging)
                    if previous_bundle is not None and previous_bundle.exists():
                        self.files.restore(current_name, previous_bundle)
                    try:
                        self.generator(
                            load_settings(self.repository.path), skip_host_checks=True
                        )
                    except Exception:
                        pass
                    raise
                if previous_bundle is not None:
                    self.files.purge(previous_bundle)
                return updated, warnings

            renamed = current_name != update.name
            credentials_changed = update.credentials != "keep"
            bundle_renamed = False
            bundle_source_moved = False
            credentials_applied = False
            try:
                if renamed:
                    bundle_source_moved = self.files.rename_bundle(
                        current_name, update.name, current.config, new_config
                    )
                    bundle_renamed = True
                if update.credentials == "replace":
                    self.files.replace_credentials(update.name, credential_content)
                    credentials_applied = True
                elif update.credentials == "remove":
                    self.files.replace_credentials(update.name, None)
                    credentials_applied = True
                self.repository.replace(candidate)
                warnings = self.generator(
                    load_settings(self.repository.path), skip_host_checks=True
                )
            except Exception:
                self.repository.replace(original)
                if credentials_changed and credentials_applied:
                    restore_content = (
                        credentials_before[0] if credentials_before is not None else None
                    )
                    self.files.replace_credentials(update.name, restore_content)
                    if credentials_before is not None:
                        (self.files.clients_root / update.name / ".env").chmod(
                            credentials_before[1]
                        )
                if bundle_renamed:
                    if bundle_source_moved:
                        self.files.rename_bundle(
                            update.name, current_name, new_config, current.config
                        )
                    else:
                        (self.files.clients_root / update.name).rmdir()
                elif not directory_existed and credentials_applied:
                    (self.files.clients_root / current_name).rmdir()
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
            "routes": [],
            "internal_dns": None,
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
