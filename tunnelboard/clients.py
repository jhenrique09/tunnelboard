# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Transactional local client onboarding, for every driver that imports a profile."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import sys
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .core import (
    CLIENT_NAME_RE,
    DEFAULT_DRIVER,
    Client,
    generate,
    load_settings,
    normalize_openvpn_profile,
    normalize_group_name,
    parse_clients,
    reserved_host_ports,
)
from .drivers import DriverDescriptor, driver_for, parse_authentication, resolve_driver_kind
from .credentials import (
    CredentialStore,
    CredentialStoreError,
    CredentialStoreOutcome,
    VpnCredential,
    new_credential_reference,
)
from .errors import TunnelBoardError
from .endpoints import profile_gateways
from .storage import ConfigDocument, ConfigRepository


MAX_PROFILE_BYTES = 10 * 1024 * 1024
MAX_BUNDLE_BYTES = 10 * 1024 * 1024
MAX_SUPPORT_FILES = 32


@dataclass(frozen=True, repr=False)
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
    configuration: Mapping[str, Any] | None = None

    @property
    def descriptor(self):
        return driver_for(self.driver)


@dataclass(frozen=True, repr=False)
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
        raise TunnelBoardError(f"bundle filename must be a safe base name: {filename!r}")
    return filename


def next_client_index(document: ConfigDocument) -> int:
    clients = parse_clients(document.get("clients", []))
    # A disabled entry is not parsed, but it keeps its index for when it is
    # enabled again.
    used = {
        item["index"]
        for item in document.get("clients", [])
        if isinstance(item, dict)
        and isinstance(item.get("index"), int)
        and not isinstance(item.get("index"), bool)
    }
    sing_box = document.get("sing_box")
    reserved = reserved_host_ports(clients)
    if isinstance(sing_box, dict):
        for key in ("clash_api", "unavailable_page"):
            value = sing_box.get(key)
            if isinstance(value, str) and value.rsplit(":", 1)[-1].isdigit():
                reserved.add(int(value.rsplit(":", 1)[-1]))
    for index in range(1, 64001):
        port = 1080 + index
        if index not in used and port <= 65535 and port not in reserved:
            return index
    raise TunnelBoardError("no client index is available")


def _rollback(*steps: Callable[[], object]) -> None:
    """Run every rollback step even when an earlier one fails.

    A rollback that stopped at its first failure left the later steps, such as
    restoring the previous bundle, undone. Failures are logged; the caller then
    raises the error that caused the rollback.
    """
    for step in steps:
        try:
            step()
        except Exception as error:
            print(f"Connection change rollback step failed: {error}", file=sys.stderr)


# Abandoned staging and trash entries older than this are removed at startup.
STALE_FILE_SECONDS = 24 * 60 * 60


class ClientFileStore:
    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root.resolve()
        self.clients_root = self.project_root / "clients"
        self.staging_root = self.project_root / "data" / "staging"
        self.trash_root = self.project_root / "data" / "trash"

    def stage(self, imported: ClientImport) -> Path:
        if not CLIENT_NAME_RE.fullmatch(imported.name):
            raise TunnelBoardError(
                "client name must start with a lowercase letter and contain only "
                "lowercase letters, digits, and hyphens"
            )
        if not imported.descriptor.needs_profile:
            return self._stage_without_profile(imported)
        profile_filename = _safe_bundle_filename(imported.profile_filename)
        suffix = imported.descriptor.profile_suffix
        if Path(profile_filename).suffix.lower() != suffix:
            raise TunnelBoardError(f"the imported profile must use the {suffix} extension")
        if not imported.profile or len(imported.profile) > MAX_PROFILE_BYTES:
            raise TunnelBoardError("the imported profile must be between 1 byte and 10 MiB")
        if bool(imported.username) != bool(imported.password):
            raise TunnelBoardError("username and password must both be provided or both be empty")
        if len(imported.support_files) > MAX_SUPPORT_FILES:
            raise TunnelBoardError(f"an imported bundle can contain at most {MAX_SUPPORT_FILES} files")
        filenames = {profile_filename.casefold()}
        total_bytes = len(imported.profile)
        validated_support: list[tuple[str, bytes]] = []
        for filename, content in imported.support_files:
            safe_name = _safe_bundle_filename(filename)
            folded = safe_name.casefold()
            if folded in filenames or folded == f"{imported.name}{suffix}".casefold():
                raise TunnelBoardError(f"duplicate bundle filename: {safe_name}")
            if not content:
                raise TunnelBoardError(f"bundle file cannot be empty: {safe_name}")
            filenames.add(folded)
            total_bytes += len(content)
            validated_support.append((safe_name, content))
        if total_bytes > MAX_BUNDLE_BYTES:
            raise TunnelBoardError("the complete imported bundle must not exceed 10 MiB")
        self.staging_root.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix=f"{imported.name}-", dir=self.staging_root)
        )
        staging.chmod(0o700)
        try:
            for filename, content in validated_support:
                support_file = staging / filename
                support_file.write_bytes(content)
                support_file.chmod(0o600)
            output = staging / f"{imported.name}{suffix}"
            # The upload is written outside the bundle: on a case-insensitive
            # filesystem `Acme.ovpn` and `acme.ovpn` are the same file, and
            # removing the upload would delete the stored profile.
            with tempfile.TemporaryDirectory(
                prefix=".upload-", dir=self.staging_root
            ) as upload_directory:
                Path(upload_directory).chmod(0o700)
                uploaded = Path(upload_directory) / profile_filename
                uploaded.write_bytes(imported.profile)
                uploaded.chmod(0o600)
                self._store_profile(imported.descriptor, uploaded, output, staging)
            output.chmod(0o600)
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
        else:
            shutil.copyfile(uploaded, output)
        profile_gateways(descriptor, output)

    def _stage_without_profile(self, imported: ClientImport) -> Path:
        """Stage a gateway-configured driver, which imports no file at all.

        Its whole configuration is typed fields in clients.json. Durable credentials
        belong exclusively to the operating-system vault.
        """
        if imported.profile or imported.support_files:
            raise TunnelBoardError(
                f"{imported.driver} is configured by fields rather than an "
                "imported profile"
            )
        if bool(imported.username) != bool(imported.password):
            raise TunnelBoardError("username and password must both be provided or both be empty")
        self.staging_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f"{imported.name}-", dir=self.staging_root))
        staging.chmod(0o700)
        return staging

    def commit(self, name: str, staging: Path) -> Path:
        target = self.clients_root / name
        if target.exists():
            raise TunnelBoardError(f"client directory already exists: {name}")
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
            raise TunnelBoardError(
                "client name must start with a lowercase letter and contain only "
                "lowercase letters, digits, and hyphens"
            )
        source = self.clients_root / current_name
        target = self.clients_root / new_name
        if source.is_symlink():
            raise TunnelBoardError(f"client directory is missing or unsafe: {current_name}")
        if target.exists() or target.is_symlink():
            raise TunnelBoardError(f"client directory already exists: {new_name}")
        if not source.exists() and current_config is None and new_config is None:
            target.mkdir(parents=True, mode=0o700)
            return False
        if not source.is_dir():
            raise TunnelBoardError(f"client directory is missing or unsafe: {current_name}")
        os.replace(source, target)
        profile_renamed = False
        try:
            if current_config != new_config:
                if current_config is None or new_config is None:
                    raise TunnelBoardError("a profile-backed connection must keep its profile")
                current_profile = target / current_config
                new_profile = target / new_config
                target_root = target.resolve()
                if (
                    not current_profile.resolve().is_relative_to(target_root)
                    or current_profile.is_symlink()
                    or not current_profile.is_file()
                ):
                    raise TunnelBoardError(
                        f"client profile is missing or unsafe: {current_config}"
                    )
                if (
                    not new_profile.resolve().is_relative_to(target_root)
                    or new_profile.exists()
                    or new_profile.is_symlink()
                ):
                    raise TunnelBoardError(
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

    def discard(self, staging: Path) -> None:
        if staging.parent.resolve() != self.staging_root.resolve():
            raise TunnelBoardError("refusing to discard an unexpected staging directory")
        shutil.rmtree(staging, ignore_errors=True)

    def quarantine(self, name: str) -> Path | None:
        target = self.clients_root / name
        if target.is_symlink():
            raise TunnelBoardError(f"refusing to remove symlinked client directory: {name}")
        if not target.exists():
            return None
        if target.parent.resolve() != self.clients_root.resolve() or not target.is_dir():
            raise TunnelBoardError(f"refusing to remove an unexpected client path: {name}")
        self.trash_root.mkdir(parents=True, exist_ok=True)
        quarantine = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=self.trash_root))
        quarantine.rmdir()
        os.replace(target, quarantine)
        return quarantine

    def restore(self, name: str, quarantine: Path) -> None:
        target = self.clients_root / name
        if quarantine.parent.resolve() != self.trash_root.resolve():
            raise TunnelBoardError("refusing to restore an unexpected quarantine directory")
        if target.exists() or target.is_symlink():
            raise TunnelBoardError(f"cannot restore client directory because it exists: {name}")
        os.replace(quarantine, target)

    def sweep(self, max_age: float = STALE_FILE_SECONDS) -> int:
        """Remove abandoned staging and trash entries; returns how many went.

        An interrupted import, update or generation can leave a directory behind,
        and nothing else ever removes it. Only entries older than ``max_age`` are
        touched, so work in progress is never swept.
        """
        removed = 0
        cutoff = time.time() - max_age
        for root in (self.staging_root, self.trash_root):
            if root.is_symlink() or not root.is_dir():
                continue
            for entry in root.iterdir():
                try:
                    if entry.lstat().st_mtime > cutoff:
                        continue
                    if entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry)
                    else:
                        entry.unlink()
                    removed += 1
                except OSError:
                    continue
        return removed

    def purge(self, quarantine: Path) -> None:
        if quarantine.parent.resolve() != self.trash_root.resolve():
            raise TunnelBoardError("refusing to purge an unexpected quarantine directory")
        shutil.rmtree(quarantine)


class ClientService:
    def __init__(
        self,
        repository: ConfigRepository,
        files: ClientFileStore,
        credential_store: CredentialStore,
        generator=generate,
        running_clients: Callable[[Any], Sequence[str]] | None = None,
    ) -> None:
        self.repository = repository
        self.files = files
        self.credentials = credential_store
        self.generator = generator
        # Names of connections whose containers run now. Generation keeps their
        # mounted runtime files, so editing one connection never rewrites
        # another's driver document or resolver underneath it.
        self.running_clients = running_clients
        self._lock = threading.Lock()

    def _generate(self) -> list[str]:
        settings = load_settings(self.repository.path)
        options: dict[str, Any] = {}
        if self.running_clients is not None:
            from .runtime import RuntimeUnavailableError

            try:
                preserve = tuple(self.running_clients(settings))
            except RuntimeUnavailableError:
                preserve = ()
            except Exception:
                # Cannot tell which run: keep every existing runtime directory.
                # A connection's own runtime is written again when it starts.
                preserve = tuple(client.name for client in settings.clients)
            if preserve:
                options["preserve_runtime"] = preserve
        return self.generator(settings, skip_host_checks=True, **options)

    @contextmanager
    def _transaction(self):
        """Hold the configuration lock, then this service's lock.

        Every writer of the configuration takes the repository lock first, so
        this order is the only one that cannot deadlock with a caller that is
        already inside ``repository.action``. Holding it for the whole
        read-modify-write also keeps a concurrent route or favorite edit from
        being overwritten by a stale copy.
        """
        locked = getattr(self.repository, "locked", None)
        with (locked() if callable(locked) else nullcontext()), self._lock:
            yield

    def _snapshot_credential(
        self, reference: str
    ) -> tuple[VpnCredential | None, bool]:
        """Return a rollback value and whether the existing payload was corrupt."""
        try:
            return self.credentials.get(reference), False
        except CredentialStoreError as error:
            if error.outcome is CredentialStoreOutcome.CORRUPT:
                return None, True
            raise

    def _restore_credential(
        self,
        reference: str,
        previous: VpnCredential | None,
        context: str,
    ) -> None:
        try:
            if previous is None:
                self.credentials.delete(reference)
            else:
                self.credentials.replace(reference, previous)
        except Exception as cleanup_error:
            raise TunnelBoardError(
                f"credential vault cleanup failed {context}; manual recovery is required"
            ) from cleanup_error

    def _replace_credential(
        self,
        reference: str,
        credential: VpnCredential,
        previous: VpnCredential | None,
        context: str,
    ) -> None:
        try:
            self.credentials.replace(reference, credential)
        except Exception as operation_error:
            # A native API failure may be reported after the write happened. Never
            # assume that an exception means the item was left untouched.
            self._restore_credential(reference, previous, context)
            raise operation_error

    def _delete_credential(
        self,
        reference: str,
        previous: VpnCredential | None,
        context: str,
    ) -> None:
        try:
            self.credentials.delete(reference)
        except Exception as operation_error:
            # If deletion had an unknown result, put a usable prior value back.
            # A missing or corrupt prior item has no secret that can be restored.
            if previous is not None:
                self._restore_credential(reference, previous, context)
            raise operation_error

    def remember_credentials(self, name: str, credential: VpnCredential) -> None:
        """Keep a sign-in the operator chose to save for the next connection.

        Unlike `update`, this touches only the vault item and, when the connection
        had none, its opaque reference: nothing generated depends on either, so it
        is safe while the connection is starting. A reference whose vault item has
        disappeared is reused, which is exactly the case this exists to repair.

        The vault may wait on the operator, so it is written outside every lock;
        only the reference is then applied to the current document.
        """

        def entry_of(document: ConfigDocument) -> dict[str, Any] | None:
            return next(
                (
                    item
                    for item in document.get("clients", [])
                    if isinstance(item, dict) and item.get("name") == name
                ),
                None,
            )

        entry = entry_of(self.repository.read())
        if entry is None:
            raise TunnelBoardError(f"unknown client: {name}")
        reference = entry.get("credential_ref")
        if reference is not None:
            previous, _was_corrupt = self._snapshot_credential(reference)
            self._replace_credential(
                reference, credential, previous, "while saving sign-in credentials"
            )
            return
        reference = new_credential_reference()
        self._replace_credential(
            reference, credential, None, "while saving sign-in credentials"
        )
        outcome: dict[str, Any] = {}

        def assign(document: ConfigDocument) -> ConfigDocument:
            candidate = json.loads(json.dumps(document))
            current = entry_of(candidate)
            if current is None:
                raise TunnelBoardError(f"unknown client: {name}")
            existing = current.get("credential_ref")
            if existing is not None:
                # Another writer gave it a reference meanwhile: keep theirs.
                outcome["existing"] = existing
                return document
            current["credential_ref"] = reference
            parse_clients(candidate["clients"])
            return candidate

        try:
            with self._transaction():
                self.repository.mutate(assign)
        except Exception:
            self._restore_credential(reference, None, "while saving sign-in credentials")
            raise
        existing = outcome.get("existing")
        if existing is not None:
            self._restore_credential(reference, None, "while saving sign-in credentials")
            previous, _was_corrupt = self._snapshot_credential(existing)
            self._replace_credential(
                existing, credential, previous, "while saving sign-in credentials"
            )

    def create(self, imported: ClientImport) -> tuple[Client, list[str]]:
        with self._transaction():
            return self._create_locked(imported)

    def replace_with_import(
        self, imported: ClientImport
    ) -> tuple[Client, list[str]]:
        """Replace an existing connection with an imported one, as one transaction.

        The new bundle and vault item are created first; the old bundle is only
        quarantined and the old entry swapped out. If anything fails, the old
        entry, bundle and generated tree come back and the old vault item was
        never touched. The old material is purged only after the new connection
        is committed; a purge failure is reported as a warning.
        """
        with self._transaction():
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            current = next((client for client in parsed if client.name == imported.name), None)
            if current is None:
                return self._create_locked(imported)
            without = json.loads(json.dumps(original))
            without["clients"] = [
                item
                for item in without["clients"]
                if not (isinstance(item, dict) and item.get("name") == imported.name)
            ]
            parse_clients(without["clients"])
            quarantine: Path | None = None
            try:
                quarantine = self.files.quarantine(imported.name)
                self.repository.replace(without)
                created, warnings = self._create_locked(imported)
            except Exception as operation_error:
                _rollback(
                    lambda: self.repository.replace(original),
                    lambda: quarantine is not None
                    and quarantine.exists()
                    and self.files.restore(imported.name, quarantine),
                    self._generate,
                )
                raise operation_error
            warnings = list(warnings)
            if quarantine is not None:
                try:
                    self.files.purge(quarantine)
                except Exception:
                    warnings.append(
                        f"the previous files of {imported.name} could not be removed "
                        "from the local trash"
                    )
            if current.credential_ref is not None:
                try:
                    self.credentials.delete(current.credential_ref)
                except Exception:
                    warnings.append(
                        f"the previous stored credential of {imported.name} could not "
                        "be removed from the credential vault"
                    )
            return created, warnings

    def update_gateway(
        self,
        name: str,
        authentication: str,
        driver_options: Mapping[str, Any],
    ) -> tuple[Client, list[str]]:
        """Update a field-configured connection without touching routes or secrets."""
        with self._transaction():
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            current = next((client for client in parsed if client.name == name), None)
            if current is None:
                raise TunnelBoardError(f"unknown client: {name}")
            if current.descriptor.needs_profile:
                raise TunnelBoardError(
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
                warnings = self._generate()
            except Exception:
                self.repository.replace(original)
                # Generation may have replaced part of the ignored runtime tree
                # before it failed. Restore it from the source of truth as well.
                try:
                    self._generate()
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
        truth, operating-system vault item, imported bundle name and generated tree;
        if validation or generation fails, all resources return to their prior state.
        """
        with self._transaction():
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            current = next(
                (client for client in parsed if client.name == current_name), None
            )
            if current is None:
                raise TunnelBoardError(f"unknown client: {current_name}")
            if not CLIENT_NAME_RE.fullmatch(update.name):
                raise TunnelBoardError(
                    "client name must start with a lowercase letter and contain only "
                    "lowercase letters, digits, and hyphens"
                )
            if update.credentials not in {"keep", "replace", "remove"}:
                raise TunnelBoardError("credentials must be keep, replace, or remove")
            if update.replaces_profile:
                if not current.descriptor.needs_profile:
                    raise TunnelBoardError(
                        f"{current.descriptor.label} is configured by fields rather "
                        "than an imported profile"
                    )
                if update.profile_filename is None or update.profile is None:
                    raise TunnelBoardError(
                        "profile filename and content must both be provided"
                    )
            elif update.support_files:
                raise TunnelBoardError(
                    "support files can be replaced only with a new primary profile"
                )
            if update.credentials == "replace":
                if not update.username or not update.password:
                    raise TunnelBoardError(
                        "username and password must both be provided when replacing credentials"
                    )
                replacement_credential = VpnCredential(update.username, update.password)
            else:
                if update.username or update.password:
                    raise TunnelBoardError(
                        "username and password are accepted only when replacing credentials"
                    )
                replacement_credential = None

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
            credential_reference = current.credential_ref
            reference_was_new = False
            if update.credentials == "replace":
                if credential_reference is None:
                    credential_reference = new_credential_reference()
                    reference_was_new = True
                entry["credential_ref"] = credential_reference
            elif update.credentials == "remove":
                entry.pop("credential_ref", None)
            updated_clients = parse_clients(candidate["clients"])
            updated = next(
                client for client in updated_clients if client.name == update.name
            )

            directory_existed = (self.files.clients_root / current_name).is_dir()
            replacement_staging: Path | None = None
            if update.replaces_profile:
                replacement_staging = self.files.stage(
                    ClientImport(
                        name=update.name,
                        profile_filename=update.profile_filename or "",
                        profile=update.profile or b"",
                        support_files=update.support_files,
                        driver=current.driver,
                        authentication=method.value,
                        driver_options=update.driver_options,
                    )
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

            credential_before: VpnCredential | None = None
            credential_was_corrupt = False
            credential_mutated = False
            if update.credentials == "replace":
                assert credential_reference is not None
                assert replacement_credential is not None
                if not reference_was_new:
                    credential_before, credential_was_corrupt = (
                        self._snapshot_credential(credential_reference)
                    )
                self._replace_credential(
                    credential_reference,
                    replacement_credential,
                    credential_before,
                    "during connection update",
                )
                credential_mutated = True
                replacement_credential = None
            elif update.credentials == "remove" and credential_reference is not None:
                credential_before, credential_was_corrupt = self._snapshot_credential(
                    credential_reference
                )
                self._delete_credential(
                    credential_reference,
                    credential_before,
                    "during connection update",
                )
                credential_mutated = True

            def compensate_vault() -> None:
                if not credential_mutated or credential_reference is None:
                    return
                self._restore_credential(
                    credential_reference,
                    credential_before,
                    "during connection update rollback",
                )
                if credential_was_corrupt:
                    raise TunnelBoardError(
                        "connection update rollback removed a corrupt credential; "
                        "replace or remove the stored credential before retrying"
                    )

            if replacement_staging is not None:
                previous_bundle: Path | None = None
                replacement_committed = False
                try:
                    previous_bundle = self.files.quarantine(current_name)
                    self.files.commit(update.name, replacement_staging)
                    replacement_committed = True
                    self.repository.replace(candidate)
                    warnings = self._generate()
                except Exception as operation_error:

                    def remove_replacement() -> None:
                        if replacement_committed:
                            failed_bundle = self.files.quarantine(update.name)
                            if failed_bundle is not None:
                                self.files.purge(failed_bundle)
                        elif replacement_staging.exists():
                            self.files.discard(replacement_staging)

                    _rollback(
                        lambda: self.repository.replace(original),
                        remove_replacement,
                        lambda: previous_bundle is not None
                        and previous_bundle.exists()
                        and self.files.restore(current_name, previous_bundle),
                        self._generate,
                    )
                    compensate_vault()
                    raise operation_error
                if previous_bundle is not None:
                    # The change is committed; leftover trash is not a failed change.
                    try:
                        self.files.purge(previous_bundle)
                    except Exception:
                        warnings = [
                            *warnings,
                            f"the previous files of {update.name} could not be removed "
                            "from the local trash",
                        ]
                return updated, warnings

            renamed = current_name != update.name
            bundle_renamed = False
            bundle_source_moved = False
            try:
                if renamed:
                    bundle_source_moved = self.files.rename_bundle(
                        current_name, update.name, current.config, new_config
                    )
                    bundle_renamed = True
                self.repository.replace(candidate)
                warnings = self._generate()
            except Exception as operation_error:
                self.repository.replace(original)
                if bundle_renamed:
                    if bundle_source_moved:
                        self.files.rename_bundle(
                            update.name, current_name, new_config, current.config
                        )
                    else:
                        (self.files.clients_root / update.name).rmdir()
                elif not directory_existed and (self.files.clients_root / current_name).is_dir():
                    (self.files.clients_root / current_name).rmdir()
                try:
                    self._generate()
                except Exception:
                    pass
                compensate_vault()
                raise
            return updated, warnings

    def _create_locked(self, imported: ClientImport) -> tuple[Client, list[str]]:
        original = self.repository.read()
        clients = original.get("clients")
        if not isinstance(clients, list):
            raise TunnelBoardError("clients must be a JSON array")
        if any(isinstance(item, dict) and item.get("name") == imported.name for item in clients):
            raise TunnelBoardError(f"client already exists: {imported.name}")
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
            "services": [],
        }
        if imported.configuration is not None:
            entry = json.loads(json.dumps(dict(imported.configuration)))
            entry["name"] = imported.name
            entry["index"] = index
            entry["driver"] = kind
            entry["authentication"] = authentication.value
            entry["driver_config"] = dict(imported.driver_options)
            entry.pop("credential_ref", None)
            from .favorite_services import regenerate_imported_service_ids

            entry = regenerate_imported_service_ids(entry, parse_clients(clients))
            imported_group = entry.get("group")
            if imported_group is not None:
                normalized_group = normalize_group_name(imported_group)
                existing_groups = {
                    client.group.casefold(): client.group
                    for client in parse_clients(clients)
                    if client.group is not None
                }
                entry["group"] = existing_groups.get(
                    normalized_group.casefold(), normalized_group
                )
        credential_reference: str | None = None
        if imported.username:
            credential_reference = new_credential_reference()
            entry["credential_ref"] = credential_reference
        if entry.get("config") is None:
            entry.pop("config", None)
        candidate = json.loads(json.dumps(original))
        candidate_clients = candidate["clients"]
        candidate_clients.append(entry)
        parsed = parse_clients(candidate_clients)
        selected = next(client for client in parsed if client.name == imported.name)
        staging = self.files.stage(imported)
        committed: Path | None = None
        credential_stored = False
        try:
            if credential_reference is not None:
                self._replace_credential(
                    credential_reference,
                    VpnCredential(imported.username, imported.password),
                    None,
                    "during connection creation",
                )
                credential_stored = True
            committed = self.files.commit(imported.name, staging)
            self.repository.replace(candidate)
            warnings = self._generate()
        except Exception as operation_error:
            if committed:
                shutil.rmtree(committed, ignore_errors=True)
            elif staging.exists():
                self.files.discard(staging)
            self.repository.replace(original)
            if credential_stored and credential_reference is not None:
                self._restore_credential(
                    credential_reference,
                    None,
                    "after connection creation",
                )
            raise operation_error
        return selected, warnings

    def remove(self, name: str) -> tuple[Client, list[str]]:
        with self._transaction():
            original = self.repository.read()
            parsed = parse_clients(original.get("clients", []))
            selected = next((client for client in parsed if client.name == name), None)
            if selected is None:
                raise TunnelBoardError(f"unknown client: {name}")

            candidate = json.loads(json.dumps(original))
            candidate["clients"] = [
                item
                for item in candidate["clients"]
                if not (isinstance(item, dict) and item.get("name") == name)
            ]
            parse_clients(candidate["clients"])
            credential_before: VpnCredential | None = None
            credential_was_corrupt = False
            credential_deleted = False
            if selected.credential_ref is not None:
                credential_before, credential_was_corrupt = self._snapshot_credential(
                    selected.credential_ref
                )
                self._delete_credential(
                    selected.credential_ref,
                    credential_before,
                    "during connection removal",
                )
                credential_deleted = True
            quarantine: Path | None = None
            try:
                quarantine = self.files.quarantine(name)
                self.repository.replace(candidate)
                warnings = self._generate()
            except Exception as operation_error:
                _rollback(
                    lambda: self.repository.replace(original),
                    lambda: quarantine is not None
                    and quarantine.exists()
                    and self.files.restore(name, quarantine),
                )
                if credential_deleted:
                    self._restore_credential(
                        selected.credential_ref,
                        credential_before,
                        "after connection removal",
                    )
                    if credential_was_corrupt:
                        raise TunnelBoardError(
                            "connection removal rollback removed a corrupt credential; "
                            "replace or remove the stored credential before retrying"
                        )
                raise operation_error
            if quarantine is not None:
                # The removal is committed; leftover trash is not a failed change.
                try:
                    self.files.purge(quarantine)
                except Exception:
                    warnings = [
                        *warnings,
                        f"the files of {name} could not be removed from the local trash",
                    ]
            return selected, warnings
