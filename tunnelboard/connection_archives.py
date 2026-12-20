# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Portable JSON archives for selected TunnelBoard connections."""

from __future__ import annotations

import base64
import binascii
import json
import secrets
from dataclasses import dataclass
from typing import Any, Mapping

from .clients import MAX_BUNDLE_BYTES, MAX_SUPPORT_FILES, ClientImport
from .core import CLIENT_NAME_RE, parse_clients
from .credentials import MAX_PASSWORD_CHARS, MAX_USERNAME_CHARS, CredentialStore
from .errors import TunnelBoardError
from .localization import message
from .storage import ConfigRepository


ARCHIVE_SCHEMA = "app.tunnelboard.connections"
ARCHIVE_VERSION = 1
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_CONNECTIONS = 256


class InvalidArchiveKeyError(TunnelBoardError):
    def __init__(self) -> None:
        super().__init__(
            "the connection archive key is invalid",
            operator_message=message("error.archive_key_invalid"),
        )


@dataclass(frozen=True, repr=False)
class ParsedArchiveConnection:
    name: str
    configuration: dict[str, Any]
    files: tuple[tuple[str, bytes], ...]
    username: str = ""
    encrypted_password: Mapping[str, str] | None = None

    @property
    def has_encrypted_credentials(self) -> bool:
        return self.encrypted_password is not None


@dataclass(frozen=True, repr=False)
class ParsedArchive:
    connections: tuple[ParsedArchiveConnection, ...]


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: object, label: str) -> bytes:
    if not isinstance(value, str) or len(value) > MAX_ARCHIVE_BYTES * 2:
        raise TunnelBoardError(f"{label} is invalid")
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as error:
        raise TunnelBoardError(f"{label} is not valid base64") from error


def _aesgcm():
    try:
        from Cryptodome.Cipher import AES
    except ImportError as error:
        raise TunnelBoardError(
            "connection archive encryption support is unavailable",
            operator_message=message("error.archive_crypto_unavailable"),
        ) from error
    return AES


def encrypt_password(key: bytes, name: str, password: str) -> dict[str, str]:
    nonce = secrets.token_bytes(12)
    associated = f"{ARCHIVE_SCHEMA}:{ARCHIVE_VERSION}:{name}".encode("utf-8")
    aes = _aesgcm()
    cipher = aes.new(key, aes.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(associated)
    encrypted, tag = cipher.encrypt_and_digest(password.encode("utf-8"))
    # Keep the established archive representation: AESGCM stored the
    # authentication tag as the final 16 bytes of the ciphertext field.
    ciphertext = encrypted + tag
    return {"algorithm": "AES-256-GCM", "nonce": _b64encode(nonce), "ciphertext": _b64encode(ciphertext)}


def decrypt_password(key_text: str, name: str, encrypted: Mapping[str, str]) -> str:
    # Missing encryption support is not a wrong key.
    aes = _aesgcm()
    try:
        key = _b64decode(key_text, "secret_key")
        if len(key) != 32 or encrypted.get("algorithm") != "AES-256-GCM":
            raise InvalidArchiveKeyError()
        nonce = _b64decode(encrypted.get("nonce"), "credential nonce")
        ciphertext = _b64decode(encrypted.get("ciphertext"), "credential ciphertext")
        if len(nonce) != 12 or len(ciphertext) < 16:
            raise InvalidArchiveKeyError()
        associated = f"{ARCHIVE_SCHEMA}:{ARCHIVE_VERSION}:{name}".encode("utf-8")
        cipher = aes.new(key, aes.MODE_GCM, nonce=nonce, mac_len=16)
        cipher.update(associated)
        return cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:]).decode(
            "utf-8"
        )
    except InvalidArchiveKeyError:
        raise
    except Exception as error:
        raise InvalidArchiveKeyError() from error


def archive_file_name_allowed(filename: object) -> bool:
    """Whether a bundle file can travel in an archive; shared by export and import."""
    return (
        isinstance(filename, str)
        and bool(filename)
        and len(filename) <= 255
        and filename == filename.split("/")[-1]
        and "\\" not in filename
        and "\x00" not in filename
        and not filename.startswith(".")
    )


class ConnectionArchiveService:
    def __init__(self, repository: ConfigRepository, files_root, credentials: CredentialStore) -> None:
        self.repository = repository
        self.files_root = files_root.resolve()
        self.credentials = credentials

    def export(self, names: tuple[str, ...], include_credentials: bool) -> dict[str, object]:
        if not names or len(names) > MAX_ARCHIVE_CONNECTIONS or len(set(names)) != len(names):
            raise TunnelBoardError("at least one unique connection must be selected")
        document = self.repository.read()
        entries = {
            item.get("name"): item for item in document.get("clients", [])
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        }
        parsed = {client.name: client for client in parse_clients(document.get("clients", []))}
        missing = [name for name in names if name not in parsed]
        if missing:
            raise TunnelBoardError(f"unknown client: {missing[0]}")
        key = secrets.token_bytes(32) if include_credentials else None
        exported = []
        omitted_credentials: list[str] = []
        for name in names:
            client = parsed[name]
            configuration = json.loads(json.dumps(entries[name]))
            configuration.pop("index", None)
            configuration.pop("credential_ref", None)
            files = []
            directory = self.files_root / name
            if directory.exists():
                if directory.is_symlink() or not directory.is_dir():
                    raise TunnelBoardError(f"client directory is missing or unsafe: {name}")
                total = 0
                for path in sorted(directory.iterdir(), key=lambda item: item.name.casefold()):
                    if not archive_file_name_allowed(path.name):
                        # Hidden files such as .DS_Store or .env are never part
                        # of a bundle, and import would refuse the archive.
                        continue
                    if path.is_symlink() or not path.is_file():
                        raise TunnelBoardError(f"client bundle contains an unsafe entry: {name}")
                    content = path.read_bytes()
                    total += len(content)
                    if total > MAX_BUNDLE_BYTES:
                        raise TunnelBoardError(f"client bundle is too large: {name}")
                    files.append({"name": path.name, "content": _b64encode(content)})
                if len(files) > MAX_SUPPORT_FILES + 1:
                    raise TunnelBoardError(f"client bundle has too many files: {name}")
            item: dict[str, object] = {"name": name, "configuration": configuration, "files": files}
            if include_credentials and client.credential_ref is not None:
                credential = self.credentials.get(client.credential_ref)
                if credential is not None:
                    item["credential"] = {
                        "username": credential.username,
                        "password": encrypt_password(key, name, credential.password),
                    }
                else:
                    # Reported rather than silently left out of the archive.
                    omitted_credentials.append(name)
            exported.append(item)
        archive = {"schema": ARCHIVE_SCHEMA, "version": ARCHIVE_VERSION, "connections": exported}
        payload = json.dumps(archive, ensure_ascii=False, indent=2) + "\n"
        if len(payload.encode("utf-8")) > MAX_ARCHIVE_BYTES:
            raise TunnelBoardError("the connection archive is too large")
        return {
            "filename": "tunnelboard-connections.json",
            "content": payload,
            "secret_key": _b64encode(key) if key else None,
            "omitted_credentials": omitted_credentials,
        }

    def parse(self, content: bytes) -> ParsedArchive:
        if not content or len(content) > MAX_ARCHIVE_BYTES:
            raise TunnelBoardError("the connection archive size is invalid")
        try:
            document = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise TunnelBoardError("the connection archive is not valid JSON") from error
        if not isinstance(document, dict) or set(document) != {"schema", "version", "connections"}:
            raise TunnelBoardError("the connection archive structure is invalid")
        if document.get("schema") != ARCHIVE_SCHEMA or document.get("version") != ARCHIVE_VERSION:
            raise TunnelBoardError("the connection archive version is unsupported")
        raw_connections = document.get("connections")
        if not isinstance(raw_connections, list) or not 1 <= len(raw_connections) <= MAX_ARCHIVE_CONNECTIONS:
            raise TunnelBoardError("the connection archive has an invalid connection count")
        result = []
        names: set[str] = set()
        for offset, raw in enumerate(raw_connections):
            if not isinstance(raw, dict) or set(raw) - {"name", "configuration", "files", "credential"}:
                raise TunnelBoardError(f"connections[{offset}] is invalid")
            name = raw.get("name")
            configuration = raw.get("configuration")
            if not isinstance(name, str) or CLIENT_NAME_RE.fullmatch(name) is None or name in names:
                raise TunnelBoardError(f"connections[{offset}].name is invalid or duplicated")
            if not isinstance(configuration, dict):
                raise TunnelBoardError(f"connections[{offset}].configuration is invalid")
            candidate = json.loads(json.dumps(configuration))
            candidate["name"] = name
            candidate["index"] = offset + 1
            candidate.pop("credential_ref", None)
            parsed = parse_clients([candidate])
            if len(parsed) != 1 or parsed[0].name != name:
                raise TunnelBoardError(f"connections[{offset}].configuration is disabled")
            raw_files = raw.get("files", [])
            if not isinstance(raw_files, list) or len(raw_files) > MAX_SUPPORT_FILES + 1:
                raise TunnelBoardError(f"connections[{offset}].files is invalid")
            files = []
            total = 0
            file_names: set[str] = set()
            for raw_file in raw_files:
                if not isinstance(raw_file, dict) or set(raw_file) != {"name", "content"}:
                    raise TunnelBoardError(f"connections[{offset}].files is invalid")
                filename = raw_file.get("name")
                if not archive_file_name_allowed(filename) or filename.casefold() in file_names:
                    raise TunnelBoardError(f"connections[{offset}] contains an unsafe filename")
                decoded = _b64decode(raw_file.get("content"), "file content")
                total += len(decoded)
                if total > MAX_BUNDLE_BYTES:
                    raise TunnelBoardError(f"connections[{offset}] bundle is too large")
                file_names.add(filename.casefold())
                files.append((filename, decoded))
            credential = raw.get("credential")
            username = ""
            encrypted = None
            if credential is not None:
                if not isinstance(credential, dict) or set(credential) != {"username", "password"} or not isinstance(credential.get("username"), str) or not isinstance(credential.get("password"), dict):
                    raise TunnelBoardError(f"connections[{offset}].credential is invalid")
                encrypted = credential["password"]
                if set(encrypted) != {"algorithm", "nonce", "ciphertext"} or not all(isinstance(value, str) for value in encrypted.values()):
                    raise TunnelBoardError(f"connections[{offset}].credential is invalid")
                username = credential["username"]
                if len(username) > MAX_USERNAME_CHARS:
                    raise TunnelBoardError(f"connections[{offset}].credential is invalid")
            names.add(name)
            result.append(ParsedArchiveConnection(name, candidate, tuple(files), username, encrypted))
        return ParsedArchive(tuple(result))

    def inspect(self, content: bytes) -> dict[str, object]:
        archive = self.parse(content)
        existing = {client.name for client in parse_clients(self.repository.read().get("clients", []))}
        return {
            "connections": [
                {"name": item.name, "conflict": item.name in existing, "credentials_encrypted": item.has_encrypted_credentials}
                for item in archive.connections
            ],
            "requires_key": any(item.has_encrypted_credentials for item in archive.connections),
        }

    @staticmethod
    def imported_connection(item: ParsedArchiveConnection, secret_key: str, restore_credentials: bool) -> ClientImport:
        configuration = item.configuration
        driver = str(configuration.get("driver", "openvpn"))
        authentication = configuration.get("authentication")
        options = configuration.get("driver_config", {})
        config_name = configuration.get("config")
        files = dict(item.files)
        profile = files.pop(config_name, b"") if isinstance(config_name, str) else b""
        password = ""
        username = ""
        if restore_credentials and item.encrypted_password is not None:
            if not secret_key:
                raise InvalidArchiveKeyError()
            password = decrypt_password(secret_key, item.name, item.encrypted_password)
            username = item.username
            if not password or len(password) > MAX_PASSWORD_CHARS:
                raise TunnelBoardError("the imported credential is invalid")
        return ClientImport(
            name=item.name,
            profile_filename=config_name or "",
            profile=profile,
            username=username,
            password=password,
            support_files=tuple(files.items()),
            driver=driver,
            authentication=authentication if isinstance(authentication, str) else None,
            driver_options=options if isinstance(options, dict) else {},
            configuration=configuration,
        )
