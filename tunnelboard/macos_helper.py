"""Unprivileged client and explicit installer for the macOS routing helper."""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence

from .errors import ServiceSetupError, TunnelBoardError
from .singbox import managed_binary_path


HELPER_VERSION = "1"
HELPER_LABEL = "com.tunnelboard.helper"
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
INSTALL_STAGING_ROOT = Path("/private/tmp")
INSTALLER_APPLESCRIPT = """
on run argv
    if (count of argv) is not 5 then error "invalid TunnelBoard helper installer arguments"
    set pythonPath to item 1 of argv
    set helperPath to item 2 of argv
    set binaryPath to item 3 of argv
    set expectedVersion to item 4 of argv
    set targetUid to item 5 of argv
    set commandText to quoted form of pythonPath & " -I " & quoted form of helperPath & " install --source-helper " & quoted form of helperPath & " --source-binary " & quoted form of binaryPath & " --python " & quoted form of pythonPath & " --version " & quoted form of expectedVersion & " --uid " & quoted form of targetUid
    do shell script commandText with administrator privileges
end run
""".strip()
UNINSTALLER_APPLESCRIPT = """
on run argv
    if (count of argv) is not 3 then error "invalid TunnelBoard helper uninstaller arguments"
    set pythonPath to item 1 of argv
    set helperPath to item 2 of argv
    set targetUid to item 3 of argv
    set commandText to quoted form of pythonPath & " -I " & quoted form of helperPath & " uninstall --uid " & quoted form of targetUid
    do shell script commandText with administrator privileges
end run
""".strip()


class ServiceSettings(Protocol):
    source: Path
    sing_box_version: str
    install_path: Path


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def _run(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(arguments, 127, stdout="", stderr=str(error))


def helper_socket_path(uid: int) -> Path:
    return Path(f"/var/run/tunnelboard-helper-{uid}.sock")


def helper_marker_path(settings: ServiceSettings) -> Path:
    return settings.source.parent / "data/runtime/sing-box/privileged-helper.json"


def trusted_system_python(candidates: Sequence[Path] | None = None) -> Path:
    options = candidates or (
        Path("/usr/bin/python3"),
        Path("/Library/Frameworks/Python.framework/Versions/Current/bin/python3"),
    )
    for candidate in options:
        try:
            resolved = candidate.resolve(strict=True)
            stat_result = resolved.stat()
        except OSError:
            continue
        if not resolved.is_file() or stat_result.st_uid != 0 or stat_result.st_mode & 0o022:
            continue
        trusted = True
        parent = resolved.parent
        while parent != parent.parent:
            try:
                parent_stat = parent.stat()
            except OSError:
                trusted = False
                break
            if parent_stat.st_uid != 0 or parent_stat.st_mode & 0o022:
                trusted = False
                break
            parent = parent.parent
        if trusted:
            return resolved
    raise TunnelBoardError(
        "a root-owned, non-writable system Python 3 interpreter is required to "
        "install the macOS routing helper"
    )


def _read_exact(connection: socket.socket, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise TunnelBoardError("privileged helper closed the connection unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class MacOSHelperClient:
    def __init__(
        self,
        settings: ServiceSettings,
        *,
        uid: int | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.settings = settings
        self.uid = os.getuid() if uid is None else uid
        self.timeout = timeout
        self.socket_path = helper_socket_path(self.uid)

    def request(self, action: str, **payload: Any) -> dict[str, Any]:
        request = json.dumps(
            {"action": action, **payload}, separators=(",", ":")
        ).encode("utf-8")
        if len(request) > MAX_MESSAGE_BYTES:
            raise TunnelBoardError("privileged helper request is too large")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(str(self.socket_path))
                connection.sendall(struct.pack("!I", len(request)) + request)
                size = struct.unpack("!I", _read_exact(connection, 4))[0]
                if not 1 <= size <= MAX_MESSAGE_BYTES:
                    raise TunnelBoardError("privileged helper returned an invalid response size")
                response = json.loads(_read_exact(connection, size))
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, socket.timeout) as error:
            raise TunnelBoardError("the macOS privileged routing helper is not available") from error
        except (UnicodeDecodeError, json.JSONDecodeError, OSError) as error:
            raise TunnelBoardError(
                f"could not communicate with the privileged helper: {error}"
            ) from error
        if not isinstance(response, dict) or response.get("ok") is not True:
            detail = response.get("error") if isinstance(response, dict) else None
            raise TunnelBoardError(str(detail or "the privileged helper rejected the request"))
        result = response.get("result")
        if not isinstance(result, dict):
            raise TunnelBoardError("the privileged helper returned an invalid response")
        return result

    def ping(self) -> dict[str, Any]:
        return self.request("ping")

    def installed_version(self) -> str | None:
        """The version the running helper reports, whatever this build expects.

        ``None`` means nothing answered, which is a different problem from a
        helper that answers with a version we no longer speak.
        """
        try:
            version = self.ping().get("helper_version")
        except TunnelBoardError:
            return None
        return None if version is None else str(version)

    def available(self) -> bool:
        return self.installed_version() == HELPER_VERSION

    def status(self) -> dict[str, Any]:
        return self.request("status")

    def apply(self, config: str) -> dict[str, Any]:
        return self.request("apply", config=config)

    def stop(self) -> dict[str, Any]:
        return self.request("stop")

    def logs(self, tail: int) -> dict[str, Any]:
        return self.request("logs", tail=tail)


def _write_marker(settings: ServiceSettings, uid: int) -> None:
    marker = helper_marker_path(settings)
    marker.parent.mkdir(parents=True, exist_ok=True)
    content = {
        "helper_version": HELPER_VERSION,
        "label": HELPER_LABEL,
        "socket": str(helper_socket_path(uid)),
    }
    temporary = marker.with_name(f".{marker.name}.{os.getpid()}")
    try:
        temporary.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        temporary.chmod(0o600)
        os.replace(temporary, marker)
    finally:
        temporary.unlink(missing_ok=True)


def _stage_install_file(
    source: Path,
    destination: Path,
    *,
    label: str,
    max_bytes: int,
) -> None:
    read_flags = os.O_RDONLY
    write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        read_flags |= os.O_NOFOLLOW
        write_flags |= os.O_NOFOLLOW
    try:
        source_descriptor = os.open(source, read_flags)
    except OSError as error:
        raise TunnelBoardError(f"could not stage {label}: {error}") from error
    try:
        metadata = os.fstat(source_descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise TunnelBoardError(f"{label} must be a regular non-symlink file")
        if metadata.st_size > max_bytes:
            raise TunnelBoardError(f"{label} exceeds the installation size limit")
        try:
            destination_descriptor = os.open(
                destination,
                write_flags,
                0o600,
            )
        except OSError as error:
            raise TunnelBoardError(f"could not create staged {label}: {error}") from error
        try:
            copied = 0
            while True:
                chunk = os.read(source_descriptor, 1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > max_bytes:
                    raise TunnelBoardError(f"{label} exceeds the installation size limit")
                view = memoryview(chunk)
                while view:
                    written = os.write(destination_descriptor, view)
                    if written <= 0:
                        raise TunnelBoardError(f"could not finish staging {label}")
                    view = view[written:]
            os.fsync(destination_descriptor)
        finally:
            os.close(destination_descriptor)
    finally:
        os.close(source_descriptor)


def install_macos_privileged_helper(
    settings: ServiceSettings,
    *,
    runner: Runner = _run,
    uid: int | None = None,
    python_path: Path | None = None,
    helper_source: Path | None = None,
    wait_timeout: float = 15.0,
) -> MacOSHelperClient:
    selected_uid = os.getuid() if uid is None else uid
    client = MacOSHelperClient(settings, uid=selected_uid)
    if client.available():
        _write_marker(settings, selected_uid)
        return client

    project_root = settings.source.resolve().parent
    source = helper_source or Path(__file__).with_name("macos_privileged_helper.py")
    binary = managed_binary_path(project_root, settings.sing_box_version)
    interpreter = (
        trusted_system_python()
        if python_path is None
        else trusted_system_python((python_path,))
    )
    for path, label in (
        (source, "privileged helper source"),
        (binary, "managed sing-box binary"),
        (interpreter, "Python interpreter"),
    ):
        if not path.is_file():
            raise TunnelBoardError(f"{label} is missing at {path}")

    with tempfile.TemporaryDirectory(
        prefix=f"tunnelboard-helper-{selected_uid}-",
        dir=INSTALL_STAGING_ROOT,
    ) as temporary:
        staging_directory = Path(temporary)
        staging_directory.chmod(0o700)
        staged_helper = staging_directory / "macos_privileged_helper.py"
        staged_binary = staging_directory / "sing-box"
        _stage_install_file(
            source,
            staged_helper,
            label="privileged helper source",
            max_bytes=1024 * 1024,
        )
        _stage_install_file(
            binary,
            staged_binary,
            label="managed sing-box binary",
            max_bytes=256 * 1024 * 1024,
        )
        result = runner(
            [
                "/usr/bin/osascript",
                "-e",
                INSTALLER_APPLESCRIPT,
                str(interpreter),
                str(staged_helper),
                str(staged_binary),
                settings.sing_box_version,
                str(selected_uid),
            ]
        )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "authorization was cancelled").strip()
        raise ServiceSetupError(f"privileged helper installation failed: {detail}")

    deadline = time.monotonic() + wait_timeout
    while time.monotonic() < deadline:
        if client.available():
            _write_marker(settings, selected_uid)
            return client
        time.sleep(0.1)
    raise ServiceSetupError(
        "the privileged helper was installed but did not become available"
    )


def uninstall_macos_privileged_helper(
    settings: ServiceSettings,
    *,
    runner: Runner = _run,
    uid: int | None = None,
    python_path: Path | None = None,
    helper_source: Path | None = None,
) -> None:
    selected_uid = os.getuid() if uid is None else uid
    client = MacOSHelperClient(settings, uid=selected_uid)
    try:
        # While the daemon is alive it still owns its /etc/resolver files; asking
        # it to stop is what releases them cleanly. A dead daemon is fine too,
        # because the root uninstaller sweeps them from the recorded state.
        client.stop()
    except TunnelBoardError:
        pass

    source = helper_source or Path(__file__).with_name("macos_privileged_helper.py")
    if not source.is_file():
        raise TunnelBoardError(f"privileged helper source is missing at {source}")
    interpreter = (
        trusted_system_python()
        if python_path is None
        else trusted_system_python((python_path,))
    )
    with tempfile.TemporaryDirectory(
        prefix=f"tunnelboard-helper-{selected_uid}-",
        dir=INSTALL_STAGING_ROOT,
    ) as temporary:
        staging_directory = Path(temporary)
        staging_directory.chmod(0o700)
        staged_helper = staging_directory / "macos_privileged_helper.py"
        _stage_install_file(
            source,
            staged_helper,
            label="privileged helper source",
            max_bytes=1024 * 1024,
        )
        result = runner(
            [
                "/usr/bin/osascript",
                "-e",
                UNINSTALLER_APPLESCRIPT,
                str(interpreter),
                str(staged_helper),
                str(selected_uid),
            ]
        )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "authorization was cancelled").strip()
        raise ServiceSetupError(f"privileged helper removal failed: {detail}")
    helper_marker_path(settings).unlink(missing_ok=True)
