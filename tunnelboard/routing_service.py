# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Transport-neutral client and explicit native routing-service installer."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import platform
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Protocol, Sequence

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .errors import ServiceSetupError, TunnelBoardError
from .hashing import file_sha256
from .localization import Message
from .process import run


SERVICE_PROTOCOL_VERSION = 1
SERVICE_VERSION = "26"
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024
INSTALL_STAGING_ROOT = Path("/private/tmp") if platform.system() == "Darwin" else None
MACOS_TEAM_IDENTIFIER_CHARACTERS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
HEX_DIGEST_CHARACTERS = frozenset("0123456789abcdef")
# The elevated command copies its three inputs into a directory only root can
# reach before it runs any of them. The staging directory belongs to the
# operator, who can unlink and recreate files in it at any moment, so verifying
# or executing in place would leave a window that spans the whole authentication
# dialog; a root-owned copy cannot be swapped once it exists.
#
# The copies are then held to the digests the desktop read out of its own bundle
# and, when the bundle carries a Developer ID signature, to its team as well. The
# two answer different questions: the digests say the payload is the one that
# shipped, which is what closes the substitution race and needs no signature; the
# requirement says it was signed by us, which survives a bundle that shipped
# something else. Both take the bundle as authoritative, which the threat model
# already does.
MACOS_INSTALL_SCRIPT = r"""
on run argv
    if (count of argv) is not 9 then error "invalid TunnelBoard routing-service installer arguments"
    set servicePath to item 1 of argv
    set singBoxPath to item 2 of argv
    set cataloguePath to item 3 of argv
    set ownerIdentity to item 4 of argv
    set ownerSession to item 5 of argv
    set operationName to item 6 of argv
    set signingRequirement to item 7 of argv
    set serviceDigest to item 8 of argv
    set singBoxDigest to item 9 of argv
    set workService to "\"$work/tunnelboard-routing-service\""
    set workSingBox to "\"$work/sing-box\""
    set workCatalogue to "\"$work/routing-service.manifest.json\""
    set commandText to "set -e" & linefeed
    set commandText to commandText & "umask 077" & linefeed
    set commandText to commandText & "work=$(/usr/bin/mktemp -d /var/root/tunnelboard-install.XXXXXXXX)" & linefeed
    set commandText to commandText & "trap '/bin/rm -rf \"$work\"' EXIT" & linefeed
    set commandText to commandText & "/bin/cp " & quoted form of servicePath & " " & workService & linefeed
    set commandText to commandText & "/bin/cp " & quoted form of singBoxPath & " " & workSingBox & linefeed
    set commandText to commandText & "/bin/cp " & quoted form of cataloguePath & " " & workCatalogue & linefeed
    set commandText to commandText & "/bin/chmod 0500 " & workService & " " & workSingBox & linefeed
    set commandText to commandText & "/bin/chmod 0400 " & workCatalogue & linefeed
    set digestPrefix to "[ \"$(/usr/bin/shasum -a 256 "
    set digestMiddle to " | /usr/bin/cut -c1-64)\" = "
    set digestSuffix to " ] || { echo 'tunnelboard: an installer payload does not match the application bundle' >&2; exit 70; }"
    set commandText to commandText & digestPrefix & workService & digestMiddle & quoted form of serviceDigest & digestSuffix & linefeed
    set commandText to commandText & digestPrefix & workSingBox & digestMiddle & quoted form of singBoxDigest & digestSuffix & linefeed
    if signingRequirement is not "" then
        set verifyCommand to "/usr/bin/codesign --verify --strict -R=" & quoted form of signingRequirement & " "
        set commandText to commandText & verifyCommand & workService & linefeed
        set commandText to commandText & verifyCommand & workSingBox & linefeed
    end if
    if operationName is "install" then
        set commandText to commandText & workService & " install --owner " & quoted form of ownerIdentity & " --owner-session " & quoted form of ownerSession & " --source-service " & workService & " --source-sing-box " & workSingBox & " --catalogue " & workCatalogue
    else
        set commandText to commandText & workService & " uninstall --owner " & quoted form of ownerIdentity
    end if
    do shell script commandText with administrator privileges
end run
""".strip()


# Actions that legitimately take longer than the client's default timeout. The
# effective timeout of a request is the larger of the two.
ACTION_MINIMUM_TIMEOUTS: dict[str, float] = {
    # The service may switch one selector per parked connection, each bounded
    # by its own Clash API timeout.
    "unavailable-lease": 10.0,
    # Activation starts sing-box, configures the resolver and waits for the TUN
    # and controller; stopping waits for the process and restores the resolver.
    # Five seconds recorded a slow but successful activation as a failure.
    "apply": 60.0,
    "stop": 60.0,
}


class RoutingServiceRequestError(TunnelBoardError):
    """The routing service answered and rejected the request with a code."""

    def __init__(self, code: str | None, message: str) -> None:
        super().__init__(f"{code}: {message}" if code else message)
        self.code = code


class RoutingServiceTimeoutError(TunnelBoardError):
    """The request reached the service, which did not answer in time.

    The action may still have completed; callers that change state confirm the
    outcome from `status` before reporting a failure.
    """


class ServiceSettings(Protocol):
    source: Path
    sing_box_version: str
    install_path: Path


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


# An elevated install or removal waits on the operator's administrator prompt, so
# its bound is generous: the longest runtime action, not a query.
SERVICE_COMMAND_TIMEOUT = 300.0


def run_service_command(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run(arguments, timeout=SERVICE_COMMAND_TIMEOUT)


def service_target(
    system: str | None = None,
    machine: str | None = None,
) -> str:
    selected_system = system or platform.system()
    selected_machine = (machine or platform.machine()).lower()
    targets = {
        ("Darwin", "arm64"): "darwin/arm64",
        ("Darwin", "aarch64"): "darwin/arm64",
        ("Darwin", "x86_64"): "darwin/amd64",
        ("Darwin", "amd64"): "darwin/amd64",
        ("Linux", "x86_64"): "linux/amd64",
        ("Linux", "amd64"): "linux/amd64",
        ("Linux", "arm64"): "linux/arm64",
        ("Linux", "aarch64"): "linux/arm64",
        ("Windows", "x86_64"): "windows/amd64",
        ("Windows", "amd64"): "windows/amd64",
        ("Windows", "arm64"): "windows/arm64",
        ("Windows", "aarch64"): "windows/arm64",
    }
    try:
        return targets[(selected_system, selected_machine)]
    except KeyError as error:
        raise TunnelBoardError(
            f"unsupported routing-service target: {selected_system}/{selected_machine}"
        ) from error


def service_endpoint(*, system: str | None = None) -> str:
    selected = system or platform.system()
    if selected == "Darwin":
        return "/var/run/tunnelboard-routing-service.sock"
    if selected == "Linux":
        return "/run/tunnelboard/routing-service.sock"
    if selected == "Windows":
        return r"\\.\pipe\TunnelBoardRoutingService"
    raise TunnelBoardError(f"unsupported routing-service platform: {selected}")


def installation_marker_path(settings: ServiceSettings) -> Path:
    return (
        settings.source.parent
        / "data/runtime/routing-service/installation.json"
    )


def expected_service_version(paths: ApplicationPaths | None = None) -> str:
    selected = paths or DEFAULT_PATHS
    try:
        document = json.loads(
            selected.routing_service_catalogue.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        document = {}
    routing_service = document.get("routing_service") if isinstance(document, dict) else None
    version = routing_service.get("version") if isinstance(routing_service, dict) else None
    if isinstance(version, str) and version:
        return version
    return SERVICE_VERSION


def _read_exact(stream, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        chunk = stream.recv(remaining) if hasattr(stream, "recv") else stream.read(remaining)
        if not chunk:
            raise TunnelBoardError("routing service closed the connection unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _WindowsPipeConnection:
    """Synchronous Win32 named-pipe transport without a CRT descriptor."""

    def __init__(self, handle: int, kernel32, deadline: float | None = None) -> None:
        self.handle = handle
        self.kernel32 = kernel32
        # A synchronous ReadFile on a pipe has no timeout of its own: a service
        # that accepts a request and never answers would block the caller forever.
        # Past the deadline a watchdog cancels the pending I/O on the handle.
        self.deadline = deadline
        self._expired = threading.Event()

    def _bounded(self, operation: Callable[[], Any]) -> Any:
        if self.deadline is None:
            return operation()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the routing service did not answer in time")
        self._expired.clear()

        def cancel() -> None:
            self._expired.set()
            cancel_io = getattr(self.kernel32, "CancelIoEx", None)
            if cancel_io is not None and self.handle is not None:
                cancel_io(self.handle, None)

        watchdog = threading.Timer(remaining, cancel)
        watchdog.daemon = True
        watchdog.start()
        try:
            return operation()
        finally:
            watchdog.cancel()

    def _failed(self) -> OSError:
        if self._expired.is_set():
            return TimeoutError("the routing service did not answer in time")
        import ctypes

        return ctypes.WinError(ctypes.get_last_error())

    def __enter__(self):
        return self

    def __exit__(self, _error_type, _error, _traceback) -> None:
        self.close()

    def close(self) -> None:
        if self.handle is None:
            return
        handle = self.handle
        self.handle = None
        self.kernel32.CloseHandle(handle)

    def write(self, payload: bytes) -> int:
        import ctypes.wintypes

        data = bytes(payload)
        total = 0
        while total < len(data):
            remaining = data[total:]
            buffer = ctypes.create_string_buffer(remaining, len(remaining))
            written = ctypes.wintypes.DWORD()
            if not self._bounded(
                lambda: self.kernel32.WriteFile(
                    self.handle,
                    buffer,
                    len(remaining),
                    ctypes.byref(written),
                    None,
                )
            ):
                raise self._failed()
            if written.value == 0:
                raise OSError("the routing-service pipe accepted no data")
            total += written.value
        return total

    def read(self, length: int) -> bytes:
        import ctypes.wintypes

        buffer = ctypes.create_string_buffer(length)
        received = ctypes.wintypes.DWORD()
        if not self._bounded(
            lambda: self.kernel32.ReadFile(
                self.handle,
                buffer,
                length,
                ctypes.byref(received),
                None,
            )
        ):
            raise self._failed()
        return buffer.raw[: received.value]

    def flush(self) -> None:
        return None


def _open_windows_pipe(endpoint: str, timeout: float):
    """Open one authenticated named-pipe client using explicit Windows SQOS."""
    import ctypes.wintypes

    generic_read = 0x80000000
    generic_write = 0x40000000
    open_existing = 3
    security_identification = 0x00010000
    security_sqos_present = 0x00100000
    error_file_not_found = 2
    error_pipe_busy = 231
    replacement_grace_seconds = 0.1
    replacement_retry_seconds = 0.01
    invalid_handle = ctypes.c_void_p(-1).value

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = (
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.LPVOID,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.DWORD,
        ctypes.wintypes.HANDLE,
    )
    kernel32.CreateFileW.restype = ctypes.wintypes.HANDLE
    kernel32.WaitNamedPipeW.argtypes = (
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.DWORD,
    )
    kernel32.WaitNamedPipeW.restype = ctypes.wintypes.BOOL
    kernel32.CloseHandle.argtypes = (ctypes.wintypes.HANDLE,)
    kernel32.CloseHandle.restype = ctypes.wintypes.BOOL
    kernel32.WriteFile.argtypes = (
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.LPCVOID,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(ctypes.wintypes.DWORD),
        ctypes.wintypes.LPVOID,
    )
    kernel32.WriteFile.restype = ctypes.wintypes.BOOL
    kernel32.ReadFile.argtypes = (
        ctypes.wintypes.HANDLE,
        ctypes.wintypes.LPVOID,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(ctypes.wintypes.DWORD),
        ctypes.wintypes.LPVOID,
    )
    kernel32.ReadFile.restype = ctypes.wintypes.BOOL
    kernel32.CancelIoEx.argtypes = (ctypes.wintypes.HANDLE, ctypes.wintypes.LPVOID)
    kernel32.CancelIoEx.restype = ctypes.wintypes.BOOL

    started = time.monotonic()
    deadline = started + timeout
    replacement_deadline = min(deadline, started + replacement_grace_seconds)
    while True:
        handle = kernel32.CreateFileW(
            endpoint,
            generic_read | generic_write,
            0,
            None,
            open_existing,
            security_sqos_present | security_identification,
            None,
        )
        if handle != invalid_handle:
            break
        error = ctypes.get_last_error()
        now = time.monotonic()
        remaining = deadline - now
        # The service replaces its single listening instance after each request.
        # Do not misclassify that short hand-off as an unavailable service.
        if error == error_file_not_found and now < replacement_deadline:
            time.sleep(
                min(replacement_retry_seconds, replacement_deadline - now, remaining)
            )
            continue
        if error != error_pipe_busy or remaining <= 0:
            raise ctypes.WinError(error)
        wait_milliseconds = max(1, min(int(remaining * 1000), 0xFFFFFFFF))
        if not kernel32.WaitNamedPipeW(endpoint, wait_milliseconds):
            wait_error = ctypes.get_last_error()
            now = time.monotonic()
            if wait_error == error_file_not_found and now < replacement_deadline:
                time.sleep(
                    min(
                        replacement_retry_seconds,
                        replacement_deadline - now,
                        deadline - now,
                    )
                )
                continue
            raise ctypes.WinError(wait_error)

    return _WindowsPipeConnection(handle, kernel32, deadline)


def _encode_message(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def routing_service_config_sha256(config: Mapping[str, Any]) -> str:
    """Hash a configuration exactly as it appears inside an apply request."""
    return hashlib.sha256(_encode_message(config)).hexdigest()


class RoutingServiceClient:
    def __init__(
        self,
        settings: ServiceSettings,
        *,
        system: str | None = None,
        timeout: float = 5.0,
        paths: ApplicationPaths | None = None,
    ) -> None:
        self.settings = settings
        self.system = system or platform.system()
        self.timeout = timeout
        self.paths = paths or DEFAULT_PATHS
        self.endpoint = service_endpoint(system=self.system)

    def _timeout(self, action: str) -> float:
        return max(self.timeout, ACTION_MINIMUM_TIMEOUTS.get(action, 0.0))

    def _connect(self, timeout: float | None = None):
        timeout = self.timeout if timeout is None else timeout
        if self.system == "Windows":
            return _open_windows_pipe(self.endpoint, timeout)
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(timeout)
            connection.connect(self.endpoint)
        except Exception:
            connection.close()
            raise
        return connection

    def request(self, action: str, **payload: Any) -> dict[str, Any]:
        return self._request(action, self._timeout(action), payload)

    def _request(
        self, action: str, timeout: float, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        request = _encode_message({"action": action, **payload})
        if not 0 < len(request) <= MAX_MESSAGE_BYTES:
            raise TunnelBoardError("routing-service request is too large")
        sent = False
        try:
            with self._connect(timeout) as connection:
                message = struct.pack("!I", len(request)) + request
                if hasattr(connection, "sendall"):
                    connection.sendall(message)
                else:
                    connection.write(message)
                    connection.flush()
                sent = True
                size = struct.unpack("!I", _read_exact(connection, 4))[0]
                if not 0 < size <= MAX_MESSAGE_BYTES:
                    raise TunnelBoardError(
                        "routing service returned an invalid response size"
                    )
                response = json.loads(_read_exact(connection, size))
        except (TimeoutError, socket.timeout) as error:
            if sent:
                raise RoutingServiceTimeoutError(
                    f"the routing service did not answer the {action} request in time"
                ) from error
            raise TunnelBoardError("the routing service is not available") from error
        except (
            FileNotFoundError,
            ConnectionRefusedError,
            TimeoutError,
            socket.timeout,
        ) as error:
            raise TunnelBoardError("the routing service is not available") from error
        except (UnicodeDecodeError, json.JSONDecodeError, OSError) as error:
            raise TunnelBoardError(
                "could not communicate with the routing service"
            ) from error
        if not isinstance(response, dict) or response.get("ok") is not True:
            error = response.get("error") if isinstance(response, dict) else None
            code = error.get("code") if isinstance(error, dict) else None
            message = error.get("message") if isinstance(error, dict) else None
            safe = str(message or "the routing service rejected the request")
            raise RoutingServiceRequestError(
                str(code) if code else None, safe
            )
        result = response.get("result")
        if not isinstance(result, dict):
            raise TunnelBoardError("the routing service returned an invalid response")
        return result

    def ping(self) -> dict[str, Any]:
        return self.request("ping")

    def installed_version(self) -> str | None:
        try:
            value = self.ping().get("service_version")
        except TunnelBoardError:
            return None
        return str(value) if value is not None else None

    def available(self) -> bool:
        try:
            response = self.ping()
        except TunnelBoardError:
            return False
        return (
            response.get("service_protocol_version") == SERVICE_PROTOCOL_VERSION
            and response.get("service_version")
            == expected_service_version(self.paths)
            and response.get("platform")
            == {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}.get(
                self.system
            )
        )

    def status(self) -> dict[str, Any]:
        return self.request("status")

    def apply(self, config: Mapping[str, Any]) -> dict[str, Any]:
        try:
            return self.request("apply", config=config)
        except RoutingServiceTimeoutError:
            # The service handles one request at a time, so `status` answers
            # once the activation has finished; it decides what happened.
            status = self._status_after_timeout()
            if (
                status.get("config_sha256") == routing_service_config_sha256(config)
                and status.get("routing_state") == "active"
            ):
                return status
            raise

    def stop(self) -> dict[str, Any]:
        try:
            return self.request("stop")
        except RoutingServiceTimeoutError:
            status = self._status_after_timeout()
            if (
                status.get("routing_state") == "inactive"
                and status.get("sing_box_state") == "stopped"
            ):
                return status
            raise

    def _status_after_timeout(self) -> dict[str, Any]:
        try:
            # Long enough to wait behind the request that timed out.
            return self._request("status", ACTION_MINIMUM_TIMEOUTS["apply"], {})
        except TunnelBoardError:
            return {}

    def logs(self, tail: int) -> dict[str, Any]:
        return self.request("logs", tail=tail)


def verify_resources(
    paths: ApplicationPaths,
    *,
    target: str | None = None,
) -> dict[str, Any]:
    catalogue_path = paths.routing_service_catalogue
    if catalogue_path.is_symlink() or not catalogue_path.is_file():
        raise TunnelBoardError("routing-service resource catalogue is missing or unsafe")
    try:
        catalogue = json.loads(catalogue_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise TunnelBoardError("routing-service resource catalogue is invalid") from error
    if not isinstance(catalogue, dict) or catalogue.get("schema_version") != 1:
        raise TunnelBoardError("routing-service resource catalogue is invalid")
    selected_target = target or service_target()
    if (
        catalogue.get("target") != selected_target
        or catalogue.get("service_protocol_version") != SERVICE_PROTOCOL_VERSION
    ):
        raise TunnelBoardError(
            "routing-service resource catalogue does not match this desktop"
        )
    expected = {
        "routing_service": paths.routing_service,
        "sing_box": paths.bundled_sing_box,
    }
    for key, path in expected.items():
        entry = catalogue.get(key)
        if (
            not isinstance(entry, dict)
            or entry.get("target") != selected_target
            or entry.get("filename") != path.name
        ):
            raise TunnelBoardError(f"{key} resource target does not match this desktop")
        size = entry.get("size")
        digest = entry.get("sha256")
        if (
            not isinstance(size, int)
            or not 0 < size <= MAX_EXECUTABLE_BYTES
            or not isinstance(digest, str)
            or len(digest) != 64
            or path.is_symlink()
            or not path.is_file()
            or path.stat().st_size != size
            or file_sha256(path) != digest
        ):
            raise TunnelBoardError(f"{key} resource does not match its catalogue")
    if catalogue["routing_service"].get("version") != SERVICE_VERSION:
        raise TunnelBoardError("routing-service resource version is incompatible")
    return catalogue


def _stage_file(source: Path, destination: Path, label: str) -> None:
    binary_flag = getattr(os, "O_BINARY", 0)
    read_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | binary_flag
    write_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | binary_flag
    )
    try:
        source_descriptor = os.open(source, read_flags)
    except OSError as error:
        raise TunnelBoardError(f"could not stage {label}") from error
    try:
        metadata = os.fstat(source_descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_EXECUTABLE_BYTES:
            raise TunnelBoardError(f"{label} must be a bounded regular file")
        destination_descriptor = os.open(destination, write_flags, 0o500)
        try:
            copied = 0
            while True:
                chunk = os.read(source_descriptor, 1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > MAX_EXECUTABLE_BYTES:
                    raise TunnelBoardError(f"{label} exceeds the size limit")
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


def _trusted_origin(path: Path, system: str) -> bool:
    """Report whether only a privileged account can choose what ``path`` holds.

    The installer hands one of these paths to ``osascript``, ``pkexec`` or the
    ``runas`` verb and an administrator authorises it. Nothing an unprivileged
    process can rewrite may reach that point, and a location is only as trusted
    as the weakest directory on the way to it, so the whole chain is inspected.
    """
    if system == "Windows":
        return _windows_trusted_origin(path)
    return _posix_trusted_origin(path)


def _posix_trusted_origin(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return False
    current = resolved
    while True:
        try:
            metadata = current.lstat()
        except OSError:
            return False
        if metadata.st_uid != 0 or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        parent = current.parent
        if parent == current:
            return True
        current = parent


# Windows has no uid to compare against, so the equivalent of "root owns it" is
# ownership by one of the principals an unprivileged operator cannot assume.
WINDOWS_PRIVILEGED_OWNERS = frozenset(
    {
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    }
)


def _windows_trusted_origin(path: Path) -> bool:
    try:
        root = _windows_program_files()
        resolved = path.resolve(strict=True)
    except (OSError, TunnelBoardError):
        return False
    return _windows_trusted_chain(resolved, root, _windows_path_owner)


def _windows_trusted_chain(
    resolved: Path, root: Path, owner: Callable[[Path], str | None]
) -> bool:
    """Walk ``resolved`` up to ``root`` requiring a privileged owner throughout.

    Containment stops at the program files root rather than at the volume root
    because the directories above it are machine state an administrator already
    controls, and because the root itself is what an installer had to be
    privileged to write into.
    """
    if not resolved.is_relative_to(root):
        return False
    current = resolved
    while True:
        if owner(current) not in WINDOWS_PRIVILEGED_OWNERS:
            return False
        if current == root:
            return True
        current = current.parent


def _windows_program_files() -> Path:
    """Resolve the native program files root from the known-folder API.

    The environment is deliberately not consulted: the desktop process inherits
    it from whoever started it, and a caller who can set ``%ProgramFiles%``
    could otherwise nominate its own directory as a trusted origin.
    """
    from ctypes import wintypes

    class Guid(ctypes.Structure):
        _fields_ = [
            ("data1", wintypes.DWORD),
            ("data2", wintypes.WORD),
            ("data3", wintypes.WORD),
            ("data4", ctypes.c_ubyte * 8),
        ]

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    shell32.SHGetKnownFolderPath.argtypes = (
        ctypes.POINTER(Guid),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_wchar_p),
    )
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
    ole32.CoTaskMemFree.restype = None
    # FOLDERID_ProgramFiles {905E63B6-C1BF-494E-B29C-65B732D3D21A}
    folder = Guid(
        0x905E63B6,
        0xC1BF,
        0x494E,
        (ctypes.c_ubyte * 8)(0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A),
    )
    buffer = ctypes.c_wchar_p()
    if shell32.SHGetKnownFolderPath(
        ctypes.byref(folder), 0, None, ctypes.byref(buffer)
    ):
        raise TunnelBoardError("the Windows program files directory is unavailable")
    try:
        value = buffer.value
    finally:
        ole32.CoTaskMemFree(buffer)
    if not value:
        raise TunnelBoardError("the Windows program files directory is unavailable")
    return Path(value).resolve()


def _windows_path_owner(path: Path) -> str | None:
    from ctypes import wintypes

    se_file_object = 1
    owner_security_information = 0x00000001

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetNamedSecurityInfoW.argtypes = (
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.LPVOID),
    )
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.ConvertSidToStringSidW.argtypes = (
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.LPWSTR),
    )
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = (wintypes.HLOCAL,)
    kernel32.LocalFree.restype = wintypes.HLOCAL
    owner = wintypes.LPVOID()
    descriptor = wintypes.LPVOID()
    if advapi32.GetNamedSecurityInfoW(
        str(path),
        se_file_object,
        owner_security_information,
        ctypes.byref(owner),
        None,
        None,
        None,
        ctypes.byref(descriptor),
    ):
        return None
    try:
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(owner, ctypes.byref(sid_text)):
            return None
        try:
            return sid_text.value
        finally:
            kernel32.LocalFree(sid_text)
    finally:
        kernel32.LocalFree(descriptor)


@contextlib.contextmanager
def _install_sources(
    paths: ApplicationPaths, system: str
) -> Iterator[tuple[Path, Path, Path, bool]]:
    """Yield the three installer inputs and whether they came from a trusted origin.

    Where the packaged resources already sit somewhere only root can write, the
    staging copy is the only thing that puts an operator-writable file on the
    elevated command line, so it is skipped and the packaged files are handed
    over directly. Otherwise staging is kept: portable layouts depend on it, and
    on macOS it also keeps a root process from reading out of ``~/Downloads`` or
    ``~/Desktop``, which trips the privacy prompts.
    """
    bundled = (
        paths.routing_service,
        paths.bundled_sing_box,
        paths.routing_service_catalogue,
    )
    if all(_trusted_origin(source, system) for source in bundled):
        yield (*bundled, True)
        return
    with tempfile.TemporaryDirectory(
        prefix="tunnelboard-routing-service-",
        dir=INSTALL_STAGING_ROOT,
    ) as temporary:
        staging = Path(temporary)
        staging.chmod(0o700)
        suffix = ".exe" if system == "Windows" else ""
        staged_service = staging / f"tunnelboard-routing-service{suffix}"
        staged_sing_box = staging / f"sing-box{suffix}"
        staged_catalogue = staging / "routing-service.manifest.json"
        _stage_file(paths.routing_service, staged_service, "routing service")
        _stage_file(paths.bundled_sing_box, staged_sing_box, "sing-box")
        _stage_file(
            paths.routing_service_catalogue,
            staged_catalogue,
            "resource catalogue",
        )
        yield staged_service, staged_sing_box, staged_catalogue, False


def _macos_signing_requirement(paths: ApplicationPaths, runner: Runner) -> str:
    """Return the code requirement the elevated installer must hold its inputs to.

    The team identifier is read from the running application bundle, which the
    threat model already treats as authoritative: an attacker who can rewrite
    that bundle has won before the installer starts, and on macOS has also
    broken its Developer ID signature. Development builds are ad-hoc signed and
    report no team, so they yield no requirement and rely on the root-owned copy
    alone.
    """
    if not paths.bundled:
        return ""
    result = runner(["/usr/bin/codesign", "-d", "--verbose=4", sys.executable])
    if result.returncode != 0:
        return ""
    reported = (result.stderr or "").splitlines() + (result.stdout or "").splitlines()
    team = ""
    for line in reported:
        name, separator, value = line.partition("=")
        if separator and name.strip() == "TeamIdentifier":
            team = value.strip()
            break
    if len(team) != 10 or not set(team) <= MACOS_TEAM_IDENTIFIER_CHARACTERS:
        return ""
    return f'anchor apple generic and certificate leaf[subject.OU] = "{team}"'


def _payload_digest(entry: Mapping[str, Any], label: str) -> str:
    """Return a catalogue digest that is safe to put on an elevated command line.

    ``verify_resources`` has already compared this value against the bundled
    file, so reaching a malformed one here means the catalogue is not what it
    was read as. Refusing is the only safe answer: a digest that does not
    constrain anything would silently turn the check in the elevated command
    into a no-op.
    """
    digest = entry.get("sha256")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or not set(digest) <= HEX_DIGEST_CHARACTERS
    ):
        raise TunnelBoardError(f"the {label} catalogue digest is unusable")
    return digest


def _owner_identity(system: str) -> tuple[str, int]:
    if system != "Windows":
        return str(os.getuid()), 0
    return _windows_owner_identity()


def _windows_owner_identity() -> tuple[str, int]:
    from ctypes import wintypes

    token_query = 0x0008
    token_user = 1
    error_insufficient_buffer = 122

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("sid", wintypes.LPVOID), ("attributes", wintypes.DWORD)]

    class TokenUser(ctypes.Structure):
        _fields_ = [("user", SidAndAttributes)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = ()
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetCurrentProcessId.argtypes = ()
    kernel32.GetCurrentProcessId.restype = wintypes.DWORD
    kernel32.ProcessIdToSessionId.argtypes = (
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = (wintypes.HLOCAL,)
    kernel32.LocalFree.restype = wintypes.HLOCAL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    )
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = (
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.LPWSTR),
    )
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)
    ):
        raise TunnelBoardError("could not identify the routing-service owner")
    try:
        required = wintypes.DWORD()
        if advapi32.GetTokenInformation(
            token, token_user, None, 0, ctypes.byref(required)
        ) or ctypes.get_last_error() != error_insufficient_buffer:
            raise TunnelBoardError("could not identify the routing-service owner")
        buffer = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(
            token, token_user, buffer, required, ctypes.byref(required)
        ):
            raise TunnelBoardError("could not identify the routing-service owner")
        token_document = ctypes.cast(buffer, ctypes.POINTER(TokenUser)).contents
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(
            token_document.user.sid, ctypes.byref(sid_text)
        ):
            raise TunnelBoardError("could not identify the routing-service owner")
        try:
            sid = sid_text.value
        finally:
            kernel32.LocalFree(sid_text)
        session = wintypes.DWORD()
        if not kernel32.ProcessIdToSessionId(
            kernel32.GetCurrentProcessId(), ctypes.byref(session)
        ):
            raise TunnelBoardError("could not identify the desktop logon session")
        return sid, int(session.value)
    finally:
        kernel32.CloseHandle(token)


def _run_elevated(
    system: str,
    arguments: list[str],
    runner: Runner,
    *,
    service: Path,
    sing_box: Path,
    catalogue: Path,
    owner: str,
    session: int,
    requirement: str,
    service_digest: str,
    sing_box_digest: str,
) -> subprocess.CompletedProcess[str]:
    if system == "Darwin":
        operation = arguments[0]
        # The AppleScript rebuilds the command line around its own root-owned
        # copies, so it is handed the inputs rather than the assembled
        # arguments; only the operation name carries over.
        return runner(
            [
                "/usr/bin/osascript",
                "-e",
                MACOS_INSTALL_SCRIPT,
                str(service),
                str(sing_box),
                str(catalogue),
                owner,
                str(session),
                operation,
                requirement,
                service_digest,
                sing_box_digest,
            ]
        )
    if system == "Linux":
        return runner(["/usr/bin/pkexec", str(service), *arguments])
    if system == "Windows":
        return _windows_runas(service, arguments)
    raise TunnelBoardError(f"unsupported routing-service platform: {system}")


def _windows_runas(
    executable: Path, arguments: Sequence[str]
) -> subprocess.CompletedProcess[str]:
    import ctypes.wintypes

    class ShellExecuteInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.DWORD),
            ("fMask", ctypes.c_ulong),
            ("hwnd", ctypes.wintypes.HWND),
            ("lpVerb", ctypes.wintypes.LPCWSTR),
            ("lpFile", ctypes.wintypes.LPCWSTR),
            ("lpParameters", ctypes.wintypes.LPCWSTR),
            ("lpDirectory", ctypes.wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", ctypes.wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", ctypes.wintypes.LPCWSTR),
            ("hkeyClass", ctypes.wintypes.HKEY),
            ("dwHotKey", ctypes.wintypes.DWORD),
            ("hIcon", ctypes.wintypes.HANDLE),
            ("hProcess", ctypes.wintypes.HANDLE),
        ]

    parameters = subprocess.list2cmdline(list(arguments))
    information = ShellExecuteInfo()
    information.cbSize = ctypes.sizeof(information)
    information.fMask = 0x00000040
    information.lpVerb = "runas"
    information.lpFile = str(executable)
    information.lpParameters = parameters
    information.nShow = 0
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(information)):
        return subprocess.CompletedProcess(arguments, 1223, "", "authorization was cancelled")
    ctypes.windll.kernel32.WaitForSingleObject(information.hProcess, 120_000)
    exit_code = ctypes.wintypes.DWORD()
    ctypes.windll.kernel32.GetExitCodeProcess(
        information.hProcess, ctypes.byref(exit_code)
    )
    ctypes.windll.kernel32.CloseHandle(information.hProcess)
    return subprocess.CompletedProcess(arguments, int(exit_code.value), "", "")


def _write_marker(
    settings: ServiceSettings,
    *,
    owner: str,
    system: str,
    service_version: str,
) -> None:
    marker = installation_marker_path(settings)
    marker.parent.mkdir(parents=True, exist_ok=True)
    temporary = marker.with_name(f".{marker.name}.{os.getpid()}")
    try:
        temporary.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "owner": owner,
                    "platform": system,
                    "service_protocol_version": SERVICE_PROTOCOL_VERSION,
                    "service_version": service_version,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        temporary.chmod(0o600)
        os.replace(temporary, marker)
    finally:
        temporary.unlink(missing_ok=True)


def install_routing_service(
    settings: ServiceSettings,
    *,
    paths: ApplicationPaths | None = None,
    runner: Runner = run_service_command,
    system: str | None = None,
    wait_timeout: float = 20.0,
) -> RoutingServiceClient:
    selected_paths = paths or DEFAULT_PATHS
    selected_system = system or platform.system()
    catalogue = verify_resources(selected_paths)
    owner, session = _owner_identity(selected_system)
    client = RoutingServiceClient(
        settings, system=selected_system, paths=selected_paths
    )
    if client.available():
        _write_marker(
            settings,
            owner=owner,
            system=selected_system,
            service_version=str(catalogue["routing_service"]["version"]),
        )
        return client
    requirement = (
        _macos_signing_requirement(selected_paths, runner)
        if selected_system == "Darwin"
        else ""
    )
    with _install_sources(selected_paths, selected_system) as (
        source_service,
        source_sing_box,
        source_catalogue,
        _trusted,
    ):
        arguments = [
            "install",
            "--owner",
            owner,
            "--owner-session",
            str(session),
            "--source-service",
            str(source_service),
            "--source-sing-box",
            str(source_sing_box),
            "--catalogue",
            str(source_catalogue),
        ]
        result = _run_elevated(
            selected_system,
            arguments,
            runner,
            service=source_service,
            sing_box=source_sing_box,
            catalogue=source_catalogue,
            owner=owner,
            session=session,
            requirement=requirement,
            service_digest=_payload_digest(catalogue["routing_service"], "routing service"),
            sing_box_digest=_payload_digest(catalogue["sing_box"], "sing-box"),
        )
    if result.returncode != 0:
        detail = (
            result.stderr
            or result.stdout
            or f"native installer exited with code {result.returncode}"
        ).strip()
        raise ServiceSetupError(f"routing-service installation failed: {detail}")
    deadline = time.monotonic() + wait_timeout
    while time.monotonic() < deadline:
        if client.available():
            _write_marker(
                settings,
                owner=owner,
                system=selected_system,
                service_version=str(catalogue["routing_service"]["version"]),
            )
            return client
        time.sleep(0.1)
    raise ServiceSetupError(
        "the routing service was installed but did not become available"
    )


# pkexec exits with this when the operator dismisses its authentication dialog.
PKEXEC_DISMISSED_EXIT_CODE = 126


def enable_rootful_podman(
    *,
    paths: ApplicationPaths | None = None,
    runner: Runner = run_service_command,
    system: str | None = None,
) -> None:
    """Set up a rootful Podman service for this account, once an administrator approves.

    Linux has no Podman machine whose mode could be changed. The elevated installer
    creates a socket that root serves and only this account can open, and Podman is
    pointed at it by `select_system_podman` from then on.
    """
    selected_paths = paths or DEFAULT_PATHS
    selected_system = system or platform.system()
    failed = Message("error.podman_rootful_failed", {})
    if selected_system != "Linux":
        raise TunnelBoardError(
            "rootful Podman setup is available only on Linux", operator_message=failed
        )
    try:
        verify_resources(selected_paths)
        owner, _session = _owner_identity(selected_system)
        with _install_sources(selected_paths, selected_system) as (
            source_service,
            _source_sing_box,
            _source_catalogue,
            _trusted,
        ):
            result = runner(
                [
                    "/usr/bin/pkexec",
                    str(source_service),
                    "enable-rootful-podman",
                    "--owner",
                    owner,
                ]
            )
    except TunnelBoardError as error:
        raise TunnelBoardError(
            f"rootful Podman setup could not start: {error}", operator_message=failed
        ) from error
    if result.returncode != 0:
        detail = (
            result.stderr or result.stdout or f"exit code {result.returncode}"
        ).strip()
        raise TunnelBoardError(
            f"rootful Podman setup failed: {detail}",
            operator_message=(
                Message("error.podman_rootful_declined", {})
                if result.returncode == PKEXEC_DISMISSED_EXIT_CODE
                else failed
            ),
        )


def uninstall_routing_service(
    settings: ServiceSettings,
    *,
    paths: ApplicationPaths | None = None,
    runner: Runner = run_service_command,
    system: str | None = None,
) -> None:
    selected_paths = paths or DEFAULT_PATHS
    selected_system = system or platform.system()
    catalogue = verify_resources(selected_paths)
    owner, session = _owner_identity(selected_system)
    try:
        RoutingServiceClient(
            settings, system=selected_system, paths=selected_paths
        ).stop()
    except TunnelBoardError:
        pass
    requirement = (
        _macos_signing_requirement(selected_paths, runner)
        if selected_system == "Darwin"
        else ""
    )
    with _install_sources(selected_paths, selected_system) as (
        source_service,
        source_sing_box,
        source_catalogue,
        _trusted,
    ):
        arguments = ["uninstall", "--owner", owner]
        result = _run_elevated(
            selected_system,
            arguments,
            runner,
            service=source_service,
            sing_box=source_sing_box,
            catalogue=source_catalogue,
            owner=owner,
            session=session,
            requirement=requirement,
            service_digest=_payload_digest(catalogue["routing_service"], "routing service"),
            sing_box_digest=_payload_digest(catalogue["sing_box"], "sing-box"),
        )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "authorization was cancelled").strip()
        raise ServiceSetupError(f"routing-service removal failed: {detail}")
    installation_marker_path(settings).unlink(missing_ok=True)
