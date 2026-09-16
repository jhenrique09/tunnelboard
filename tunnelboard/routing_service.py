# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Transport-neutral client and explicit native routing-service installer."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import platform
import socket
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .errors import ServiceSetupError, TunnelBoardError


SERVICE_PROTOCOL_VERSION = 1
SERVICE_VERSION = "15"
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024
INSTALL_STAGING_ROOT = Path("/private/tmp") if platform.system() == "Darwin" else None
MACOS_INSTALL_SCRIPT = """
on run argv
    if (count of argv) is not 7 then error "invalid TunnelBoard routing-service installer arguments"
    set servicePath to item 1 of argv
    set singBoxPath to item 2 of argv
    set cataloguePath to item 3 of argv
    set ownerIdentity to item 4 of argv
    set ownerSession to item 5 of argv
    set operationName to item 6 of argv
    set executablePath to item 7 of argv
    if operationName is "install" then
        set commandText to quoted form of executablePath & " install --owner " & quoted form of ownerIdentity & " --owner-session " & quoted form of ownerSession & " --source-service " & quoted form of servicePath & " --source-sing-box " & quoted form of singBoxPath & " --catalogue " & quoted form of cataloguePath
    else
        set commandText to quoted form of executablePath & " uninstall --owner " & quoted form of ownerIdentity
    end if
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
        return subprocess.CompletedProcess(arguments, 127, "", str(error))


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


def service_endpoint(
    *, system: str | None = None, uid: int | None = None
) -> str:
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

    def __init__(self, handle: int, kernel32) -> None:
        self.handle = handle
        self.kernel32 = kernel32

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
            if not self.kernel32.WriteFile(
                self.handle,
                buffer,
                len(remaining),
                ctypes.byref(written),
                None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            if written.value == 0:
                raise OSError("the routing-service pipe accepted no data")
            total += written.value
        return total

    def read(self, length: int) -> bytes:
        import ctypes.wintypes

        buffer = ctypes.create_string_buffer(length)
        received = ctypes.wintypes.DWORD()
        if not self.kernel32.ReadFile(
            self.handle,
            buffer,
            length,
            ctypes.byref(received),
            None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())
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

    return _WindowsPipeConnection(handle, kernel32)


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

    def _connect(self):
        if self.system == "Windows":
            return _open_windows_pipe(self.endpoint, self.timeout)
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(self.timeout)
            connection.connect(self.endpoint)
        except Exception:
            connection.close()
            raise
        return connection

    def request(self, action: str, **payload: Any) -> dict[str, Any]:
        request = _encode_message({"action": action, **payload})
        if not 0 < len(request) <= MAX_MESSAGE_BYTES:
            raise TunnelBoardError("routing-service request is too large")
        try:
            with self._connect() as connection:
                message = struct.pack("!I", len(request)) + request
                if hasattr(connection, "sendall"):
                    connection.sendall(message)
                else:
                    connection.write(message)
                    connection.flush()
                size = struct.unpack("!I", _read_exact(connection, 4))[0]
                if not 0 < size <= MAX_MESSAGE_BYTES:
                    raise TunnelBoardError(
                        "routing service returned an invalid response size"
                    )
                response = json.loads(_read_exact(connection, size))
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
            raise TunnelBoardError(f"{code}: {safe}" if code else safe)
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
        return self.request("apply", config=config)

    def stop(self) -> dict[str, Any]:
        return self.request("stop")

    def logs(self, tail: int) -> dict[str, Any]:
        return self.request("logs", tail=tail)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
            or _sha256(path) != digest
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
    executable: Path,
    arguments: list[str],
    runner: Runner,
    *,
    staged_service: Path,
    staged_sing_box: Path,
    staged_catalogue: Path,
    owner: str,
    session: int,
) -> subprocess.CompletedProcess[str]:
    if system == "Darwin":
        operation = arguments[0]
        return runner(
            [
                "/usr/bin/osascript",
                "-e",
                MACOS_INSTALL_SCRIPT,
                str(staged_service),
                str(staged_sing_box),
                str(staged_catalogue),
                owner,
                str(session),
                operation,
                str(executable),
            ]
        )
    if system == "Linux":
        return runner(["/usr/bin/pkexec", str(executable), *arguments])
    if system == "Windows":
        return _windows_runas(executable, arguments)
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
    runner: Runner = _run,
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
    with tempfile.TemporaryDirectory(
        prefix="tunnelboard-routing-service-",
        dir=INSTALL_STAGING_ROOT,
    ) as temporary:
        staging = Path(temporary)
        staging.chmod(0o700)
        suffix = ".exe" if selected_system == "Windows" else ""
        staged_service = staging / f"tunnelboard-routing-service{suffix}"
        staged_sing_box = staging / f"sing-box{suffix}"
        staged_catalogue = staging / "routing-service.manifest.json"
        _stage_file(selected_paths.routing_service, staged_service, "routing service")
        _stage_file(selected_paths.bundled_sing_box, staged_sing_box, "sing-box")
        _stage_file(
            selected_paths.routing_service_catalogue,
            staged_catalogue,
            "resource catalogue",
        )
        arguments = [
            "install",
            "--owner",
            owner,
            "--owner-session",
            str(session),
            "--source-service",
            str(staged_service),
            "--source-sing-box",
            str(staged_sing_box),
            "--catalogue",
            str(staged_catalogue),
        ]
        result = _run_elevated(
            selected_system,
            staged_service,
            arguments,
            runner,
            staged_service=staged_service,
            staged_sing_box=staged_sing_box,
            staged_catalogue=staged_catalogue,
            owner=owner,
            session=session,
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


def uninstall_routing_service(
    settings: ServiceSettings,
    *,
    paths: ApplicationPaths | None = None,
    runner: Runner = _run,
    system: str | None = None,
) -> None:
    selected_paths = paths or DEFAULT_PATHS
    selected_system = system or platform.system()
    verify_resources(selected_paths)
    owner, session = _owner_identity(selected_system)
    try:
        RoutingServiceClient(
            settings, system=selected_system, paths=selected_paths
        ).stop()
    except TunnelBoardError:
        pass
    with tempfile.TemporaryDirectory(
        prefix="tunnelboard-routing-service-",
        dir=INSTALL_STAGING_ROOT,
    ) as temporary:
        staging = Path(temporary)
        staging.chmod(0o700)
        suffix = ".exe" if selected_system == "Windows" else ""
        staged_service = staging / f"tunnelboard-routing-service{suffix}"
        staged_sing_box = staging / f"sing-box{suffix}"
        staged_catalogue = staging / "routing-service.manifest.json"
        _stage_file(selected_paths.routing_service, staged_service, "routing service")
        _stage_file(selected_paths.bundled_sing_box, staged_sing_box, "sing-box")
        _stage_file(selected_paths.routing_service_catalogue, staged_catalogue, "resource catalogue")
        arguments = ["uninstall", "--owner", owner]
        result = _run_elevated(
            selected_system,
            staged_service,
            arguments,
            runner,
            staged_service=staged_service,
            staged_sing_box=staged_sing_box,
            staged_catalogue=staged_catalogue,
            owner=owner,
            session=session,
        )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "authorization was cancelled").strip()
        raise ServiceSetupError(f"routing-service removal failed: {detail}")
    installation_marker_path(settings).unlink(missing_ok=True)
