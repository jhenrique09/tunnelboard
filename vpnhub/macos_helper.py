"""Unprivileged client and explicit installer for the macOS routing helper."""

from __future__ import annotations

import json
import os
import plistlib
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence

from .errors import VpnHubError
from .singbox import managed_binary_path


HELPER_VERSION = "1"
HELPER_LABEL = "io.vpnhub.helper"
LEGACY_SERVICE_LABEL = "io.vpnhub.sing-box"
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
INSTALLER_APPLESCRIPT = """
on run argv
    if (count of argv) is not 5 then error "invalid VPN Hub helper installer arguments"
    set pythonPath to item 1 of argv
    set helperPath to item 2 of argv
    set binaryPath to item 3 of argv
    set expectedVersion to item 4 of argv
    set targetUid to item 5 of argv
    set commandText to quoted form of pythonPath & " -I " & quoted form of helperPath & " install --source-helper " & quoted form of helperPath & " --source-binary " & quoted form of binaryPath & " --python " & quoted form of pythonPath & " --version " & quoted form of expectedVersion & " --uid " & quoted form of targetUid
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
    return Path(f"/var/run/vpnhub-helper-{uid}.sock")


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
    raise VpnHubError(
        "a root-owned, non-writable system Python 3 interpreter is required to "
        "install the macOS routing helper"
    )


def _read_exact(connection: socket.socket, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise VpnHubError("privileged helper closed the connection unexpectedly")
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
            raise VpnHubError("privileged helper request is too large")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(str(self.socket_path))
                connection.sendall(struct.pack("!I", len(request)) + request)
                size = struct.unpack("!I", _read_exact(connection, 4))[0]
                if not 1 <= size <= MAX_MESSAGE_BYTES:
                    raise VpnHubError("privileged helper returned an invalid response size")
                response = json.loads(_read_exact(connection, size))
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError, socket.timeout) as error:
            raise VpnHubError("the macOS privileged routing helper is not available") from error
        except (UnicodeDecodeError, json.JSONDecodeError, OSError) as error:
            raise VpnHubError(
                f"could not communicate with the privileged helper: {error}"
            ) from error
        if not isinstance(response, dict) or response.get("ok") is not True:
            detail = response.get("error") if isinstance(response, dict) else None
            raise VpnHubError(str(detail or "the privileged helper rejected the request"))
        result = response.get("result")
        if not isinstance(result, dict):
            raise VpnHubError("the privileged helper returned an invalid response")
        return result

    def ping(self) -> dict[str, Any]:
        return self.request("ping")

    def available(self) -> bool:
        try:
            return self.ping().get("helper_version") == HELPER_VERSION
        except VpnHubError:
            return False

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


def _remove_legacy_launch_agent(
    *, runner: Runner, home: Path, uid: int
) -> None:
    target = f"gui/{uid}/{LEGACY_SERVICE_LABEL}"
    inspection = runner(["launchctl", "print", target])
    if inspection.returncode == 0:
        runner(["launchctl", "bootout", target])
    plist_path = home / "Library/LaunchAgents" / f"{LEGACY_SERVICE_LABEL}.plist"
    if plist_path.is_symlink():
        raise VpnHubError(f"refusing to remove symlinked legacy service file: {plist_path}")
    if plist_path.exists():
        try:
            document = plistlib.loads(plist_path.read_bytes())
        except (OSError, plistlib.InvalidFileException) as error:
            raise VpnHubError(
                f"could not verify the legacy VPN Hub service file: {error}"
            ) from error
        if document.get("Label") != LEGACY_SERVICE_LABEL:
            raise VpnHubError(
                f"refusing to remove unexpected legacy service file: {plist_path}"
            )
        plist_path.unlink()


def install_macos_privileged_helper(
    settings: ServiceSettings,
    *,
    runner: Runner = _run,
    uid: int | None = None,
    home: Path | None = None,
    python_path: Path | None = None,
    helper_source: Path | None = None,
    wait_timeout: float = 15.0,
) -> MacOSHelperClient:
    selected_uid = os.getuid() if uid is None else uid
    selected_home = (home or Path.home()).resolve()
    client = MacOSHelperClient(settings, uid=selected_uid)
    if client.available():
        _write_marker(settings, selected_uid)
        _remove_legacy_launch_agent(
            runner=runner, home=selected_home, uid=selected_uid
        )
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
            raise VpnHubError(f"{label} is missing at {path}")

    result = runner(
        [
            "/usr/bin/osascript",
            "-e",
            INSTALLER_APPLESCRIPT,
            str(interpreter),
            str(source.absolute()),
            str(binary.absolute()),
            settings.sing_box_version,
            str(selected_uid),
        ]
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "authorization was cancelled").strip()
        raise VpnHubError(f"privileged helper installation failed: {detail}")

    deadline = time.monotonic() + wait_timeout
    while time.monotonic() < deadline:
        if client.available():
            _write_marker(settings, selected_uid)
            _remove_legacy_launch_agent(
                runner=runner, home=selected_home, uid=selected_uid
            )
            return client
        time.sleep(0.1)
    raise VpnHubError(
        "the privileged helper was installed but did not become available"
    )
