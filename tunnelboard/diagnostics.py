# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Bounded diagnostic commands beside an identified TunnelBoard driver container.

Every tool, and the interactive terminal, runs in a throwaway container started from
the verified diagnostics image inside the driver's network namespace. The driver
image carries no troubleshooting tools and no NET_RAW, and nothing here enters the
driver container: its control socket, configuration, credentials and state are in
namespaces the diagnostics container does not share.
"""

from __future__ import annotations

import base64
import os
import re
import subprocess
import sys
import threading
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any, Callable, ContextManager, Protocol, Sequence
from urllib.parse import urlparse

from .containers import ContainerService
from .core import Client, Settings
from .errors import TunnelBoardError
from .process import hidden_window_options


MAX_DIAGNOSTIC_OUTPUT = 128 * 1024
MAX_CURL_BODY = 8 * 1024 * 1024
TEXT_BODY_PREVIEW = 1000
CURL_METADATA_MARKER = "__TUNNELBOARD_CURL_METADATA__"


BinaryRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[bytes]]
TerminalFactory = Callable[[Sequence[str], int, int], "TerminalProcess"]


class TerminalProcess(Protocol):
    def read(self, size: int = 4096) -> bytes: ...
    def write(self, data: bytes) -> None: ...
    def resize(self, rows: int, columns: int) -> None: ...
    def close(self) -> None: ...


class PosixTerminalProcess:
    def __init__(self, arguments: Sequence[str], rows: int, columns: int) -> None:
        from ptyprocess import PtyProcess

        self.process = PtyProcess.spawn(
            list(arguments), dimensions=(rows, columns), echo=True
        )

    def read(self, size: int = 4096) -> bytes:
        try:
            return self.process.read(size)
        except EOFError:
            return b""

    def write(self, data: bytes) -> None:
        self.process.write(data)

    def resize(self, rows: int, columns: int) -> None:
        self.process.setwinsize(rows, columns)

    def close(self) -> None:
        if self.process.isalive():
            self.process.terminate(force=True)
        self.process.close(force=True)


class WindowsTerminalProcess:
    def __init__(self, arguments: Sequence[str], rows: int, columns: int) -> None:
        from winpty import PtyProcess

        self.process = PtyProcess.spawn(list(arguments), dimensions=(rows, columns))

    def read(self, size: int = 4096) -> bytes:
        try:
            value = self.process.read(size)
        except EOFError:
            return b""
        return value.encode("utf-8") if isinstance(value, str) else value

    def write(self, data: bytes) -> None:
        self.process.write(data.decode("utf-8", "replace"))

    def resize(self, rows: int, columns: int) -> None:
        self.process.setwinsize(rows, columns)

    def close(self) -> None:
        if self.process.isalive():
            self.process.terminate(force=True)
        self.process.close(force=True)


class DiagnosticTerminal:
    """A terminal whose diagnostics container is removed when it closes.

    Closing an attached runtime client does not stop the container it started, so
    the container is removed by its exact name as part of closing the terminal.
    """

    def __init__(self, process: TerminalProcess, remove: Callable[[], None]) -> None:
        self.process = process
        self._remove = remove
        self._closed = False

    def read(self, size: int = 4096) -> bytes:
        return self.process.read(size)

    def write(self, data: bytes) -> None:
        self.process.write(data)

    def resize(self, rows: int, columns: int) -> None:
        self.process.resize(rows, columns)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.process.close()
        finally:
            self._remove()


def _without_debugger_subprocess_patch() -> ContextManager[None]:
    """Keep an external container shell outside debugger child-process tracing."""
    for module_name in ("pydevd", "debugpy._vendored.pydevd"):
        debugger = sys.modules.get(module_name)
        suppress_patch = getattr(debugger, "skip_subprocess_arg_patch", None)
        if callable(suppress_patch):
            return suppress_patch()
    return nullcontext()


def spawn_terminal(
    arguments: Sequence[str], rows: int, columns: int
) -> TerminalProcess:
    with _without_debugger_subprocess_patch():
        if os.name == "nt":
            return WindowsTerminalProcess(arguments, rows, columns)
        return PosixTerminalProcess(arguments, rows, columns)


def run_binary(
    arguments: Sequence[str],
    timeout: float,
    *,
    max_output: int = MAX_CURL_BODY,
) -> subprocess.CompletedProcess[bytes]:
    """Run a diagnostic tool, keeping at most ``max_output + 1`` bytes per stream.

    One extra byte tells the caller the limit was passed. A tool that exceeds it
    is stopped, so a chunked HTTP body without a declared length (which curl's
    --max-filesize cannot refuse up front) cannot exhaust memory.
    """
    command = list(arguments)
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **hidden_window_options(),
        )
    except OSError as error:
        return subprocess.CompletedProcess(command, 127, b"", str(error).encode())
    captured = {"stdout": bytearray(), "stderr": bytearray()}

    def pump(stream: Any, buffer: bytearray) -> None:
        try:
            while True:
                chunk = stream.read1(65_536)
                if not chunk:
                    return
                room = max_output + 1 - len(buffer)
                if room > 0:
                    buffer.extend(chunk[:room])
                if len(chunk) >= room:
                    process.kill()
                    return
        except (OSError, ValueError):
            return

    readers = [
        threading.Thread(target=pump, args=(process.stdout, captured["stdout"]), daemon=True),
        threading.Thread(target=pump, args=(process.stderr, captured["stderr"]), daemon=True),
    ]
    for reader in readers:
        reader.start()
    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        returncode = 124
        if not captured["stderr"]:
            captured["stderr"].extend(b"Diagnostic timed out")
    for reader in readers:
        reader.join(timeout=2)
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            stream.close()
    return subprocess.CompletedProcess(
        command, returncode, bytes(captured["stdout"]), bytes(captured["stderr"])
    )


@dataclass(frozen=True)
class DiagnosticResult:
    tool: str
    exit_code: int
    output: str
    body: str | None = None
    body_bytes: int = 0
    body_truncated: bool = False
    content_type: str | None = None
    status_code: int | None = None
    download_name: str | None = None
    download_base64: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _target(value: str) -> str:
    candidate = value.strip()
    if not candidate or len(candidate) > 253:
        raise TunnelBoardError(
            "Diagnostic target must contain between 1 and 253 characters"
        )
    if not re.fullmatch(r"[A-Za-z0-9_.:%-]+", candidate):
        raise TunnelBoardError("Diagnostic target contains unsupported characters")
    return candidate


def _url(value: str) -> str:
    candidate = value.strip()
    if len(candidate) > 2048 or any(ord(character) < 32 for character in candidate):
        raise TunnelBoardError("Diagnostic URL is invalid")
    try:
        parsed = urlparse(candidate)
    except ValueError as error:
        raise TunnelBoardError("Diagnostic URL is invalid") from error
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise TunnelBoardError("Diagnostic URL must use HTTP or HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise TunnelBoardError("Credentials are not accepted in a diagnostic URL")
    return candidate


def _is_text(content_type: str | None, body: bytes) -> bool:
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    text_media_tokens = (
        "json",
        "xml",
        "javascript",
        "svg",
        "x-www-form-urlencoded",
    )
    if media_type.startswith("text/") or any(
        token in media_type for token in text_media_tokens
    ):
        return True
    if not media_type and b"\x00" not in body:
        try:
            body.decode("utf-8")
            return True
        except UnicodeDecodeError:
            pass
    return False


class ContainerDiagnosticService:
    def __init__(
        self,
        containers: ContainerService,
        *,
        binary_runner: BinaryRunner = run_binary,
        terminal_factory: TerminalFactory = spawn_terminal,
    ) -> None:
        self.containers = containers
        self.binary_runner = binary_runner
        self.terminal_factory = terminal_factory

    def _command(
        self,
        settings: Settings,
        client: Client,
        command: Sequence[str],
        *,
        interactive: bool = False,
    ) -> tuple[list[str], str]:
        return self.containers.diagnostic_command(
            settings, client, command, interactive=interactive
        )

    def _execute(
        self,
        settings: Settings,
        client: Client,
        command: Sequence[str],
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes]:
        arguments, name = self._command(settings, client, command)
        try:
            return self.binary_runner(arguments, timeout)
        finally:
            # `--rm` covers a tool that exits. A timeout kills only the runtime
            # client, so the container is removed by its exact name either way.
            self.containers.remove_diagnostic_container(settings, name)

    def run(
        self,
        settings: Settings,
        client: Client,
        tool: str,
        target: str,
    ) -> DiagnosticResult:
        if tool == "ping":
            return self._run_text(
                settings,
                client,
                tool,
                ["ping", "-c", "4", "-W", "3", _target(target)],
            )
        if tool == "traceroute":
            return self._run_text(
                settings,
                client,
                tool,
                [
                    "traceroute",
                    "-n",
                    # One probe per hop: 20 hops x 2 s stays inside the timeout;
                    # the default three probes could need 120 s.
                    "-q",
                    "1",
                    "-m",
                    "20",
                    "-w",
                    "2",
                    _target(target),
                ],
                timeout=50,
            )
        if tool == "curl":
            return self._run_curl(settings, client, _url(target))
        raise TunnelBoardError(f"unsupported diagnostic tool: {tool}")

    def _run_text(
        self,
        settings: Settings,
        client: Client,
        tool: str,
        command: Sequence[str],
        *,
        timeout: float = 20,
    ) -> DiagnosticResult:
        result = self._execute(settings, client, command, timeout)
        output = (result.stdout + result.stderr)[:MAX_DIAGNOSTIC_OUTPUT].decode(
            "utf-8", "replace"
        )
        if "Temporary failure in name resolution" in output:
            output = (
                f"DNS resolution failed inside the container for {command[-1]}. "
                "Check the VPN-provided DNS servers and /etc/resolv.conf.\n"
            )
        return DiagnosticResult(tool, result.returncode, output)

    def _run_curl(
        self, settings: Settings, client: Client, url: str
    ) -> DiagnosticResult:
        write_out = f"%{{stderr}}\n{CURL_METADATA_MARKER}%{{http_code}}\t%{{content_type}}"
        command = [
            "curl",
            "--verbose",
            "--location",
            "--max-time",
            "30",
            "--max-filesize",
            str(MAX_CURL_BODY),
            "--output",
            "-",
            "--write-out",
            write_out,
            url,
        ]
        result = self._execute(settings, client, command, 35)
        stderr = result.stderr.decode("utf-8", "replace")
        metadata = ""
        marker = stderr.rfind(CURL_METADATA_MARKER)
        if marker >= 0:
            metadata = stderr[marker + len(CURL_METADATA_MARKER):].strip()
            stderr = stderr[:marker].rstrip()
        status_code = None
        content_type = None
        if metadata:
            raw_status, _, raw_type = metadata.partition("\t")
            status_code = int(raw_status) if raw_status.isdigit() else None
            content_type = raw_type or None
        body = result.stdout
        oversized = len(body) > MAX_CURL_BODY
        if oversized:
            body = body[:MAX_CURL_BODY]
            stderr += (
                f"\nThe response passed the {MAX_CURL_BODY // (1024 * 1024)} MiB "
                "diagnostic size limit and was cut.\n"
            )
        common = {
            "tool": "curl",
            "exit_code": result.returncode,
            "output": stderr[-MAX_DIAGNOSTIC_OUTPUT:],
            "body_bytes": len(body),
            "content_type": content_type,
            "status_code": status_code,
        }
        if _is_text(content_type, body):
            decoded = body.decode("utf-8", "replace")
            return DiagnosticResult(
                **common,
                body=decoded[:TEXT_BODY_PREVIEW],
                body_truncated=oversized or len(decoded) > TEXT_BODY_PREVIEW,
            )
        filename = PurePosixPath(urlparse(url).path).name or "response.bin"
        return DiagnosticResult(
            **common,
            body_truncated=oversized,
            download_name=filename,
            download_base64=base64.b64encode(body).decode("ascii"),
        )

    def open_shell(
        self,
        settings: Settings,
        client: Client,
        *,
        rows: int = 24,
        columns: int = 80,
    ) -> TerminalProcess:
        arguments, name = self._command(
            settings,
            client,
            [
                "/usr/bin/env",
                "TERM=xterm-256color",
                "COLORTERM=truecolor",
                "/bin/bash",
                "-l",
            ],
            interactive=True,
        )

        def remove() -> None:
            self.containers.remove_diagnostic_container(settings, name)

        try:
            process = self.terminal_factory(arguments, rows, columns)
        except BaseException:
            remove()
            raise
        return DiagnosticTerminal(process, remove)
