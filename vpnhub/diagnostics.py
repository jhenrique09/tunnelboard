"""Bounded diagnostic commands inside an identified VPN Hub container."""

from __future__ import annotations

import base64
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Callable, Sequence
from urllib.parse import urlparse

from .containers import ContainerService
from .core import Client, Settings
from .errors import VpnHubError


MAX_DIAGNOSTIC_OUTPUT = 128 * 1024
MAX_CURL_BODY = 8 * 1024 * 1024
TEXT_BODY_PREVIEW = 1000
CURL_METADATA_MARKER = "__VPNHUB_CURL_METADATA__"


BinaryRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[bytes]]


def run_binary(arguments: Sequence[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        return subprocess.CompletedProcess(
            list(arguments), 124, error.stdout or b"", error.stderr or b"Diagnostic timed out"
        )
    except OSError as error:
        return subprocess.CompletedProcess(list(arguments), 127, b"", str(error).encode())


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
        raise VpnHubError("diagnostic target must contain between 1 and 253 characters")
    if not re.fullmatch(r"[A-Za-z0-9_.:%-]+", candidate):
        raise VpnHubError("diagnostic target contains unsupported characters")
    return candidate


def _url(value: str) -> str:
    candidate = value.strip()
    if len(candidate) > 2048 or any(ord(character) < 32 for character in candidate):
        raise VpnHubError("diagnostic URL is invalid")
    try:
        parsed = urlparse(candidate)
    except ValueError as error:
        raise VpnHubError("diagnostic URL is invalid") from error
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise VpnHubError("diagnostic URL must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise VpnHubError("credentials are not accepted in a diagnostic URL")
    return candidate


def _is_text(content_type: str | None, body: bytes) -> bool:
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    if media_type.startswith("text/") or any(
        token in media_type for token in ("json", "xml", "javascript", "svg", "x-www-form-urlencoded")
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
        process_factory=subprocess.Popen,
    ) -> None:
        self.containers = containers
        self.binary_runner = binary_runner
        self.process_factory = process_factory

    def _command(self, settings: Settings, client: Client, command: Sequence[str], *, stdin: bool = False) -> list[str]:
        runtime = self.containers.runtime_resolver(settings.container_runtime)
        if not self.containers.is_running(settings, client):
            raise VpnHubError("diagnostics are available only while the container is running")
        identity = self.containers.identify(settings, client, runtime)
        if not identity.ours:
            raise VpnHubError(identity.reason or "the container identity could not be verified")
        return runtime.exec_command(
            f"vpnhub-{client.name}", command, False, attach_stdin=stdin
        )

    def run(
        self,
        settings: Settings,
        client: Client,
        tool: str,
        target: str,
        *,
        show_headers: bool = False,
    ) -> DiagnosticResult:
        if tool == "ping":
            return self._run_text(settings, client, tool, ["ping", "-c", "4", "-W", "3", _target(target)])
        if tool == "traceroute":
            return self._run_text(settings, client, tool, ["traceroute", "-n", "-m", "20", "-w", "2", _target(target)], timeout=50)
        if tool == "curl":
            return self._run_curl(settings, client, _url(target), show_headers)
        raise VpnHubError(f"unsupported diagnostic tool: {tool}")

    def _run_text(
        self, settings: Settings, client: Client, tool: str, command: Sequence[str], *, timeout: float = 20
    ) -> DiagnosticResult:
        result = self.binary_runner(self._command(settings, client, command), timeout)
        output = (result.stdout + result.stderr)[:MAX_DIAGNOSTIC_OUTPUT].decode("utf-8", "replace")
        return DiagnosticResult(tool, result.returncode, output)

    def _run_curl(
        self, settings: Settings, client: Client, url: str, show_headers: bool
    ) -> DiagnosticResult:
        write_out = f"%{{stderr}}\n{CURL_METADATA_MARKER}%{{http_code}}\t%{{content_type}}"
        command = [
            "curl", "--verbose", "--location", "--max-time", "30",
            "--max-filesize", str(MAX_CURL_BODY), "--output", "-",
            "--write-out", write_out, url,
        ]
        result = self.binary_runner(self._command(settings, client, command), 35)
        stderr = result.stderr.decode("utf-8", "replace")
        metadata = ""
        marker = stderr.rfind(CURL_METADATA_MARKER)
        if marker >= 0:
            metadata = stderr[marker + len(CURL_METADATA_MARKER):].strip()
            stderr = stderr[:marker].rstrip()
        if not show_headers:
            stderr = "\n".join(
                line for line in stderr.splitlines() if not line.startswith("< ")
            )
        status_code = None
        content_type = None
        if metadata:
            raw_status, _, raw_type = metadata.partition("\t")
            status_code = int(raw_status) if raw_status.isdigit() else None
            content_type = raw_type or None
        body = result.stdout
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
                body_truncated=len(decoded) > TEXT_BODY_PREVIEW,
            )
        filename = PurePosixPath(urlparse(url).path).name or "response.bin"
        return DiagnosticResult(
            **common,
            download_name=filename,
            download_base64=base64.b64encode(body).decode("ascii"),
        )

    def open_shell(self, settings: Settings, client: Client):
        command = self._command(settings, client, ["/bin/sh", "-i"], stdin=True)
        return self.process_factory(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
