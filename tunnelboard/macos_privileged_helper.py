#!/usr/bin/env python3
"""Restricted standalone helper for the TunnelBoard sing-box process on macOS.

launchd runs this file under the trusted system interpreter, not the project
virtualenv, so it must stay compatible with the oldest ``/usr/bin/python3`` macOS
ships (3.9). Notably ``socket.timeout`` only became an alias of ``TimeoutError``
in 3.10, so socket timeouts must be caught as ``socket.timeout``.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import plistlib
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any


HELPER_VERSION = "1"
HELPER_LABEL = "com.tunnelboard.helper"
INSTALL_ROOT = Path("/Library/Application Support/TunnelBoard")
HELPER_PATH = Path("/Library/PrivilegedHelperTools/com.tunnelboard.helper.py")
PLIST_PATH = Path("/Library/LaunchDaemons/com.tunnelboard.helper.plist")
BINARY_PATH = INSTALL_ROOT / "bin/sing-box"
CONFIG_PATH = INSTALL_ROOT / "config/config.json"
STATE_PATH = INSTALL_ROOT / "state.json"
RUNTIME_DIRECTORY = INSTALL_ROOT / "runtime"
LOG_DIRECTORY = Path("/Library/Logs/TunnelBoard")
# sing-box logs every level to stderr and leaves stdout empty, so both streams go
# to one file. Splitting them only ever produced an empty log and a full one.
SERVICE_LOG_PATH = LOG_DIRECTORY / "sing-box.log"
HELPER_STDOUT_PATH = LOG_DIRECTORY / "helper.log"
HELPER_STDERR_PATH = LOG_DIRECTORY / "helper.error.log"
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAX_LOG_LINES = 2000
MAX_LOG_CHARACTERS = 512 * 1024
RESTART_DELAY_SECONDS = 10.0
ACCEPT_TIMEOUT_SECONDS = 1.0
CONNECTION_TIMEOUT_SECONDS = 10.0
# Stopping sing-box can take several seconds, so launchd must wait rather than
# SIGKILL the helper and leave an orphaned process holding the TUN.
EXIT_TIMEOUT_SECONDS = 30
LAUNCHCTL_TIMEOUT_SECONDS = 30.0
LAUNCHCTL_POLL_SECONDS = 0.25
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
RESOLVER_DIRECTORY = Path("/etc/resolver")
RESOLVER_MARKER = "# Managed by TunnelBoard"
RESOLVER_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
DNS_FLUSH_COMMANDS = (
    ("/usr/bin/dscacheutil", "-flushcache"),
    ("/usr/bin/killall", "-HUP", "mDNSResponder"),
)


class HelperError(Exception):
    """A safe error that can be returned to the unprivileged client."""


def helper_socket_path(uid: int) -> Path:
    return Path(f"/var/run/tunnelboard-helper-{uid}.sock")


def peer_effective_uid(connection: socket.socket) -> int:
    try:
        credentials = connection.getsockopt(0, socket.LOCAL_PEERCRED, 128)
        version, uid = struct.unpack_from("=II", credentials)
    except (AttributeError, OSError, struct.error) as error:
        raise HelperError("peer credential verification is unavailable") from error
    if version != 0:
        raise HelperError("peer credential format is unsupported")
    return uid


def _require_object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise HelperError(f"{field} must be an object")
    return value


def _require_keys(document: dict[str, Any], allowed: set[str], field: str) -> None:
    unexpected = sorted(set(document) - allowed)
    if unexpected:
        raise HelperError(f"{field} contains unsupported fields: {', '.join(unexpected)}")


def _is_loopback_host(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if value.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def resolver_domain(value: Any) -> str:
    """Normalise a routed domain into a safe ``/etc/resolver`` file name."""
    if not isinstance(value, str):
        raise HelperError("routed domains must be strings")
    domain = value.strip().strip(".").lower()
    labels = domain.split(".")
    if not domain or len(domain) > 253 or not all(
        RESOLVER_LABEL_RE.fullmatch(label) for label in labels
    ):
        raise HelperError(f"unusable routed domain: {value!r}")
    return domain


def remove_managed_resolver_file(domain: str) -> None:
    """Delete a resolver file only if TunnelBoard wrote it.

    Other tools (Docker, minikube) keep files in the same directory, so the
    marker is what separates ours from theirs.
    """
    path = RESOLVER_DIRECTORY / domain
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return
        marker = os.read(descriptor, len(RESOLVER_MARKER.encode("utf-8")))
    finally:
        os.close(descriptor)
    if marker.decode("utf-8", "replace") != RESOLVER_MARKER:
        return
    path.unlink(missing_ok=True)


def stored_resolver_domains() -> tuple[str, ...]:
    """Managed domains recorded on disk, readable without a running daemon."""
    try:
        document = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    if not isinstance(document, dict):
        return ()
    domains: set[str] = set()
    for value in document.get("resolver_domains") or ():
        try:
            domains.add(resolver_domain(value))
        except HelperError:
            continue
    return tuple(sorted(domains))


def _rule_domain_values(rule: dict[str, Any], key: str, field: str) -> list[str]:
    value = rule.get(key)
    if value is None:
        return []
    values = value if isinstance(value, list) else [value]
    if not all(isinstance(item, str) for item in values):
        raise HelperError(f"{field}.{key} must contain domain strings")
    return values


def routed_resolver_domains(config: dict[str, Any]) -> tuple[str, ...]:
    """Names that only the tunnel can resolve, so macOS must be pointed at it.

    Only DNS rules carry these: the generator emits one for local aliases and for
    client domains backed by an internal DNS server. Domains resolved publicly
    need no resolver file because the LAN resolver returns the same answer.
    """
    domains: set[str] = set()
    for index, value in enumerate(config["dns"]["rules"]):
        rule = _require_object(value, f"dns.rules[{index}]")
        for key in ("domain", "domain_suffix"):
            for entry in _rule_domain_values(rule, key, f"dns.rules[{index}]"):
                domains.add(resolver_domain(entry))
    return tuple(sorted(domains))


def tun_resolver_address(config: dict[str, Any]) -> str:
    addresses = [
        ipaddress.ip_interface(value).ip for value in config["inbounds"][0]["address"]
    ]
    for address in addresses:
        if address.version == 4:
            return str(address)
    return str(addresses[0])


def validate_config_document(document: Any) -> dict[str, Any]:
    config = _require_object(document, "configuration")
    _require_keys(
        config,
        {"log", "dns", "inbounds", "outbounds", "route", "experimental"},
        "configuration",
    )

    log = _require_object(config.get("log"), "log")
    _require_keys(log, {"level", "timestamp"}, "log")

    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list) or len(inbounds) != 1:
        raise HelperError("configuration must contain exactly one TUN inbound")
    inbound = _require_object(inbounds[0], "inbounds[0]")
    _require_keys(
        inbound,
        {"type", "tag", "address", "mtu", "auto_route", "strict_route", "stack"},
        "inbounds[0]",
    )
    if inbound.get("type") != "tun" or inbound.get("auto_route") is not True:
        raise HelperError("the privileged inbound must be an auto-routed TUN")
    addresses = inbound.get("address")
    if not isinstance(addresses, list) or not addresses:
        raise HelperError("the TUN inbound requires at least one address")
    try:
        for address in addresses:
            ipaddress.ip_interface(address)
    except (TypeError, ValueError) as error:
        raise HelperError("the TUN inbound contains an invalid address") from error

    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise HelperError("configuration requires restricted outbounds")
    outbound_tags: set[str] = set()
    socks_tags: set[str] = set()
    for index, value in enumerate(outbounds):
        outbound = _require_object(value, f"outbounds[{index}]")
        outbound_type = outbound.get("type")
        if outbound_type == "direct":
            _require_keys(outbound, {"type", "tag"}, f"outbounds[{index}]")
        elif outbound_type == "socks":
            _require_keys(
                outbound,
                {"type", "tag", "server", "server_port", "version", "network"},
                f"outbounds[{index}]",
            )
            if not _is_loopback_host(outbound.get("server")):
                raise HelperError("privileged SOCKS outbounds must use loopback")
            port = outbound.get("server_port")
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise HelperError("privileged SOCKS outbound port is invalid")
            if outbound.get("version") != "5" or outbound.get("network") != "tcp":
                raise HelperError("only TCP SOCKS5 outbounds are supported")
        else:
            raise HelperError(f"unsupported privileged outbound type: {outbound_type}")
        tag = outbound.get("tag")
        if not isinstance(tag, str) or not tag or tag in outbound_tags:
            raise HelperError("outbound tags must be unique non-empty strings")
        outbound_tags.add(tag)
        if outbound_type == "socks":
            socks_tags.add(tag)
    if "direct" not in outbound_tags:
        raise HelperError("the direct outbound is required")

    dns = _require_object(config.get("dns"), "dns")
    _require_keys(dns, {"servers", "rules", "final", "strategy"}, "dns")
    servers = dns.get("servers")
    if not isinstance(servers, list) or not servers:
        raise HelperError("DNS servers are required")
    dns_tags: set[str] = set()
    for index, value in enumerate(servers):
        server = _require_object(value, f"dns.servers[{index}]")
        server_type = server.get("type")
        if server_type == "https":
            _require_keys(
                server,
                {"type", "tag", "server", "server_port", "path"},
                f"dns.servers[{index}]",
            )
        elif server_type == "hosts":
            _require_keys(
                server,
                {"type", "tag", "predefined"},
                f"dns.servers[{index}]",
            )
            if not isinstance(server.get("predefined"), dict):
                raise HelperError("the local alias DNS server is invalid")
        elif server_type == "tcp":
            _require_keys(
                server,
                {"type", "tag", "server", "server_port", "detour"},
                f"dns.servers[{index}]",
            )
            if server.get("detour") not in socks_tags:
                raise HelperError("internal DNS must detour through a VPN SOCKS outbound")
        elif server_type == "fakeip":
            _require_keys(
                server,
                {"type", "tag", "inet4_range", "inet6_range"},
                f"dns.servers[{index}]",
            )
            if (
                server.get("inet4_range") != "198.18.0.0/15"
                or server.get("inet6_range") != "fc00::/18"
            ):
                raise HelperError("the FakeIP DNS ranges are invalid")
        else:
            raise HelperError(f"unsupported privileged DNS server type: {server_type}")
        tag = server.get("tag")
        if not isinstance(tag, str) or not tag or tag in dns_tags:
            raise HelperError("DNS server tags must be unique non-empty strings")
        dns_tags.add(tag)
    if dns.get("final") not in dns_tags:
        raise HelperError("the final DNS server is not defined")
    dns_rules = dns.get("rules")
    if not isinstance(dns_rules, list):
        raise HelperError("DNS rules must be a list")
    for index, value in enumerate(dns_rules):
        rule = _require_object(value, f"dns.rules[{index}]")
        for key in ("domain", "domain_suffix"):
            for entry in _rule_domain_values(rule, key, f"dns.rules[{index}]"):
                resolver_domain(entry)

    route = _require_object(config.get("route"), "route")
    _require_keys(
        route,
        {"rules", "final", "default_domain_resolver", "auto_detect_interface"},
        "route",
    )
    if route.get("final") not in outbound_tags:
        raise HelperError("the final route outbound is not defined")
    if route.get("default_domain_resolver") not in dns_tags:
        raise HelperError("the default domain resolver is not defined")
    if route.get("auto_detect_interface") is not True:
        raise HelperError("automatic host interface detection is required")
    rules = route.get("rules")
    if not isinstance(rules, list):
        raise HelperError("route rules must be a list")
    routed_networks: dict[str, list[Any]] = {}
    address_overrides: list[tuple[str, Any]] = []
    for index, value in enumerate(rules):
        rule = _require_object(value, f"route.rules[{index}]")
        _require_keys(
            rule,
            {
                "action",
                "domain",
                "domain_suffix",
                "ip_cidr",
                "ip_is_private",
                "method",
                "network",
                "outbound",
                "override_address",
                "port",
                "protocol",
            },
            f"route.rules[{index}]",
        )
        action = rule.get("action")
        if action not in {"sniff", "hijack-dns", "route", "reject"}:
            raise HelperError(f"unsupported route action: {action}")
        outbound = rule.get("outbound")
        if outbound is not None and outbound not in outbound_tags:
            raise HelperError("route rule references an unknown outbound")
        cidr_value = rule.get("ip_cidr")
        if cidr_value is not None:
            cidr_values = cidr_value if isinstance(cidr_value, list) else [cidr_value]
            try:
                parsed_networks = [ipaddress.ip_network(item) for item in cidr_values]
            except (TypeError, ValueError) as error:
                raise HelperError("route rule contains an invalid IP network") from error
            if outbound in socks_tags:
                routed_networks.setdefault(outbound, []).extend(parsed_networks)
        override = rule.get("override_address")
        if override is not None:
            if action != "route" or outbound not in socks_tags:
                raise HelperError(
                    "address overrides require a routed loopback SOCKS outbound"
                )
            domains = _rule_domain_values(rule, "domain", f"route.rules[{index}]")
            if len(domains) != 1 or rule.get("domain_suffix") is not None:
                raise HelperError("address overrides require one exact domain")
            try:
                address_overrides.append((outbound, ipaddress.ip_address(override)))
            except (TypeError, ValueError) as error:
                raise HelperError("route address override must be a literal IP") from error
    for outbound, address in address_overrides:
        if not any(address in network for network in routed_networks.get(outbound, ())):
            raise HelperError(
                "route address override is not owned by its SOCKS outbound"
            )

    experimental = _require_object(config.get("experimental"), "experimental")
    _require_keys(experimental, {"cache_file", "clash_api"}, "experimental")
    cache_file = _require_object(
        experimental.get("cache_file"), "experimental.cache_file"
    )
    _require_keys(
        cache_file,
        {"enabled", "path", "store_fakeip"},
        "experimental.cache_file",
    )
    if (
        cache_file.get("enabled") is not True
        or cache_file.get("path") != "cache.db"
        or cache_file.get("store_fakeip") is not True
    ):
        raise HelperError("the persistent FakeIP cache is invalid")
    clash_api = _require_object(experimental.get("clash_api"), "experimental.clash_api")
    _require_keys(clash_api, {"external_controller"}, "experimental.clash_api")
    controller = clash_api.get("external_controller")
    if not isinstance(controller, str) or ":" not in controller:
        raise HelperError("the local API controller is invalid")
    controller_host, controller_port = controller.rsplit(":", 1)
    if not _is_loopback_host(controller_host):
        raise HelperError("the privileged local API must bind to loopback")
    try:
        parsed_port = int(controller_port)
    except ValueError as error:
        raise HelperError("the local API controller port is invalid") from error
    if not 1 <= parsed_port <= 65535:
        raise HelperError("the local API controller port is invalid")
    return config


def _atomic_write(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _checked(arguments: list[str], action: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        arguments,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "unknown error").strip()
        raise HelperError(f"{action} failed: {detail}")
    return result


def _require_trusted_root_executable(path: Path, label: str) -> None:
    try:
        resolved = path.resolve(strict=True)
        stat_result = resolved.stat()
    except OSError as error:
        raise HelperError(f"{label} is unavailable: {error}") from error
    if not resolved.is_file() or stat_result.st_uid != 0 or stat_result.st_mode & 0o022:
        raise HelperError(f"{label} must be root-owned and not writable by other users")
    parent = resolved.parent
    while parent != parent.parent:
        parent_stat = parent.stat()
        if parent_stat.st_uid != 0 or parent_stat.st_mode & 0o022:
            raise HelperError(
                f"{label} parent directories must be root-owned and not writable by other users"
            )
        parent = parent.parent


def _read_untrusted_regular_file(path: Path, label: str, max_bytes: int) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise HelperError(f"could not open {label}: {error}") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise HelperError(f"{label} must be a regular non-symlink file")
        if metadata.st_size > max_bytes:
            raise HelperError(f"{label} exceeds the installation size limit")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        if len(content) > max_bytes:
            raise HelperError(f"{label} exceeds the installation size limit")
        return content
    finally:
        os.close(descriptor)


def install_helper(options: argparse.Namespace) -> None:
    if os.geteuid() != 0:
        raise HelperError("privileged helper installation must run as root")
    source_helper = Path(options.source_helper)
    source_binary = Path(options.source_binary)
    python_path = Path(options.python).resolve()
    _require_trusted_root_executable(python_path, "Python interpreter")
    helper_content = _read_untrusted_regular_file(
        source_helper, "helper source", 1024 * 1024
    )
    binary_content = _read_untrusted_regular_file(
        source_binary, "sing-box binary", 256 * 1024 * 1024
    )

    for directory, mode in (
        (INSTALL_ROOT, 0o755),
        (BINARY_PATH.parent, 0o755),
        (CONFIG_PATH.parent, 0o700),
        (RUNTIME_DIRECTORY, 0o700),
        (HELPER_PATH.parent, 0o755),
        (LOG_DIRECTORY, 0o750),
    ):
        if directory.is_symlink():
            raise HelperError(f"refusing to use symlinked privileged directory: {directory}")
        directory.mkdir(parents=True, exist_ok=True)
        if not directory.is_dir():
            raise HelperError(f"privileged path is not a directory: {directory}")
        directory.chmod(mode)
    binary_candidate = BINARY_PATH.with_name(".sing-box.installing")
    try:
        _atomic_write(binary_candidate, binary_content, 0o755)
        version = _checked(
            [str(binary_candidate), "version"], "checking copied sing-box version"
        )
        if not re.search(
            rf"\bversion\s+{re.escape(options.version)}\b", version.stdout, re.I
        ):
            raise HelperError(f"sing-box {options.version} is required")
        _atomic_write(HELPER_PATH, helper_content, 0o700)
        os.replace(binary_candidate, BINARY_PATH)
    finally:
        binary_candidate.unlink(missing_ok=True)

    plist = {
        "Label": HELPER_LABEL,
        "ProgramArguments": [
            str(python_path),
            "-I",
            str(HELPER_PATH),
            "serve",
            "--uid",
            str(options.uid),
        ],
        "EnvironmentVariables": {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "PYTHONNOUSERSITE": "1",
            "PYTHONSAFEPATH": "1",
        },
        "RunAtLoad": True,
        "KeepAlive": True,
        "ProcessType": "Background",
        "ThrottleInterval": 10,
        "ExitTimeOut": EXIT_TIMEOUT_SECONDS,
        "StandardOutPath": str(HELPER_STDOUT_PATH),
        "StandardErrorPath": str(HELPER_STDERR_PATH),
    }
    _atomic_write(PLIST_PATH, plistlib.dumps(plist, sort_keys=False), 0o644)
    target = f"system/{HELPER_LABEL}"
    if _launchd_job_loaded(target):
        _checked(["launchctl", "bootout", target], "unloading the previous helper")
        _wait_until_unloaded(target)
    socket_path = helper_socket_path(options.uid)
    if socket_path.exists() or socket_path.is_symlink():
        socket_path.unlink()
    _bootstrap_helper()


def _launchd_job_loaded(target: str) -> bool:
    return subprocess.run(
        ["launchctl", "print", target],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0


def _wait_until_unloaded(target: str) -> None:
    """Wait for launchd to drop the label, not just for bootout to return.

    ``bootout`` reports success while the job is still winding down. Bootstrapping
    into that window fails with ``Bootstrap failed: 5: Input/output error``.
    """
    deadline = time.monotonic() + LAUNCHCTL_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if not _launchd_job_loaded(target):
            return
        time.sleep(LAUNCHCTL_POLL_SECONDS)
    raise HelperError("the previous privileged helper did not unload in time")


def _bootstrap_helper() -> None:
    deadline = time.monotonic() + LAUNCHCTL_TIMEOUT_SECONDS
    while True:
        result = subprocess.run(
            ["launchctl", "bootstrap", "system", str(PLIST_PATH)],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if result.returncode == 0:
            return
        if time.monotonic() >= deadline:
            detail = (result.stderr or result.stdout or "unknown error").strip()
            raise HelperError(f"registering the privileged helper failed: {detail}")
        time.sleep(LAUNCHCTL_POLL_SECONDS)


def _remove_privileged_tree(path: Path) -> None:
    if path.is_symlink():
        path.unlink(missing_ok=True)
        return
    shutil.rmtree(path, ignore_errors=True)


def uninstall_helper(options: argparse.Namespace) -> None:
    if os.geteuid() != 0:
        raise HelperError("privileged helper removal must run as root")
    # Sweep the resolver files first: the record of which ones are ours lives
    # inside the install root that this function is about to delete.
    for domain in stored_resolver_domains():
        remove_managed_resolver_file(domain)
    target = f"system/{HELPER_LABEL}"
    if _launchd_job_loaded(target):
        _checked(["launchctl", "bootout", target], "unloading the privileged helper")
        _wait_until_unloaded(target)
    socket_path = helper_socket_path(options.uid)
    if socket_path.exists() or socket_path.is_symlink():
        socket_path.unlink()
    PLIST_PATH.unlink(missing_ok=True)
    HELPER_PATH.unlink(missing_ok=True)
    _remove_privileged_tree(INSTALL_ROOT)
    _remove_privileged_tree(LOG_DIRECTORY)
    for command in DNS_FLUSH_COMMANDS:
        subprocess.run(
            list(command),
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def _read_exact(connection: socket.socket, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise HelperError("helper connection closed before the message completed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def receive_message(connection: socket.socket) -> dict[str, Any]:
    size = struct.unpack("!I", _read_exact(connection, 4))[0]
    if not 1 <= size <= MAX_MESSAGE_BYTES:
        raise HelperError("helper request size is invalid")
    try:
        document = json.loads(_read_exact(connection, size))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HelperError("helper request is not valid JSON") from error
    return _require_object(document, "request")


def send_message(connection: socket.socket, document: dict[str, Any]) -> None:
    payload = json.dumps(document, separators=(",", ":")).encode("utf-8")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def _read_log(path: Path, tail: int) -> str:
    try:
        with path.open(encoding="utf-8", errors="replace") as stream:
            lines = deque(stream, maxlen=tail)
    except FileNotFoundError:
        return ""
    output = "\n".join(
        ANSI_ESCAPE_RE.sub("", line.rstrip("\r\n")) for line in lines
    )
    return output[-MAX_LOG_CHARACTERS:]


class HelperServer:
    def __init__(self, uid: int) -> None:
        self.uid = uid
        self.socket_path = helper_socket_path(uid)
        self.process: subprocess.Popen[bytes] | None = None
        self.enabled, self.resolver_domains = self._read_state()
        self.last_exit_code: int | None = None
        self.restart_at: float | None = None
        self.stopping = False

    def _read_state(self) -> tuple[bool, tuple[str, ...]]:
        try:
            document = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            enabled = isinstance(document, dict) and document.get("enabled") is True
        except (OSError, ValueError):
            enabled = False
        return enabled, stored_resolver_domains()

    def _write_state(self) -> None:
        _atomic_write(
            STATE_PATH,
            (
                json.dumps(
                    {
                        "enabled": self.enabled,
                        "resolver_domains": list(self.resolver_domains),
                    }
                )
                + "\n"
            ).encode("utf-8"),
            0o600,
        )

    def _write_resolver_file(self, domain: str, nameserver: str) -> None:
        _atomic_write(
            RESOLVER_DIRECTORY / domain,
            f"{RESOLVER_MARKER}\nnameserver {nameserver}\n".encode("utf-8"),
            0o644,
        )

    def _reconcile_resolvers(self, domains: tuple[str, ...], nameserver: str) -> None:
        if domains:
            RESOLVER_DIRECTORY.mkdir(parents=True, exist_ok=True)
            RESOLVER_DIRECTORY.chmod(0o755)
        for stale in set(self.resolver_domains) - set(domains):
            remove_managed_resolver_file(stale)
        for domain in domains:
            self._write_resolver_file(domain, nameserver)
        self.resolver_domains = domains
        self._write_state()
        # A sing-box reload rebuilds its in-memory FakeIP map even when the
        # routed domain set is unchanged. Flush macOS caches after every
        # reconciliation so applications cannot retain an address that now
        # belongs to another hostname. The persistent sing-box cache normally
        # preserves the map, while this remains the safe fallback if it cannot.
        self._flush_dns_cache()

    def _clear_resolvers(self) -> None:
        if not self.resolver_domains:
            return
        for domain in self.resolver_domains:
            remove_managed_resolver_file(domain)
        self.resolver_domains = ()
        self._write_state()
        self._flush_dns_cache()

    @staticmethod
    def _flush_dns_cache() -> None:
        for command in DNS_FLUSH_COMMANDS:
            subprocess.run(
                list(command),
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def _clear_logs(self) -> None:
        _atomic_write(SERVICE_LOG_PATH, b"", 0o640)

    def _start(self) -> None:
        if self.process is not None and self.process.poll() is None:
            return
        log = SERVICE_LOG_PATH.open("ab", buffering=0)
        try:
            self.process = subprocess.Popen(
                [
                    str(BINARY_PATH),
                    "run",
                    "--config",
                    str(CONFIG_PATH),
                    "--directory",
                    str(RUNTIME_DIRECTORY),
                ],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
        finally:
            log.close()
        self.last_exit_code = None
        self.restart_at = None

    def _stop(self) -> None:
        process = self.process
        self.process = None
        self.restart_at = None
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)

    def _reload_or_start(self) -> None:
        """Activate the installed configuration with the smallest network gap."""
        process = self.process
        if process is not None and process.poll() is None:
            try:
                process.send_signal(signal.SIGHUP)
                return
            except OSError:
                # The process may have exited between poll() and send_signal().
                # Fall back to the normal supervised startup path.
                pass
        self._stop()
        self._start()

    def _observe(self) -> None:
        if self.process is not None:
            return_code = self.process.poll()
            if return_code is not None:
                self.last_exit_code = return_code
                self.process = None
                if self.enabled:
                    self.restart_at = time.monotonic() + RESTART_DELAY_SECONDS
        if (
            self.enabled
            and self.process is None
            and self.restart_at is not None
            and time.monotonic() >= self.restart_at
        ):
            self._start()

    def _status(self) -> dict[str, Any]:
        self._observe()
        running = self.process is not None and self.process.poll() is None
        return {
            "helper_version": HELPER_VERSION,
            "running": running,
            "enabled": self.enabled,
            "resolver_domains": list(self.resolver_domains),
            "pid": self.process.pid if running and self.process else None,
            "last_exit_code": self.last_exit_code,
            "config_sha256": (
                hashlib.sha256(CONFIG_PATH.read_bytes()).hexdigest()
                if CONFIG_PATH.is_file()
                else None
            ),
        }

    def _apply(self, request: dict[str, Any]) -> dict[str, Any]:
        raw_config = request.get("config")
        if not isinstance(raw_config, str):
            raise HelperError("apply requires a JSON configuration string")
        encoded = raw_config.encode("utf-8")
        if len(encoded) > MAX_MESSAGE_BYTES // 2:
            raise HelperError("sing-box configuration is too large")
        try:
            document = json.loads(raw_config)
        except json.JSONDecodeError as error:
            raise HelperError("sing-box configuration is not valid JSON") from error
        config = validate_config_document(document)
        previous = CONFIG_PATH.read_bytes() if CONFIG_PATH.is_file() else None
        previous_enabled = self.enabled
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".config.", suffix=".json", dir=CONFIG_PATH.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(0o600)
            _checked(
                [str(BINARY_PATH), "check", "-c", str(temporary)],
                "validating the protected sing-box configuration",
            )
            self._clear_logs()
            os.replace(temporary, CONFIG_PATH)
            self.enabled = True
            self._write_state()
            self._reload_or_start()
            time.sleep(0.35)
            if self.process is None or self.process.poll() is not None:
                self._observe()
                latest = _read_log(SERVICE_LOG_PATH, 20).splitlines()
                detail = latest[-1] if latest else "sing-box exited during startup"
                self._stop()
                if previous is None:
                    CONFIG_PATH.unlink(missing_ok=True)
                else:
                    _atomic_write(CONFIG_PATH, previous, 0o600)
                self.enabled = previous_enabled
                self._write_state()
                if previous is not None and previous_enabled:
                    self._start()
                raise HelperError(f"protected sing-box startup failed: {detail}")
        finally:
            temporary.unlink(missing_ok=True)
        # Only once sing-box is confirmed up, so the failure path above never has
        # to undo resolver files.
        self._reconcile_resolvers(
            routed_resolver_domains(config), tun_resolver_address(config)
        )
        return self._status()

    def _logs(self, request: dict[str, Any]) -> dict[str, Any]:
        tail = request.get("tail", 500)
        if not isinstance(tail, int) or isinstance(tail, bool) or not 1 <= tail <= MAX_LOG_LINES:
            raise HelperError(f"log tail must be between 1 and {MAX_LOG_LINES}")
        output = _read_log(SERVICE_LOG_PATH, tail)
        # Most lines are healthy INFO ones, so the newest line is a bad proxy for
        # a failure. Reporting it mislabels a working service as broken.
        last_error = next(
            (
                line
                for line in reversed(
                    [line.strip() for line in output.splitlines() if line.strip()]
                )
                if "FATAL" in line.upper() or "ERROR" in line.upper()
            ),
            None,
        )
        return {"tail": tail, "output": output, "last_error": last_error}

    def _dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        action = request.get("action")
        if action == "ping":
            return {"helper_version": HELPER_VERSION}
        if action == "status":
            return self._status()
        if action == "apply":
            return self._apply(request)
        if action == "stop":
            self.enabled = False
            self._write_state()
            self._stop()
            self._clear_resolvers()
            return self._status()
        if action == "logs":
            return self._logs(request)
        raise HelperError("unsupported helper action")

    def _serve_connection(self, connection: socket.socket) -> None:
        response: dict[str, Any]
        try:
            peer_uid = peer_effective_uid(connection)
            if peer_uid not in {0, self.uid}:
                raise HelperError("helper client is not authorized")
            response = {"ok": True, "result": self._dispatch(receive_message(connection))}
        except HelperError as error:
            response = {"ok": False, "error": str(error)}
        except Exception as error:
            response = {"ok": False, "error": f"internal helper error: {error}"}
        try:
            send_message(connection, response)
        except OSError:
            pass

    def _reconcile_resolvers_from_config(self) -> None:
        """Best effort: a bad stored config must never take the daemon down."""
        try:
            config = validate_config_document(
                json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            )
            self._reconcile_resolvers(
                routed_resolver_domains(config), tun_resolver_address(config)
            )
        except (OSError, ValueError, HelperError):
            return

    def stop_server(self, *_args: object) -> None:
        self.stopping = True

    def serve(self) -> None:
        if os.geteuid() != 0:
            raise HelperError("the privileged helper daemon must run as root")
        if self.socket_path.exists() or self.socket_path.is_symlink():
            self.socket_path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(self.socket_path))
            os.chown(self.socket_path, self.uid, -1)
            self.socket_path.chmod(0o600)
            server.listen(8)
            server.settimeout(ACCEPT_TIMEOUT_SECONDS)
            signal.signal(signal.SIGTERM, self.stop_server)
            signal.signal(signal.SIGINT, self.stop_server)
            if self.enabled and CONFIG_PATH.is_file():
                self._start()
                self._reconcile_resolvers_from_config()
            while not self.stopping:
                self._observe()
                try:
                    connection, _address = server.accept()
                except socket.timeout:
                    continue
                with connection:
                    connection.settimeout(CONNECTION_TIMEOUT_SECONDS)
                    self._serve_connection(connection)
        finally:
            self._stop()
            server.close()
            self.socket_path.unlink(missing_ok=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install")
    install.add_argument("--source-helper", required=True)
    install.add_argument("--source-binary", required=True)
    install.add_argument("--python", required=True)
    install.add_argument("--version", required=True)
    install.add_argument("--uid", type=int, required=True)
    uninstall = commands.add_parser("uninstall")
    uninstall.add_argument("--uid", type=int, required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--uid", type=int, required=True)
    return parser


def main(arguments: list[str] | None = None) -> int:
    try:
        options = build_parser().parse_args(arguments)
        if options.command == "install":
            install_helper(options)
        elif options.command == "uninstall":
            uninstall_helper(options)
        elif options.command == "serve":
            HelperServer(options.uid).serve()
        return 0
    except HelperError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
