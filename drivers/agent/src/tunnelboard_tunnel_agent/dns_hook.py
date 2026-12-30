# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Apply DNS servers pushed by a tunnel inside its isolated container."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import shlex
import socket
import struct
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from tunnelboard_tunnel_contract import MAX_OFFERED_DOMAINS, normalize_offered_domain


RESOLV_CONF = Path("/etc/resolv.conf")
BACKUP = Path("/run/tunnelboard/resolv.conf.original")
# The DNS suffixes the gateway announced, one per line. They are reported to the host
# and never written to the resolver as a search list, which would change lookups.
DOMAINS = Path("/run/tunnelboard/tunnel-domains")
MAX_DOMAINS_BYTES = 64 * 1024
PROC_ROUTE = Path("/proc/net/route")
# Docker's embedded resolver. Podman has none: its DNS server listens on the
# gateway address of the container network instead.
EMBEDDED_RESOLVER = "127.0.0.11"
RESOLVER_PROBE_TIMEOUT = 1.0
RTF_GATEWAY = 0x2
# Exactly what the host generates for this file (`DEFAULT_CONTAINER_RESOLV_CONF` in
# the host application): Docker's embedded resolver. The host cannot know the
# network's gateway before Compose creates it, so the agent replaces the address
# with the one `runtime_resolver` finds. The file is a writable
# bind mount that outlives the container, while the backup above lives on tmpfs and
# does not, so after an unclean stop this is the only known-good content.
DEFAULT_RESOLV_CONF = (
    "# Managed by TunnelBoard for this driver container.\n"
    "nameserver 127.0.0.11\n"
    "options ndots:0\n"
)


def _embedded_resolver_refuses() -> bool:
    """Whether nothing listens on Docker's embedded resolver address."""
    try:
        with socket.create_connection(
            (EMBEDDED_RESOLVER, 53), RESOLVER_PROBE_TIMEOUT
        ):
            return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def _default_gateway(proc_route: Path) -> str | None:
    """The IPv4 default gateway from the kernel's routing table, if there is one."""
    try:
        lines = proc_route.read_text(encoding="ascii").splitlines()[1:]
    except (OSError, UnicodeDecodeError):
        return None
    for line in lines:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            if not int(fields[3], 16) & RTF_GATEWAY:
                continue
            # The kernel prints the address as a native-endian integer.
            return socket.inet_ntoa(struct.pack("=I", int(fields[2], 16)))
        except (ValueError, struct.error):
            continue
    return None


def runtime_resolver(*, proc_route: Path = PROC_ROUTE) -> str:
    """The container runtime's own DNS server, as a literal address.

    The generated resolver file is mounted over the one the runtime wrote, so the
    address cannot be read from there. Only an explicit refusal rules Docker's
    embedded resolver out; anything less certain keeps it. Call this before the
    kill switch is installed and before a tunnel can replace the default route.
    """
    if not _embedded_resolver_refuses():
        return EMBEDDED_RESOLVER
    return _default_gateway(proc_route) or EMBEDDED_RESOLVER


def pushed_dns(environment: Mapping[str, str]) -> tuple[str, ...]:
    """Return unique, valid DNS addresses from OpenVPN foreign options."""
    servers: list[str] = []
    options = sorted(
        (
            (int(key.removeprefix("foreign_option_")), value)
            for key, value in environment.items()
            if key.removeprefix("foreign_option_").isdigit()
            and key.startswith("foreign_option_")
        ),
        key=lambda item: item[0],
    )
    for _index, value in options:
        try:
            parts = shlex.split(value)
        except ValueError:
            continue
        if len(parts) != 3 or [part.lower() for part in parts[:2]] != [
            "dhcp-option",
            "dns",
        ]:
            continue
        try:
            server = str(ipaddress.ip_address(parts[2]))
        except ValueError:
            continue
        if server not in servers:
            servers.append(server)
    return tuple(servers)


DOMAIN_OPTIONS = frozenset({"domain", "domain-search", "adapter_domain_suffix"})
# OpenVPN 2.6 and newer also describe pushed `dns` options in the environment.
DNS_DOMAIN_VARIABLE = re.compile(
    r"dns_(?:search_domain|server_\d+_resolve_domain)_\d+"
)


def _normalized_domains(values: Iterable[str]) -> tuple[str, ...]:
    found = {
        domain for value in values if (domain := normalize_offered_domain(value)) is not None
    }
    return tuple(sorted(found)[:MAX_OFFERED_DOMAINS])


def pushed_domains(environment: Mapping[str, str]) -> tuple[str, ...]:
    """Return the usable DNS suffixes a gateway pushed, in canonical order."""
    values: list[str] = []
    for key, value in environment.items():
        if DNS_DOMAIN_VARIABLE.fullmatch(key):
            values.append(value)
            continue
        if not key.removeprefix("foreign_option_").isdigit() or not key.startswith(
            "foreign_option_"
        ):
            continue
        try:
            parts = shlex.split(value)
        except ValueError:
            continue
        if (
            len(parts) >= 3
            and parts[0].lower() == "dhcp-option"
            and parts[1].lower() in DOMAIN_OPTIONS
        ):
            values.extend(parts[2:])
    return _normalized_domains(values)


def record_domains(domains: Sequence[str], *, path: Path = DOMAINS) -> None:
    """Keep the announced suffixes for the agent. Losing them never fails a tunnel."""
    with contextlib.suppress(OSError):
        if not domains:
            path.unlink(missing_ok=True)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{domain}\n" for domain in domains), encoding="utf-8")
        path.chmod(0o600)


def tunnel_domains(
    *, resolv_conf: Path = RESOLV_CONF, path: Path = DOMAINS
) -> tuple[str, ...]:
    """The suffixes of the running tunnel: the hook's, or a vendor's `search` line.

    openfortivpn has no hook. It writes the gateway's suffixes to the resolver file,
    where the generated content never has any.
    """
    values: list[str] = []
    for source, keyed in ((path, False), (resolv_conf, True)):
        try:
            with source.open("rb") as stream:
                text = stream.read(MAX_DOMAINS_BYTES).decode("utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            fields = line.split()
            if not keyed:
                values.extend(fields)
            elif fields and fields[0] in {"search", "domain"}:
                values.extend(fields[1:])
    return _normalized_domains(values)


def activate(
    servers: Sequence[str],
    *,
    resolv_conf: Path = RESOLV_CONF,
    backup: Path = BACKUP,
) -> bool:
    """Install tunnel DNS without replacing the container-managed mount."""
    if not servers:
        return False
    backup.parent.mkdir(parents=True, exist_ok=True)
    if not backup.exists():
        backup.write_bytes(resolv_conf.read_bytes())
        backup.chmod(0o600)
    content = "# Managed inside this TunnelBoard driver container.\n" + "".join(
        f"nameserver {server}\n" for server in servers
    )
    resolv_conf.write_text(content, encoding="utf-8")
    return True


def restore(*, resolv_conf: Path = RESOLV_CONF, backup: Path = BACKUP) -> bool:
    """Restore the runtime's resolver after the tunnel goes down, when still mounted.

    A container runtime may transiently remove its ``/etc/resolv.conf`` bind while
    OpenVPN is tearing an interface down. Resolver cleanup must not turn an
    otherwise recoverable reconnect into a fatal script error.
    """
    if not backup.exists():
        return False
    try:
        resolv_conf.write_bytes(backup.read_bytes())
    except OSError:
        # Keep the backup: it is the only copy of the runtime's resolver, and a
        # later restore or reset still needs to know it was replaced.
        return False
    with contextlib.suppress(OSError):
        backup.unlink()
    return True


def reset_resolver(
    *,
    server: str = EMBEDDED_RESOLVER,
    resolv_conf: Path = RESOLV_CONF,
    backup: Path = BACKUP,
    domains: Path = DOMAINS,
) -> bool:
    """Write the runtime's resolver, whatever an earlier tunnel left there.

    Called before a vendor client starts or is relaunched after it died. A client
    that was killed never ran its own restore, so the file can still name tunnel
    nameservers that are unreachable without the tunnel, and a gateway or identity
    provider resolved by name would then fail before the tunnel exists.
    """
    record_domains((), path=domains)
    try:
        resolv_conf.write_text(
            DEFAULT_RESOLV_CONF.replace(EMBEDDED_RESOLVER, server), encoding="utf-8"
        )
    except OSError:
        return False
    with contextlib.suppress(OSError):
        backup.unlink(missing_ok=True)
    return True


def main() -> int:
    if os.environ.get("script_type") == "up":
        activate(pushed_dns(os.environ))
        record_domains(pushed_domains(os.environ))
    elif os.environ.get("script_type") == "down":
        restore()
        record_domains(())
    return 0
