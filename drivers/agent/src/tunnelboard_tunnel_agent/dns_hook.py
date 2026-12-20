# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Apply DNS servers pushed by a tunnel inside its isolated container."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path


RESOLV_CONF = Path("/etc/resolv.conf")
BACKUP = Path("/run/tunnelboard/resolv.conf.original")
# Exactly what the host generates for this file (`DEFAULT_CONTAINER_RESOLV_CONF` in
# the host application): the runtime's embedded resolver. The file is a writable
# bind mount that outlives the container, while the backup above lives on tmpfs and
# does not, so after an unclean stop this is the only known-good content.
DEFAULT_RESOLV_CONF = (
    "# Managed by TunnelBoard for this driver container.\n"
    "nameserver 127.0.0.11\n"
    "options ndots:0\n"
)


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
    """Restore Docker's resolver after the tunnel goes down, when still mounted.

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
    *, resolv_conf: Path = RESOLV_CONF, backup: Path = BACKUP
) -> bool:
    """Write the host's default resolver, whatever an earlier tunnel left there.

    Called before a vendor client starts or is relaunched after it died. A client
    that was killed never ran its own restore, so the file can still name tunnel
    nameservers that are unreachable without the tunnel, and a gateway or identity
    provider resolved by name would then fail before the tunnel exists.
    """
    try:
        resolv_conf.write_text(DEFAULT_RESOLV_CONF, encoding="utf-8")
    except OSError:
        return False
    with contextlib.suppress(OSError):
        backup.unlink(missing_ok=True)
    return True


def main() -> int:
    if os.environ.get("script_type") == "up":
        activate(pushed_dns(os.environ))
    elif os.environ.get("script_type") == "down":
        restore()
    return 0
