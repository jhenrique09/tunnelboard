"""Apply DNS servers pushed by a tunnel inside its isolated container."""

from __future__ import annotations

import ipaddress
import os
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path


RESOLV_CONF = Path("/etc/resolv.conf")
BACKUP = Path("/run/vpnhub/resolv.conf.original")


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
    content = "# Managed inside this VPN Hub driver container.\n" + "".join(
        f"nameserver {server}\n" for server in servers
    )
    resolv_conf.write_text(content, encoding="utf-8")
    return True


def restore(*, resolv_conf: Path = RESOLV_CONF, backup: Path = BACKUP) -> bool:
    """Restore Docker's resolver after the tunnel goes down."""
    if not backup.exists():
        return False
    resolv_conf.write_bytes(backup.read_bytes())
    backup.unlink()
    return True


def main() -> int:
    if os.environ.get("script_type") == "up":
        activate(pushed_dns(os.environ))
    elif os.environ.get("script_type") == "down":
        restore()
    return 0
