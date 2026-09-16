# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reading tunnel interface state from the container's own network namespace.

Every plugin needs the same answer to the same question — is the tunnel interface
really there and really up — so it lives here rather than being reimplemented, and
slightly differently, in each one.

`/sys/class/net` is used rather than a command because it needs no subprocess, no
parsing of a human-readable table, and no tool in the image beyond what the kernel
already exposes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Sequence


NET_CLASS = Path("/sys/class/net")
IFF_UP = 0x1
IFF_RUNNING = 0x40


def find_interface(
    prefixes: Sequence[str], root: Path = NET_CLASS
) -> str | None:
    """Return the first interface with one of `prefixes` that is up and running.

    Presence alone is never enough. A tunnel device can be created and then never
    come up, and reporting that as connected is exactly how a driver claims a tunnel
    it does not have.
    """
    try:
        candidates = sorted(
            entry
            for entry in root.iterdir()
            if any(entry.name.startswith(prefix) for prefix in prefixes)
        )
    except OSError:
        return None
    for entry in candidates:
        if interface_up(entry):
            return entry.name
    return None


def interface_up(path: Path) -> bool:
    """Whether this interface is administratively up and has a carrier.

    Two readings rather than one, because `IFF_RUNNING` in the flags word is not
    reported by every kernel a container runs on. The Linux VM behind Docker Desktop
    and OrbStack leaves it clear even on a working `eth0` (`0x1003`), so requiring it
    meant no driver could ever report a tunnel on macOS: the interface was there,
    addressed and carrying traffic, and this said no.

    `carrier` is the reading that is always present, and for a tun or ppp device it
    turns 1 exactly when a process has attached to it — which is the fact this
    function exists to establish. A device that was created and never brought up has
    no carrier to read, so presence still proves nothing.
    """
    try:
        flags = int((path / "flags").read_text(encoding="ascii").strip(), 16)
    except (OSError, ValueError):
        return False
    if not flags & IFF_UP:
        return False
    if flags & IFF_RUNNING:
        return True
    try:
        return (path / "carrier").read_text(encoding="ascii").strip() == "1"
    except (OSError, ValueError):
        # Reading carrier fails on a device with no link at all, which is an answer.
        return False
