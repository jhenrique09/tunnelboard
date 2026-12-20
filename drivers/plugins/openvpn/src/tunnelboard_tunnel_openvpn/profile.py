# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reading an imported `.ovpn`, and deriving the one this container actually runs.

Two jobs, both pure text in and text out, so both are testable without a tunnel:

- **inspect**: refuse what cannot work here before a container starts, and report
  what the operator should know about the rest.
- **render**: produce the profile the vendor client is given. An imported profile is
  written for a desktop with root, scripts and a resolver; this container has none of
  those, and it holds `NET_ADMIN`. Directives that assume otherwise are dropped, with
  the control channel this driver needs appended in their place.
"""

from __future__ import annotations

import ipaddress
import shlex
from dataclasses import dataclass


# OpenVPN can bridge, this container cannot: it is given `/dev/net/tun` and nothing
# else, and the agent's kill switch and proxy both key on a routed tunnel interface.
UNSUPPORTED_DEVICE_MODES = {"tap"}

# Dropped because the container cannot honour them, and a client that tries exits
# instead of connecting.
#
# `user`/`group` are the sharpest example: every capability is dropped except
# NET_ADMIN, so `setuid` fails and OpenVPN treats that as fatal. The profile is
# asking for a privilege drop that already happened — this process never had the
# privileges it wants to shed.
PRIVILEGE_DIRECTIVES = frozenset({"user", "group", "chroot", "cd", "setcon"})

# Dropped because the driver owns them. The management interface is the control
# channel, a client that daemonises or redirects its own output cannot be supervised
# or read, and the only writable path in this container is the one the driver hands
# it.
CONTROL_DIRECTIVES = frozenset(
    {
        "daemon",
        "tmp-dir",
        "log",
        "log-append",
        "status",
        "syslog",
        "writepid",
        "management",
        "management-hold",
        "management-query-passwords",
        "management-client",
        "management-client-auth",
        "management-client-user",
        "management-client-group",
        "management-external-key",
        "management-external-cert",
        "management-forget-disconnect",
        "management-signal",
        "management-up-down",
        "management-log-cache",
        "management-query-proxy",
        "management-query-remote",
    }
)

# Dropped because they run programs. Nothing in this image implements them, they are
# what a hostile profile would reach for, and the routes they usually exist to install
# are applied by the client itself inside this container's own namespace.
SCRIPT_DIRECTIVES = frozenset(
    {
        "up",
        "down",
        "route-up",
        "route-pre-down",
        "ipchange",
        "client-connect",
        "client-disconnect",
        "learn-address",
        "tls-verify",
        "tls-crypt-v2-verify",
        "iproute",
        "auth-user-pass-verify",
        "auth-user-pass-optional",
        "script-security",
        "dev-node",
        "askpass",
        # OpenVPN 2.7 runs this command when DNS settings change, and the driver
        # forces `script-security 2`, so an imported value would run any program in
        # the container. The driver's own `up` hook applies DNS instead.
        "dns-updown",
        "client-crresponse",
    }
)

# Includes bypass the reviewed profile, and libraries execute with the client's
# capabilities even though they are mounted read-only. Neither belongs to an import.
LOADER_DIRECTIVES = frozenset(
    {"config", "plugin", "pkcs11-providers", "providers", "engine", "setenv"}
)

DROPPED = PRIVILEGE_DIRECTIVES | CONTROL_DIRECTIVES | SCRIPT_DIRECTIVES | LOADER_DIRECTIVES


@dataclass(frozen=True)
class ProfileWarning:
    """Something the operator should know that is not a reason to refuse the start."""

    code: str
    message: str


class ProfileError(ValueError):
    """The profile cannot be run in this container."""


def _directive(line: str) -> tuple[str, list[str]] | None:
    """Split one configuration line, or return None when it carries no directive."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", ";")):
        return None
    try:
        parts = shlex.split(stripped, comments=False, posix=True)
    except ValueError as error:
        raise ProfileError(f"cannot parse the profile: {error}") from error
    if not parts:
        return None
    directive = parts[0].lower().removeprefix("--")
    # OpenVPN accepts an optional -- prefix and the compatibility wrapper
    # `setenv opt OPTION ...`; both must receive the same policy as OPTION.
    if directive == "setenv" and len(parts) >= 3 and parts[1] == "opt":
        parts = parts[2:]
        directive = parts[0].lower().removeprefix("--")
    # The image-owned DNS hook is Python. Imported interpreter or loader
    # environment variables could make even that trusted helper load bundle code.
    # Keep only the peer metadata namespace that OpenVPN sends to the gateway.
    if directive == "setenv" and len(parts) >= 2 and parts[1].startswith(("UV_", "IV_")):
        return "peer-metadata", parts
    return directive, parts


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _walk(text: str):
    """Yield `(line, directive, parts)` with inline blocks passed through untouched.

    An inline `<ca>…</ca>` block holds certificate material, not directives, and
    reading its content as configuration is how a parser corrupts a working profile.
    """
    inline: str | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("<") and not stripped.startswith("</") and stripped.endswith(">"):
            inline = stripped[1:-1].strip().lower()
            yield number, raw, None, []
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            inline = None
            yield number, raw, None, []
            continue
        if inline:
            yield number, raw, None, []
            continue
        found = _directive(raw)
        if found is None:
            yield number, raw, None, []
            continue
        yield number, raw, found[0], found[1]


def inspect_profile(text: str) -> list[ProfileWarning]:
    """Refuse what this container cannot run, and note what it will change."""
    warnings: list[ProfileWarning] = []
    remotes = 0
    for number, _raw, directive, parts in _walk(text):
        if directive is None:
            continue
        if directive in {"dev", "dev-type"} and len(parts) >= 2:
            mode = parts[1].rstrip("0123456789").lower()
            if mode in UNSUPPORTED_DEVICE_MODES:
                raise ProfileError(
                    "this driver runs routed TUN profiles only; the profile asks for "
                    f"{parts[1]!r}, which needs a bridge the container does not have"
                )
        if directive == "remote":
            remotes += 1
            if len(parts) >= 2 and not _is_address(parts[1]):
                warnings.append(
                    ProfileWarning(
                        "remote_hostname",
                        f"line {number} names the endpoint by hostname; the host "
                        "resolves it so the kill switch can open the right hole",
                    )
                )
        if directive in DROPPED:
            warnings.append(
                ProfileWarning(
                    "directive_dropped",
                    f"line {number}: {directive} is not applied in this container",
                )
            )
    if remotes == 0:
        raise ProfileError("the profile has no remote directive")
    return warnings


def render_runtime_profile(
    text: str, *, management_socket: str, tmp_dir: str
) -> str:
    """Derive the profile the client is given, from the imported one.

    Dropped directives are commented rather than deleted, so the file a diagnosis
    reads still corresponds line for line to the profile the operator imported.
    """
    lines: list[str] = []
    for _number, raw, directive, _parts in _walk(text):
        if directive is not None and directive in DROPPED:
            lines.append(f"# [tunnelboard] not applied in this container: {raw.strip()}")
            continue
        lines.append(raw)
    return "\n".join(
        [
            "# Derived by the TunnelBoard openvpn driver from the imported profile.",
            "# The container is the sandbox, so the client keeps no privileges to",
            "# drop, runs no scripts, and is controlled over the management",
            "# interface rather than by a signal or a file.",
            *lines,
            "",
            "# Appended by the driver. Held until the driver is ready to answer for",
            "# it, and asked for credentials over the management interface so that",
            "# nothing is written to disk and a renegotiation is answered afresh.",
            "# The interface is a socket in this container's private runtime",
            "# directory: an unauthenticated TCP port here would be reachable",
            "# through the SOCKS5 endpoint the same container publishes.",
            f"management {management_socket} unix",
            "management-hold",
            "management-query-passwords",
            # OpenVPN checks at startup that it has somewhere to write, and refuses
            # to run when it does not. The root filesystem is read-only on purpose,
            # so it is pointed at the one ephemeral directory it may use.
            f"tmp-dir {tmp_dir}",
            # Without this, a gateway that answers a credential with a challenge
            # ends the session instead of asking again, and a one-time code can
            # never be delivered.
            "auth-retry interact",
            # Imported hooks were removed above. This one executable belongs to the
            # image and only applies validated DNS addresses pushed by the gateway.
            "script-security 2",
            "up /usr/local/bin/tunnelboard-dns-hook",
            "down /usr/local/bin/tunnelboard-dns-hook",
            "up-restart",
            "down-pre",
            "verb 3",
            "",
        ]
    )
