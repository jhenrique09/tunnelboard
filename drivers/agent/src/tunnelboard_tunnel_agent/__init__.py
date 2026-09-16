# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The in-container supervisor shared by every TunnelBoard driver image.

Installed only inside driver images, never in the host environment. It owns
everything a vendor plugin must not be trusted to reimplement: the transactional
kill switch, the SOCKS5 endpoint, the control socket, redaction, health, and the
authentication challenge lifecycle.
"""

from .agent import DriverAgent
from .control import ControlError, ControlServer
from .firewall import Firewall, FirewallError, FirewallPolicy, render
from .plugin import PluginContext, TunnelPlugin, VendorState, new_challenge_id
from .redact import redact, redact_line
from .registry import RegistryError, discover, resolve, sole
from .socks import ProxyError, Socks5Proxy
from .supervise import ProcessError, SupervisedProcess

__all__ = [
    "ControlError",
    "ControlServer",
    "DriverAgent",
    "Firewall",
    "FirewallError",
    "FirewallPolicy",
    "PluginContext",
    "ProcessError",
    "ProxyError",
    "RegistryError",
    "Socks5Proxy",
    "SupervisedProcess",
    "TunnelPlugin",
    "VendorState",
    "discover",
    "new_challenge_id",
    "redact",
    "redact_line",
    "render",
    "resolve",
    "sole",
]
