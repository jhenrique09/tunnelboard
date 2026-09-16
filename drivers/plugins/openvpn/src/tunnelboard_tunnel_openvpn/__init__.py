# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""OpenVPN 2 tunnel driver plugin.

Installed only in the `openvpn` image. It carries no host code and no other
vendor's client.
"""

from .driver import KIND, OpenvpnPlugin
from .profile import inspect_profile, render_runtime_profile

__all__ = ["KIND", "OpenvpnPlugin", "inspect_profile", "render_runtime_profile"]
