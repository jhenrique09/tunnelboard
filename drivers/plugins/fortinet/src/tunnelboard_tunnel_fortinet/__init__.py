# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fortinet SSL VPN tunnel driver plugin, built on `openfortivpn`.

Installed only in the `openfortivpn` image. It carries no host code and no other
vendor's client.
"""

from .driver import KIND, FortinetPlugin, find_ppp_interface

__all__ = ["KIND", "FortinetPlugin", "find_ppp_interface"]
