"""Fortinet SSL VPN tunnel driver plugin, built on `openfortivpn`.

Installed only in the `openfortivpn` image. It carries no host code and no other
vendor's client.
"""

from .driver import KIND, OpenfortivpnPlugin, find_ppp_interface

__all__ = ["KIND", "OpenfortivpnPlugin", "find_ppp_interface"]
