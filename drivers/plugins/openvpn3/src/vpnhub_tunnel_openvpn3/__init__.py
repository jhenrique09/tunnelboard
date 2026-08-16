"""OpenVPN 3 Linux tunnel driver plugin.

Installed only in the `openvpn3-linux` image. It carries no host code and no other
vendor's client.
"""

from .driver import KIND, Openvpn3Plugin, inspect_profile

__all__ = ["KIND", "Openvpn3Plugin", "inspect_profile"]
