"""Azure point-to-site tunnel driver plugin, on a patched open-source OpenVPN.

Installed only in the `azure-openvpn` image. It carries no host code, no other
vendor's client, and none of Microsoft's.
"""

from .driver import KIND, AzurePlugin
from .entra import EntraClient, PkceExchange, Tokens, username_from
from .profile import AzureProfile, ProfileError, parse, render_openvpn

__all__ = [
    "KIND",
    "AzurePlugin",
    "AzureProfile",
    "EntraClient",
    "PkceExchange",
    "ProfileError",
    "Tokens",
    "parse",
    "render_openvpn",
    "username_from",
]
