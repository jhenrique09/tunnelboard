"""Reusable VPN Hub application package."""

from .core import (
    Client,
    DatabaseTarget,
    LocalAlias,
    Settings,
    VpnHubError,
    build_sing_box_config,
    generate,
    load_settings,
    parse_clients,
    validate_alias_overlap,
    validate_cidr_overlap,
    validate_domain_overlap,
)
from .runtime import RuntimeAdapter, resolve_runtime
from .storage import ConfigRepository

__all__ = [
    "Client",
    "ConfigRepository",
    "DatabaseTarget",
    "LocalAlias",
    "Settings",
    "RuntimeAdapter",
    "VpnHubError",
    "build_sing_box_config",
    "generate",
    "load_settings",
    "parse_clients",
    "resolve_runtime",
    "validate_alias_overlap",
    "validate_cidr_overlap",
    "validate_domain_overlap",
]
