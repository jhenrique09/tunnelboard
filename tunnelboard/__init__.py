# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Reusable TunnelBoard application package."""

import sys
from importlib.util import find_spec
from pathlib import Path

# The host application depends on the tunnel driver contract and on nothing else
# from `drivers/`. An installed build gets it from the wheel; a checkout that is
# only on sys.path gets it from the source tree, so `python3 tunnelboard.py` and the test
# suite behave the same before anyone runs pip. The agent and the vendor plugins
# are deliberately not reachable this way: the host must never import them.
if find_spec("tunnelboard_tunnel_contract") is None:  # pragma: no cover - import wiring
    _contract_source = Path(__file__).resolve().parent.parent / "drivers/contract/src"
    if (_contract_source / "tunnelboard_tunnel_contract").is_dir():
        sys.path.insert(0, str(_contract_source))

from .core import (
    Client,
    DatabaseTarget,
    LocalAlias,
    Settings,
    TunnelBoardError,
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
    "TunnelBoardError",
    "build_sing_box_config",
    "generate",
    "load_settings",
    "parse_clients",
    "resolve_runtime",
    "validate_alias_overlap",
    "validate_cidr_overlap",
    "validate_domain_overlap",
]
