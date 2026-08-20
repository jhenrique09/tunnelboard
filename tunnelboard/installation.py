"""Verified installation workflows for locally managed tools."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Sequence

from .core import build_sing_box_config, load_settings, parse_sing_box_version
from .errors import TunnelBoardError
from .singbox import InstallationResult, install_sing_box


ProcessRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def _run(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(arguments),
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def install_configured_sing_box(
    config_path: Path,
    *,
    installer=install_sing_box,
    runner: ProcessRunner = _run,
) -> InstallationResult:
    """Install the pinned local binary after version and config verification."""
    settings = load_settings(config_path)
    project_root = config_path.resolve().parent
    with tempfile.TemporaryDirectory(prefix="tunnelboard-sing-box-check-") as temporary:
        generated_config = Path(temporary) / "config.json"
        generated_config.write_text(
            json.dumps(build_sing_box_config(settings), indent=2) + "\n",
            encoding="utf-8",
        )

        def verify(candidate: Path) -> None:
            version = runner([str(candidate), "version"])
            detected = (
                parse_sing_box_version(version.stdout)
                if version.returncode == 0
                else None
            )
            if detected != settings.sing_box_version:
                raise TunnelBoardError(
                    "downloaded sing-box failed version verification: expected "
                    f"{settings.sing_box_version}, got {detected}"
                )
            check = runner([str(candidate), "check", "-c", str(generated_config)])
            if check.returncode != 0:
                detail = (check.stderr or check.stdout or "configuration check failed").strip()
                raise TunnelBoardError(
                    f"downloaded sing-box rejected the generated config: {detail}"
                )

        return installer(
            project_root,
            settings.sing_box_version,
            verifier=verify,
        )
