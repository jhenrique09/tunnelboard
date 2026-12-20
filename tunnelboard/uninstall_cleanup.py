# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Remove runtime resources owned by TunnelBoard before package uninstall."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from .app_paths import ApplicationPaths
from .core import load_settings
from .drivers import BASE_IMAGE, DIAGNOSTICS_IMAGE, DRIVERS, local_image_reference
from .errors import TunnelBoardError
from .images import record_store
from .runtime import DIAGNOSTIC_NAME_PREFIX, RuntimeAdapter, resolve_runtime


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class UninstallCleanupResult:
    containers_removed: tuple[str, ...]
    images_removed: tuple[str, ...]
    foreign_resources_preserved: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "containers_removed": list(self.containers_removed),
            "images_removed": list(self.images_removed),
            "foreign_resources_preserved": list(self.foreign_resources_preserved),
        }


def run_command(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(list(arguments), 127, "", str(error))


def _require_success(result: subprocess.CompletedProcess[str], operation: str) -> None:
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or operation).strip()
        raise TunnelBoardError(f"uninstall cleanup could not {operation}: {detail}")


def cleanup_managed_runtime(
    paths: ApplicationPaths,
    *,
    config_path: Path | None = None,
    runner: Runner = run_command,
    runtime_resolver: Callable[[str], RuntimeAdapter] = resolve_runtime,
) -> UninstallCleanupResult:
    """Remove only containers and image IDs proven to be owned by TunnelBoard."""
    selected_config = (config_path or paths.config).resolve()
    if not selected_config.is_file():
        return UninstallCleanupResult((), (), ())
    settings = load_settings(selected_config)
    store = record_store(settings.source.parent)
    # The shared base goes last, after every image built on it.
    recorded_kinds = tuple(
        kind
        for kind in (
            *(driver.kind for driver in DRIVERS),
            DIAGNOSTICS_IMAGE.kind,
            BASE_IMAGE.kind,
        )
        if store.entry(kind) is not None
    )
    if not settings.clients and not recorded_kinds:
        return UninstallCleanupResult((), (), ())
    runtime = runtime_resolver(settings.container_runtime)
    removed_containers: list[str] = []
    removed_images: list[str] = []

    # Diagnostics containers first: each one runs inside a driver's network.
    listed = runner(runtime.diagnostic_list_command())
    if listed.returncode == 0:
        diagnostics = tuple(
            name
            for name in (line.strip() for line in (listed.stdout or "").splitlines())
            if name.startswith(DIAGNOSTIC_NAME_PREFIX)
        )
        if diagnostics:
            removal = runner(runtime.force_remove_many_command(diagnostics))
            _require_success(removal, "remove diagnostics containers")
            removed_containers.extend(diagnostics)

    for client in settings.clients:
        name = f"tunnelboard-{client.name}"
        inspection = runner(runtime.inspect_command(name))
        if inspection.returncode != 0:
            continue
        removal = runner(runtime.force_remove_command(name))
        _require_success(removal, f"remove container {name}")
        removed_containers.append(name)

    for kind in recorded_kinds:
        reference = local_image_reference(kind)
        inspection = runner(runtime.image_inspect_command(reference))
        if inspection.returncode != 0:
            store.forget(kind)
            continue
        removal = runner(runtime.image_remove_command(reference))
        _require_success(removal, f"remove image {reference}")
        store.forget(kind)
        removed_images.append(reference)

    return UninstallCleanupResult(
        tuple(removed_containers), tuple(removed_images), ()
    )
