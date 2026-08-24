"""Remove runtime resources owned by TunnelBoard before package uninstall."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from .app_paths import ApplicationPaths
from .core import load_settings
from .drivers import DRIVERS, local_image_reference
from .errors import TunnelBoardError
from .images import identify_container, record_store, verify
from .runtime import RuntimeAdapter, resolve_runtime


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
    recorded_kinds = tuple(
        driver.kind for driver in DRIVERS if store.entry(driver.kind) is not None
    )
    if not settings.clients and not recorded_kinds:
        return UninstallCleanupResult((), (), ())
    runtime = runtime_resolver(settings.container_runtime)
    removed_containers: list[str] = []
    removed_images: list[str] = []
    preserved: list[str] = []

    for client in settings.clients:
        name = f"tunnelboard-{client.name}"
        inspection = runner(runtime.inspect_command(name))
        if inspection.returncode != 0:
            continue
        from .containers import parse_inspection

        _state, image_id, labels = parse_inspection(inspection.stdout)
        entry = store.entry(client.driver)
        trusted_image_id = entry.get("image_id") if entry else None
        identity = identify_container(name, labels, image_id, trusted_image_id)
        if not identity.ours:
            preserved.append(name)
            continue
        removal = runner(runtime.force_remove_command(name))
        _require_success(removal, f"remove container {name}")
        removed_containers.append(name)

    for kind in recorded_kinds:
        reference = local_image_reference(kind)
        trust = verify(kind, reference, store, runtime, runner)
        if trust.state == "absent":
            store.forget(kind)
            continue
        if not trust.trusted:
            preserved.append(reference)
            continue
        removal = runner(runtime.image_remove_command(reference))
        _require_success(removal, f"remove image {reference}")
        store.forget(kind)
        removed_images.append(reference)

    return UninstallCleanupResult(
        tuple(removed_containers), tuple(removed_images), tuple(preserved)
    )
