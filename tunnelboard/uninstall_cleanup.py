# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Remove runtime resources owned by TunnelBoard before package uninstall."""

from __future__ import annotations

import os
import platform
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, MutableMapping, Sequence

from .app_paths import ApplicationPaths
from .core import driver_state_volume_name, load_settings, write_client_compose
from .drivers import BASE_IMAGE, DIAGNOSTICS_IMAGE, DRIVERS, local_image_reference
from .errors import TunnelBoardError
from .images import record_store
from .process import run
from .runtime import (
    DIAGNOSTIC_NAME_PREFIX,
    RuntimeAdapter,
    resolve_runtime,
    runtime_command_timeout,
)


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class UninstallCleanupResult:
    containers_removed: tuple[str, ...]
    images_removed: tuple[str, ...]
    foreign_resources_preserved: tuple[str, ...]
    projects_removed: tuple[str, ...] = ()
    failures: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "containers_removed": list(self.containers_removed),
            "images_removed": list(self.images_removed),
            "foreign_resources_preserved": list(self.foreign_resources_preserved),
            "projects_removed": list(self.projects_removed),
            "failures": list(self.failures),
        }


def _windows_user_path() -> str:
    """The PATH entries Windows keeps for the current user."""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            value, _kind = winreg.QueryValueEx(key, "Path")
    except OSError:
        return ""
    return value if isinstance(value, str) else ""


def restore_user_path(
    environment: MutableMapping[str, str] = os.environ,
    *,
    system: str | None = None,
    user_path: Callable[[], str] = _windows_user_path,
) -> None:
    """Give the Windows package cleanup the programs its user installed.

    The Windows Installer service starts the cleanup as the user but with the
    machine's own PATH, so a Compose provider installed for that user alone is not
    found and nothing is removed. The machine's entries keep precedence.
    """
    if (system or platform.system()) != "Windows":
        return
    entries = [entry for entry in environment.get("PATH", "").split(";") if entry]
    known = {entry.rstrip("\\").lower() for entry in entries}
    for entry in os.path.expandvars(user_path()).split(";"):
        normalized = entry.rstrip("\\").lower()
        if normalized and normalized not in known:
            known.add(normalized)
            entries.append(entry)
    environment["PATH"] = ";".join(entries)


def run_command(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run(arguments, timeout=runtime_command_timeout(arguments))


def _failure(result: subprocess.CompletedProcess[str], operation: str) -> str | None:
    if result.returncode == 0:
        return None
    detail = (result.stderr or result.stdout or "").strip()
    return f"could not {operation}: {detail}" if detail else f"could not {operation}"


def cleanup_managed_runtime(
    paths: ApplicationPaths,
    *,
    config_path: Path | None = None,
    runner: Runner = run_command,
    runtime_resolver: Callable[[str], RuntimeAdapter] = resolve_runtime,
) -> UninstallCleanupResult:
    """Remove the runtime resources TunnelBoard creates for its configuration.

    That is: labelled diagnostics containers, each configured client's Compose
    project (its container, network and declared state volume), a container still
    answering to a configured client's name, and the local images recorded in the
    image store. A configured name is treated as TunnelBoard's even when its image
    changed, because uninstall must not leave a client container behind. Nothing
    outside those names, labels, projects and records is touched.

    Every removal is attempted even when an earlier one fails; failures are
    returned rather than raised so the caller can report all of them at once.
    """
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
    removed_projects: list[str] = []
    removed_images: list[str] = []
    failures: list[str] = []

    def record(failure: str | None) -> bool:
        if failure is not None:
            failures.append(failure)
            return False
        return True

    # Diagnostics containers first: each one runs inside a driver's network.
    # The listing doubles as the reachability probe: without an answering
    # runtime there is nothing this cleanup could remove.
    listed = runner(runtime.diagnostic_list_command())
    runtime_reachable = listed.returncode == 0
    if runtime_reachable:
        diagnostics = tuple(
            name
            for name in (line.strip() for line in (listed.stdout or "").splitlines())
            if name.startswith(DIAGNOSTIC_NAME_PREFIX)
        )
        if diagnostics and record(
            _failure(
                runner(runtime.force_remove_many_command(diagnostics)),
                "remove diagnostics containers",
            )
        ):
            removed_containers.extend(diagnostics)

    for client in settings.clients if runtime_reachable else ():
        name = f"tunnelboard-{client.name}"
        present = runner(runtime.inspect_command(name)).returncode == 0
        project_down = False
        try:
            compose = runtime.compose_command(name, write_client_compose(settings, client))
        except (OSError, TunnelBoardError) as error:
            failures.append(f"could not render the Compose file for {name}: {error}")
        else:
            project_down = record(
                _failure(
                    runner([*compose, "down", "--volumes", "--remove-orphans"]),
                    f"take down Compose project {name}",
                )
            )
            if project_down:
                removed_projects.append(name)
        if present and runner(runtime.inspect_command(name)).returncode == 0:
            # Still there: not from this project, or Compose failed.
            if not record(
                _failure(
                    runner(runtime.force_remove_command(name)),
                    f"remove container {name}",
                )
            ):
                continue
        if present:
            removed_containers.append(name)
        state_volume = driver_state_volume_name(client)
        if state_volume is not None and not project_down:
            removal = runner(runtime.volume_remove_command(state_volume))
            detail = (removal.stderr or removal.stdout or "").lower()
            if "no such volume" not in detail:
                record(_failure(removal, f"remove volume {state_volume}"))

    for kind in recorded_kinds:
        reference = local_image_reference(kind)
        inspection = runner(runtime.image_inspect_command(reference))
        if inspection.returncode != 0:
            store.forget(kind)
            continue
        if not record(
            _failure(
                runner(runtime.image_remove_command(reference)),
                f"remove image {reference}",
            )
        ):
            # Keep the record so a later cleanup still knows the image is ours.
            continue
        store.forget(kind)
        removed_images.append(reference)

    return UninstallCleanupResult(
        tuple(removed_containers),
        tuple(removed_images),
        (),
        tuple(removed_projects),
        tuple(failures),
    )
