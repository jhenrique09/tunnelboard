# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Building a driver image when the one that should be there is not.

A driver image is never pulled, so a connection whose image is missing cannot start.
Making the operator go and build it by hand was a dead end dressed up as a
prerequisite: nothing else could be done until they did, and the command that fixed
it was already known. So the start operation builds it, and says so while it does.

That the build is automatic is also what lets the trust check in `images.py` be
strict. Refusing an image whose content does not match what we recorded costs a
rebuild rather than an outage, so there is no reason to be lenient about it.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable, Sequence

from .app_paths import ApplicationPaths
from .core import Client, Settings, settings_runtime
from .drivers import DriverDescriptor, build_local_image, driver_for, local_image_reference
from .errors import TunnelBoardError
from .images import ImageTrust, inspect_image_id, record_store
from .images import verify as verify_image


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
Progress = Callable[..., None]
BUILD_TIMEOUT = 3600.0


def build_runner(timeout: float = BUILD_TIMEOUT) -> Runner:
    """Run a build. Long, but bounded: an image build is not an unbounded wait."""

    def run(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                list(arguments),
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(
                list(arguments), 124, "", "the image build timed out"
            )
        except OSError as error:
            return subprocess.CompletedProcess(list(arguments), 127, "", str(error))

    return run


def image_trust(
    settings: Settings,
    driver: DriverDescriptor,
    runner: Runner | None = None,
    *,
    paths: ApplicationPaths | None = None,
) -> ImageTrust:
    """Ask whether this driver's image is the one this machine built."""
    store = record_store(settings.source.parent)
    reference = local_image_reference(driver.kind)
    runtime = None
    try:
        runtime = settings_runtime(settings)
    except TunnelBoardError:
        current = verify_image(driver.kind, reference, store)
    else:
        current = verify_image(
            driver.kind,
            reference,
            store,
            runtime,
            runner or build_runner(),
        )
    if paths is not None and paths.bundled:
        from .embedded_images import parse_catalogue

        entry = parse_catalogue().get(driver.kind)
        if entry is not None:
            record = store.entry(driver.kind)
            present = (
                inspect_image_id(runtime, runner or build_runner(), reference)
                if runtime is not None
                else None
            )
            provenance_matches = bool(
                record
                and record.get("image_id") == entry.image_id
                and record.get("origin") == "bundled_release"
                # The desktop version identifies the app, not the image. An
                # app-only release can legitimately carry the exact same verified
                # archive and image content as its predecessor.
                and record.get("archive_sha256") == entry.archive_sha256
            )
            state = (
                "trusted"
                if present == entry.image_id and provenance_matches
                else "absent"
                if present is None and record is not None
                else "unbuilt"
                if present in {None, entry.image_id}
                else "replaced"
            )
            return ImageTrust(
                driver.kind,
                state,
                reference,
                entry.image_id,
                record.get("built_at") if record else None,
                origin="bundled_release",
                release_version=entry.release_version,
            )
    return current


def ensure_image(
    settings: Settings,
    client: Client,
    update: Progress | None = None,
    *,
    runner: Runner | None = None,
    paths: ApplicationPaths | None = None,
) -> ImageTrust:
    """Make sure a trusted image exists, building it if one does not.

    Returns the trust that was reached. Raises if a build cannot produce one, since
    starting a connection on an image we cannot vouch for is the thing this exists
    to prevent.
    """
    driver = driver_for(client.driver)
    if driver.image_path is None:  # pragma: no cover - every driver builds one today
        return image_trust(settings, driver, runner, paths=paths)

    runner = runner or build_runner()
    current = image_trust(settings, driver, runner, paths=paths)
    if current.trusted:
        return current

    if paths is not None and paths.bundled:
        if update is not None:
            update(
                "importing_image",
                "operation.image.importing",
                {"driver": driver.label},
            )
        from .embedded_images import import_embedded_image

        # The release carries every image in one archive, so this explicit action
        # imports and verifies all of them, not only the one it needs.
        runtime = settings_runtime(settings)
        import_embedded_image(
            driver.kind,
            paths,
            runtime,
            runner,
            record_store(paths.data_root),
        )
        imported = image_trust(settings, driver, runner, paths=paths)
        if not imported.trusted or imported.origin != "bundled_release":
            raise TunnelBoardError(
                f"the bundled {driver.kind} image was imported but cannot be verified"
            )
        return imported

    if update is not None:
        # The operator sees why, not only that something is happening. "Replaced" in
        # particular is worth reading: it means something else is wearing this tag.
        update(
            "building_image",
            "operation.image.building",
            {"driver": driver.label},
        )
    runtime = settings_runtime(settings)
    build_local_image(
        driver, runtime, runner, store=record_store(settings.source.parent)
    )
    rebuilt = image_trust(settings, driver, runner, paths=paths)
    if not rebuilt.trusted:
        raise TunnelBoardError(
            f"the {driver.kind} image was built but still cannot be verified: "
            f"{rebuilt.reason}"
        )
    return rebuilt
