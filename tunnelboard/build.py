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
import threading
from pathlib import Path
from typing import Callable, Sequence

from .app_paths import ApplicationPaths
from .core import Client, Settings, settings_runtime
from .drivers import (
    DIAGNOSTICS_IMAGE,
    LocalImage,
    build_base_image,
    build_local_image,
    driver_for,
    local_image_reference,
)
from .errors import TunnelBoardError
from .images import ImageTrust, inspect_image_id, record_store
from .images import verify as verify_image
from .runtime import RUNTIME_QUERY_TIMEOUT, RuntimeAdapter


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
Progress = Callable[..., None]
BUILD_TIMEOUT = 3600.0


def build_runner(
    timeout: float = BUILD_TIMEOUT, *, timeout_message: str = "the image build timed out"
) -> Runner:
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
            return subprocess.CompletedProcess(list(arguments), 124, "", timeout_message)
        except OSError as error:
            return subprocess.CompletedProcess(list(arguments), 127, "", str(error))

    return run


def inspect_runner() -> Runner:
    """Run an image inspection, bounded like any other runtime query."""
    return build_runner(
        RUNTIME_QUERY_TIMEOUT,
        timeout_message="the container runtime did not answer an image inspection",
    )


def image_trust(
    settings: Settings,
    driver: LocalImage,
    runner: Runner | None = None,
    *,
    paths: ApplicationPaths | None = None,
    runtime: RuntimeAdapter | None = None,
) -> ImageTrust:
    """Ask whether this image is the one this machine built or the release carries.

    `runtime` is the runtime the caller already resolved for this operation;
    resolving it costs several runtime processes, so an operation does it once.
    """
    store = record_store(settings.source.parent)
    reference = local_image_reference(driver.kind)
    runner = runner or inspect_runner()
    if runtime is None:
        try:
            runtime = settings_runtime(settings)
        except TunnelBoardError:
            runtime = None
    if runtime is None:
        current = verify_image(driver.kind, reference, store)
    else:
        current = verify_image(
            driver.kind,
            reference,
            store,
            runtime,
            runner,
        )
    if paths is not None and paths.bundled:
        from .embedded_images import parse_catalogue

        entry = parse_catalogue().get(driver.kind)
        if entry is not None:
            record = store.entry(driver.kind)
            present = (
                inspect_image_id(runtime, runner, reference)
                if runtime is not None
                else None
            )
            accepted = entry.accepted_image_ids
            provenance_matches = bool(
                record
                and record.get("image_id") in accepted
                and record.get("origin") == "bundled_release"
                # The desktop version identifies the app, not the image. An
                # app-only release can legitimately carry the exact same verified
                # archive and image content as its predecessor.
                and record.get("archive_sha256") == entry.archive_sha256
            )
            state = (
                "trusted"
                if present in accepted and provenance_matches
                else "absent"
                if present is None and record is not None
                else "unbuilt"
                if present is None or present in accepted
                else "replaced"
            )
            return ImageTrust(
                driver.kind,
                state,
                reference,
                present if present in accepted else entry.image_id,
                record.get("built_at") if record else None,
                origin="bundled_release",
                release_version=entry.release_version,
            )
    return current


# One image preparation at a time in this process: two concurrent starts would
# otherwise build or import the shared base and retag it under each other.
_ENSURE_IMAGE_LOCK = threading.RLock()


def ensure_image(
    settings: Settings,
    client: Client,
    update: Progress | None = None,
    *,
    runner: Runner | None = None,
    paths: ApplicationPaths | None = None,
) -> ImageTrust:
    with _ENSURE_IMAGE_LOCK:
        return _ensure_image(settings, client, update, runner=runner, paths=paths)


def _ensure_image(
    settings: Settings,
    client: Client,
    update: Progress | None = None,
    *,
    runner: Runner | None = None,
    paths: ApplicationPaths | None = None,
) -> ImageTrust:
    """Make sure trusted driver and diagnostics images exist, building them if not.

    Returns the driver trust that was reached. Raises if the driver image cannot be
    produced, since starting a connection on an image we cannot vouch for is the
    thing this exists to prevent. The diagnostics image is made available here, by
    the same explicit start or creation action, and never on demand from the
    diagnostics dialog.

    A packaged release fails closed on either image: both come from one archive, so
    a diagnostics image that does not verify makes the whole archive suspect. In a
    checkout the diagnostics image is optional for the tunnel itself, so a build
    that cannot produce it (for example while a package mirror is unreachable) is
    reported and the connection still starts. Diagnostics then refuse with the
    message that asks for a restart, and the next start tries the build again.
    """
    driver = driver_for(client.driver)
    if driver.image_path is None:  # pragma: no cover - every driver builds one today
        return image_trust(settings, driver, runner, paths=paths)

    # Inspections are bounded like runtime queries; only a build or an import
    # gets the long build timeout. A caller-supplied runner serves both.
    trust_runner = runner or inspect_runner()
    runner = runner or build_runner()
    try:
        resolved: RuntimeAdapter | None = settings_runtime(settings)
    except TunnelBoardError:
        resolved = None

    def trust(image: LocalImage) -> ImageTrust:
        return image_trust(settings, image, trust_runner, paths=paths, runtime=resolved)

    current = trust(driver)
    diagnostics = trust(DIAGNOSTICS_IMAGE)
    if current.trusted and diagnostics.trusted:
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
        # imports and verifies all of them, the diagnostics image included.
        runtime = resolved or settings_runtime(settings)
        resolved = runtime
        import_embedded_image(
            driver.kind,
            paths,
            runtime,
            runner,
            # The store beside the configuration in use, which every verification
            # reads; the AppData store differs when --config points elsewhere.
            record_store(settings.source.parent),
        )
        imported = trust(driver)
        if not imported.trusted or imported.origin != "bundled_release":
            raise TunnelBoardError(
                f"the bundled {driver.kind} image was imported but cannot be verified"
            )
        imported_diagnostics = trust(DIAGNOSTICS_IMAGE)
        if not imported_diagnostics.trusted:
            raise TunnelBoardError(
                "the bundled diagnostics image was imported but cannot be verified"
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
    runtime = resolved or settings_runtime(settings)
    resolved = runtime
    store = record_store(settings.source.parent)
    # One base for both. Rebuilding it can produce a new base when the distribution
    # moved, which makes an image built on the old one stale, so trust is asked
    # again after the base build rather than reused from before it.
    try:
        base = build_base_image(runtime, runner, store=store)
    except (TunnelBoardError, OSError, subprocess.SubprocessError):
        if not current.trusted:
            raise
        # Only the diagnostics image was missing. A failed base build records
        # nothing, so the trusted driver image is still current and starts.
        if update is not None:
            update(
                "diagnostics_unavailable",
                "operation.image.diagnostics_unavailable",
                {},
            )
        return current
    if not trust(driver).trusted:
        build_local_image(driver, runtime, runner, store=store, base=base)
    rebuilt = trust(driver)
    if not rebuilt.trusted:
        raise TunnelBoardError(
            f"the {driver.kind} image was built but still cannot be verified: "
            f"{rebuilt.reason}"
        )
    if not _prepare_checkout_diagnostics(
        settings, runtime, runner, store, base, paths, trust_runner
    ):
        if update is not None:
            update(
                "diagnostics_unavailable",
                "operation.image.diagnostics_unavailable",
                {},
            )
    return rebuilt


def _prepare_checkout_diagnostics(
    settings: Settings,
    runtime,
    runner: Runner,
    store,
    base,
    paths: ApplicationPaths | None,
    trust_runner: Runner | None = None,
) -> bool:
    """Build the checkout's diagnostics image if needed; report whether it is trusted.

    Only build failures are absorbed here. The diagnostics image is never trusted
    unless it verifies, so a failure leaves it unavailable rather than unverified.
    """
    def trusted() -> bool:
        return image_trust(
            settings,
            DIAGNOSTICS_IMAGE,
            trust_runner or runner,
            paths=paths,
            runtime=runtime,
        ).trusted

    if trusted():
        return True
    try:
        build_local_image(DIAGNOSTICS_IMAGE, runtime, runner, store=store, base=base)
    except (TunnelBoardError, OSError, subprocess.SubprocessError):
        return False
    return trusted()
