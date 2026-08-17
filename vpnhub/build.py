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

from .core import Client, Settings, settings_runtime
from .drivers import DriverDescriptor, build_local_image, driver_for, local_image_reference
from .errors import VpnHubError
from .images import ImageTrust, record_store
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
    settings: Settings, driver: DriverDescriptor, runner: Runner | None = None
) -> ImageTrust:
    """Ask whether this driver's image is the one this machine built."""
    store = record_store(settings.source.parent)
    reference = local_image_reference(driver.kind)
    try:
        runtime = settings_runtime(settings)
    except VpnHubError:
        return verify_image(driver.kind, reference, store)
    return verify_image(
        driver.kind, reference, store, runtime, runner or build_runner()
    )


def ensure_image(
    settings: Settings,
    client: Client,
    update: Progress | None = None,
    *,
    runner: Runner | None = None,
) -> ImageTrust:
    """Make sure a trusted image exists, building it if one does not.

    Returns the trust that was reached. Raises if a build cannot produce one, since
    starting a connection on an image we cannot vouch for is the thing this exists
    to prevent.
    """
    driver = driver_for(client.driver)
    if driver.image_path is None:  # pragma: no cover - every driver builds one today
        return image_trust(settings, driver, runner)

    runner = runner or build_runner()
    current = image_trust(settings, driver, runner)
    if current.trusted:
        return current

    if update is not None:
        # The operator sees why, not only that something is happening. "Replaced" in
        # particular is worth reading: it means something else is wearing this tag.
        update(
            "building_image",
            f"Building the {driver.label} image ({current.reason})",
        )
    runtime = settings_runtime(settings)
    build_local_image(
        driver, runtime, runner, store=record_store(settings.source.parent)
    )
    rebuilt = image_trust(settings, driver, runner)
    if not rebuilt.trusted:
        raise VpnHubError(
            f"the {driver.kind} image was built but still cannot be verified: "
            f"{rebuilt.reason}"
        )
    return rebuilt
