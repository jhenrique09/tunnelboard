# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Deciding whether a driver image is the one this machine built.

A tag is a label anyone can attach. `tunnelboard/openvpn:1` existing proves nothing:
anything that can reach the container daemon can build an image, tag it that name,
and have it started with `NET_ADMIN`, its own `/dev/net/tun` and a view of every
packet the tunnel carries. Trusting a tag is trusting whoever wrote it last.

What cannot be forged is the image ID. Docker derives it from the image's own
content, so two images share an ID only if they are the same image. So the rule
here is one comparison:

    the image is trusted when its ID equals the ID recorded when we built it

and everything else — absent, replaced, never built — is untrusted and rebuilt.
Because a rebuild is cheap and automatic, refusing is never a dead end, which is
what lets the check be strict.

The record lives in local state rather than in the repository. That is deliberate:
it is a fact about this machine, it must not travel in a commit, and it must not sit
anywhere the container daemon can reach. An attacker who can already write into the
project directory has easier targets than this file.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Mapping, Sequence

from .errors import TunnelBoardError
from .runtime import RuntimeAdapter


IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
RECORD_NAME = "driver-images.json"
RECORD_VERSION = 2

Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class ImageTrust:
    """Why a driver image may or may not be started."""

    kind: str
    state: str
    reference: str
    image_id: str | None = None
    built_at: str | None = None
    origin: str | None = None
    release_version: str | None = None

    @property
    def trusted(self) -> bool:
        return self.state == "trusted"

    @property
    def needs_build(self) -> bool:
        return self.origin != "bundled_release" and self.state in {
            "unbuilt",
            "absent",
            "replaced",
        }

    @property
    def needs_import(self) -> bool:
        return self.origin == "bundled_release" and self.state in {
            "unbuilt",
            "absent",
            "replaced",
        }

    @property
    def reason(self) -> str | None:
        if self.state == "trusted":
            return None
        if self.origin == "bundled_release":
            if self.state == "unbuilt":
                return f"the bundled {self.kind} release image has not been imported yet"
            if self.state == "absent":
                return f"the bundled {self.kind} release image is absent from the runtime"
            if self.state == "replaced":
                return (
                    f"the image tagged {self.reference} does not match this desktop release"
                )
        if self.state == "unbuilt":
            return f"the {self.kind} image has not been built on this machine yet"
        if self.state == "absent":
            return (
                f"the {self.kind} image was built here but is no longer present in "
                "the container runtime"
            )
        if self.state == "replaced":
            # The interesting one. Someone else's image is wearing our tag.
            return (
                f"an image tagged {self.reference} is present but is not the one "
                "TunnelBoard built; it will be rebuilt rather than started"
            )
        return f"the {self.kind} image could not be verified"

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            "trusted": self.trusted,
            "needs_build": self.needs_build,
            "needs_import": self.needs_import,
            "reason_code": None if self.trusted else f"image.trust.{self.state}",
            "reason_arguments": {"driver": self.kind} if not self.trusted else {},
            "fallback": self.reason,
            "image": self.reference,
            "image_id": self.image_id,
            "built_at": self.built_at,
            "origin": self.origin,
            "release_version": self.release_version,
        }


class ImageRecordStore:
    """What this machine built, and when.

    Kept out of the repository on purpose: a recorded image ID is true of one
    machine only, so committing it would be noise at best and a false claim on
    someone else's checkout at worst.
    """

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()

    def _read(self) -> dict[str, dict[str, str]]:
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            # A damaged record means nothing is trusted, which is the safe answer:
            # every image is rebuilt and the record is written again.
            return {}
        images = document.get("images") if isinstance(document, dict) else None
        return images if isinstance(images, dict) else {}

    def entry(self, kind: str) -> dict[str, str] | None:
        entry = self._read().get(kind)
        if not isinstance(entry, dict):
            return None
        image_id = entry.get("image_id")
        if not isinstance(image_id, str) or not IMAGE_ID_RE.fullmatch(image_id):
            return None
        result = {"image_id": image_id}
        for name in (
            "built_at",
            "origin",
            "release_version",
            "archive_sha256",
        ):
            value = entry.get(name)
            if isinstance(value, str):
                result[name] = value
        return result

    def recorded(self, kind: str) -> tuple[str | None, str | None]:
        entry = self.entry(kind)
        if entry is None:
            return None, None
        image_id = entry["image_id"]
        built_at = entry.get("built_at")
        return image_id, built_at if isinstance(built_at, str) else None

    def record(
        self,
        kind: str,
        image_id: str,
        *,
        now: str | None = None,
        origin: str = "local_build",
        release_version: str | None = None,
        archive_sha256: str | None = None,
    ) -> None:
        if not IMAGE_ID_RE.fullmatch(image_id):
            raise TunnelBoardError(f"refusing to record an invalid image id: {image_id!r}")
        if origin not in {"local_build", "bundled_release"}:
            raise TunnelBoardError(f"refusing to record an invalid image origin: {origin!r}")
        if origin == "bundled_release" and (not release_version or not archive_sha256):
            raise TunnelBoardError("bundled image records require release provenance")
        images = self._read()
        record = {
            "image_id": image_id,
            "built_at": now or datetime.now(UTC).isoformat(),
            "origin": origin,
        }
        if release_version is not None:
            record["release_version"] = release_version
        if archive_sha256 is not None:
            record["archive_sha256"] = archive_sha256
        images[kind] = record
        self._write(images)

    def forget(self, kind: str) -> None:
        images = self._read()
        if images.pop(kind, None) is not None:
            self._write(images)

    def _write(self, images: dict[str, dict[str, str]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tunnelboard-{os.getpid()}")
        try:
            temporary.write_text(
                json.dumps(
                    {"schema_version": RECORD_VERSION, "images": images},
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            temporary.chmod(0o600)
            os.replace(temporary, self.path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise


def record_store(project_root: Path) -> ImageRecordStore:
    return ImageRecordStore(project_root / "data" / RECORD_NAME)


def expected_image_id(
    kind: str,
    store: ImageRecordStore,
    release_image_ids: Mapping[str, str] | None = None,
) -> str | None:
    """Return the image ID this application installation requires.

    A packaged release carries its own immutable image IDs, so those are
    authoritative even before an explicit start imports the new archive. A source
    checkout has no release catalogue and continues to trust the last local build
    recorded on this machine.
    """
    if release_image_ids is not None:
        selected = release_image_ids.get(kind)
        return (
            selected
            if isinstance(selected, str) and IMAGE_ID_RE.fullmatch(selected)
            else None
        )
    selected, _built_at = store.recorded(kind)
    return selected


def inspect_image_id(
    runtime: RuntimeAdapter, runner: Runner, reference: str
) -> str | None:
    """Ask the runtime for an image's content ID, or None if it has none."""
    result = runner(
        [runtime.executable, "image", "inspect", "--format", "{{.Id}}", reference]
    )
    if result.returncode != 0:
        return None
    image_id = (result.stdout or "").strip()
    return image_id if IMAGE_ID_RE.fullmatch(image_id) else None


def verify(
    kind: str,
    reference: str,
    store: ImageRecordStore,
    runtime: RuntimeAdapter | None = None,
    runner: Runner | None = None,
) -> ImageTrust:
    """Compare what is present against what we recorded building.

    Without a runtime to ask, the record is the only evidence there is, and it can
    only answer "was this ever built here".
    """
    entry = store.entry(kind)
    recorded_id = entry.get("image_id") if entry else None
    built_at = entry.get("built_at") if entry else None
    origin = entry.get("origin", "local_build") if entry else None
    release_version = entry.get("release_version") if entry else None
    if runtime is None or runner is None:
        return ImageTrust(
            kind,
            "trusted" if recorded_id else "unbuilt",
            reference,
            recorded_id,
            built_at,
            origin,
            release_version,
        )
    present = inspect_image_id(runtime, runner, reference)
    if recorded_id is None:
        # Never built here. If something is present under that name, it is not ours;
        # say so rather than reporting a plain "not built" and quietly replacing it.
        return ImageTrust(
            kind, "replaced" if present else "unbuilt", reference, None, None
        )
    if present is None:
        return ImageTrust(
            kind,
            "absent",
            reference,
            recorded_id,
            built_at,
            origin,
            release_version,
        )
    if present != recorded_id:
        return ImageTrust(
            kind,
            "replaced",
            reference,
            recorded_id,
            built_at,
            origin,
            release_version,
        )
    return ImageTrust(
        kind,
        "trusted",
        reference,
        recorded_id,
        built_at,
        origin,
        release_version,
    )


# --------------------------------------------------------------- containers

COMPOSE_PROJECT_LABELS = (
    "com.docker.compose.project",
    "io.podman.compose.project",
)


@dataclass(frozen=True)
class ContainerIdentity:
    """Whether the container answering to a name is the one TunnelBoard started.

    The same reasoning as the image, one level up. A container name is not a
    credential: anything that can reach the daemon can create `tunnelboard-<client>`.
    What settles it is the image the container is actually running, which is the
    ID required by this packaged release or recorded local build, plus the Compose
    project that owns it.

    This matters most for `exec`. The host answers an authentication challenge by
    piping the operator's credential into `docker exec tunnelboard-<client>`; doing that
    to somebody else's container would hand it over.
    """

    name: str
    state: str
    image_id: str | None = None

    @property
    def ours(self) -> bool:
        return self.state == "ours"

    @property
    def reason(self) -> str | None:
        if self.state == "ours":
            return None
        if self.state == "missing":
            return f"no container named {self.name} exists"
        # The fact, and only the fact. What follows from it — never inspected, never
        # sent a credential — is the same for every one of these states, so it is
        # stated once where it is shown rather than repeated into every reason.
        if self.state == "foreign_image":
            return (
                f"{self.name} is not using the driver image required by this "
                "TunnelBoard installation"
            )
        if self.state == "foreign_project":
            return f"{self.name} was not created by TunnelBoard"
        return f"{self.name} could not be identified"


def identify_container(
    name: str,
    labels: object,
    container_image_id: str | None,
    expected_image_id: str | None,
) -> ContainerIdentity:
    """Decide whether a running container may be trusted with this client."""
    if container_image_id is None:
        return ContainerIdentity(name, "missing")
    if expected_image_id is None or container_image_id != expected_image_id:
        return ContainerIdentity(name, "foreign_image", container_image_id)
    owned = isinstance(labels, dict) and any(
        labels.get(label) == name for label in COMPOSE_PROJECT_LABELS
    )
    if not owned:
        return ContainerIdentity(name, "foreign_project", container_image_id)
    return ContainerIdentity(name, "ours", container_image_id)
