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

import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Collection, Mapping, Sequence

from .app_paths import DEFAULT_PATHS
from .errors import TunnelBoardError
from .runtime import RuntimeAdapter


IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
LAYER_ID_RE = IMAGE_ID_RE
_BARE_IMAGE_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_image_id(value: object) -> str | None:
    """One spelling for a content ID: `sha256:` and 64 lowercase hex digits.

    Podman reports image and container image IDs as bare hex; Docker prefixes
    them. Both name the same digest, so a bare ID is read as a SHA-256 one.
    """
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if _BARE_IMAGE_ID_RE.fullmatch(candidate):
        candidate = f"sha256:{candidate}"
    return candidate if IMAGE_ID_RE.fullmatch(candidate) else None


RECORD_VERSION = 2
# The shared local image every driver runtime stage builds FROM. It is recorded in
# the same store as the drivers, under this key, and never started on its own.
BASE_IMAGE_KIND = "base"
# Built on the base like a driver and trusted the same way, but never a tunnel.
DIAGNOSTICS_IMAGE_KIND = "diagnostics"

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
    # The image content is the one recorded, but it was built on a base image
    # other than the one this machine trusts now. It is reported as replaced,
    # because it is no longer the trusted build, and rebuilt on the current base.
    stale_base: bool = False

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
        if self.state == "replaced" and self.stale_base:
            return (
                f"the {self.kind} image was built on another base image than the "
                "one TunnelBoard trusts now; it will be rebuilt rather than started"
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


_RECORD_LOCKS: dict[Path, threading.RLock] = {}
_RECORD_LOCKS_GUARD = threading.Lock()


@contextmanager
def _record_lock(path: Path):
    """Serialise read-modify-write of one record file across threads and processes."""
    with _RECORD_LOCKS_GUARD:
        lock = _RECORD_LOCKS.setdefault(path, threading.RLock())
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            import fcntl
        except ImportError:  # pragma: no cover - Windows: threads only
            yield
            return
        descriptor = os.open(
            path.with_name(f".{path.name}.lock"), os.O_RDWR | os.O_CREAT, 0o600
        )
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)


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
        for name in ("layers", "base_layers"):
            value = entry.get(name)
            if isinstance(value, str) and IMAGE_ID_RE.fullmatch(value):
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
        layers: str | None = None,
        base_layers: str | None = None,
    ) -> None:
        """Record one image.

        `layers` is the fingerprint of this image's own layers, recorded for the
        shared base. `base_layers` is the fingerprint of the base layers an image
        was built on. Fingerprints rather than image IDs, because a runtime that
        attaches build attestations gives every rebuild of an unchanged base a new
        image ID while its layers stay exactly the same.
        """
        image_id = normalize_image_id(image_id) or image_id
        if not IMAGE_ID_RE.fullmatch(image_id):
            raise TunnelBoardError(f"refusing to record an invalid image id: {image_id!r}")
        for name, value in (("layers", layers), ("base_layers", base_layers)):
            if value is not None and not IMAGE_ID_RE.fullmatch(value):
                raise TunnelBoardError(
                    f"refusing to record an invalid {name} fingerprint: {value!r}"
                )
        if origin not in {"local_build", "bundled_release"}:
            raise TunnelBoardError(f"refusing to record an invalid image origin: {origin!r}")
        if origin == "bundled_release" and (not release_version or not archive_sha256):
            raise TunnelBoardError("bundled image records require release provenance")
        record = {
            "image_id": image_id,
            "built_at": now or datetime.now(UTC).isoformat(),
            "origin": origin,
        }
        if release_version is not None:
            record["release_version"] = release_version
        if archive_sha256 is not None:
            record["archive_sha256"] = archive_sha256
        if layers is not None:
            record["layers"] = layers
        if base_layers is not None:
            record["base_layers"] = base_layers
        with _record_lock(self.path):
            images = self._read()
            images[kind] = record
            self._write(images)

    def forget(self, kind: str) -> None:
        with _record_lock(self.path):
            images = self._read()
            if images.pop(kind, None) is not None:
                self._write(images)

    def _write(self, images: dict[str, dict[str, str]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, name = tempfile.mkstemp(
            prefix=f".{self.path.name}.", dir=self.path.parent
        )
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(
                    json.dumps(
                        {"schema_version": RECORD_VERSION, "images": images},
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n"
                )
                stream.flush()
                os.fsync(stream.fileno())
            temporary.chmod(0o600)
            os.replace(temporary, self.path)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise


def record_store(project_root: Path) -> ImageRecordStore:
    """The record store of the data root that holds the configuration.

    Located only through `ApplicationPaths`, so an import and every later
    verification read the same store, including for a `--config` outside AppData.
    """
    return ImageRecordStore(replace(DEFAULT_PATHS, data_root=project_root).image_records)



def accepted_image_ids(
    kind: str,
    store: ImageRecordStore,
    release_image_ids: Mapping[str, str | Collection[str]] | None = None,
) -> frozenset[str]:
    """Every content ID this installation accepts for `kind`.

    A release can name two IDs for one image: the manifest digest a runtime with
    the containerd image store reports and the configuration digest a classic
    store reports after loading the same archive.
    """
    if release_image_ids is not None:
        selected = release_image_ids.get(kind)
        values = (selected,) if isinstance(selected, str) else tuple(selected or ())
        return frozenset(
            value for value in (normalize_image_id(item) for item in values) if value
        )
    recorded, _built_at = store.recorded(kind)
    return frozenset((recorded,)) if recorded else frozenset()


def expected_image_id(
    kind: str,
    store: ImageRecordStore,
    release_image_ids: Mapping[str, str | Collection[str]] | None = None,
) -> str | None:
    """Return the image ID this application installation requires.

    A packaged release carries its own immutable image IDs, so those are
    authoritative even before an explicit start imports the new archive. A source
    checkout has no release catalogue and continues to trust the last local build
    recorded on this machine.
    """
    if release_image_ids is not None:
        selected = release_image_ids.get(kind)
        first = selected if isinstance(selected, str) else next(iter(selected or ()), None)
        return normalize_image_id(first)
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
    return normalize_image_id(result.stdout or "")


def layers_fingerprint(layers: Sequence[str]) -> str:
    """One stable identifier for an ordered list of layer digests."""
    digest = hashlib.sha256("\n".join(layers).encode("ascii")).hexdigest()
    return f"sha256:{digest}"


def inspect_image_layers(
    runtime: RuntimeAdapter, runner: Runner, reference: str
) -> tuple[str, ...] | None:
    """Ask the runtime for an image's ordered layer digests, or None."""
    result = runner(runtime.image_layers_command(reference))
    if result.returncode != 0:
        return None
    try:
        layers = json.loads((result.stdout or "").strip())
    except json.JSONDecodeError:
        return None
    if not isinstance(layers, list) or not layers:
        return None
    normalized = tuple(normalize_image_id(layer) for layer in layers)
    if not all(normalized):
        return None
    return tuple(layer for layer in normalized if layer)


def _stale_base(
    entry: Mapping[str, str] | None,
    store: ImageRecordStore,
    base_kind: str | None,
) -> bool:
    """Whether a local build was made on a base other than the trusted one.

    The base is identified by its layers, which an unchanged rebuild reproduces
    exactly, not by its image ID, which build attestations make differ on every
    build. A bundled release image is pinned by its own content ID, which already
    covers every base layer, so only local builds carry this second condition.
    """
    if base_kind is None or entry is None:
        return False
    if entry.get("origin", "local_build") != "local_build":
        return False
    base = store.entry(base_kind)
    expected = base.get("layers") if base else None
    return expected is None or entry.get("base_layers") != expected


def verify(
    kind: str,
    reference: str,
    store: ImageRecordStore,
    runtime: RuntimeAdapter | None = None,
    runner: Runner | None = None,
    *,
    base_kind: str | None = BASE_IMAGE_KIND,
) -> ImageTrust:
    """Compare what is present against what we recorded building.

    Without a runtime to ask, the record is the only evidence there is, and it can
    only answer "was this ever built here".

    A locally built image is additionally trusted only while the base image it was
    built on is the base this machine currently trusts. Pass `base_kind=None` when
    verifying the base itself.
    """
    entry = store.entry(kind)
    recorded_id = entry.get("image_id") if entry else None
    built_at = entry.get("built_at") if entry else None
    origin = entry.get("origin", "local_build") if entry else None
    release_version = entry.get("release_version") if entry else None
    stale_base = _stale_base(entry, store, base_kind)
    if runtime is None or runner is None:
        return ImageTrust(
            kind,
            "replaced" if recorded_id and stale_base else "trusted" if recorded_id else "unbuilt",
            reference,
            recorded_id,
            built_at,
            origin,
            release_version,
            stale_base=bool(recorded_id) and stale_base,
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
    if stale_base:
        return ImageTrust(
            kind,
            "replaced",
            reference,
            recorded_id,
            built_at,
            origin,
            release_version,
            stale_base=True,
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
    expected_image_id: str | Collection[str] | None,
) -> ContainerIdentity:
    """Decide whether a running container may be trusted with this client.

    `expected_image_id` is the one ID, or the IDs, this installation accepts.
    """
    if container_image_id is None:
        return ContainerIdentity(name, "missing")
    container_image_id = normalize_image_id(container_image_id) or container_image_id
    if isinstance(expected_image_id, str):
        accepted = {normalize_image_id(expected_image_id)}
    else:
        accepted = {normalize_image_id(item) for item in expected_image_id or ()}
    accepted.discard(None)
    if container_image_id not in accepted:
        return ContainerIdentity(name, "foreign_image", container_image_id)
    owned = isinstance(labels, dict) and any(
        labels.get(label) == name for label in COMPOSE_PROJECT_LABELS
    )
    if not owned:
        return ContainerIdentity(name, "foreign_project", container_image_id)
    return ContainerIdentity(name, "ours", container_image_id)
