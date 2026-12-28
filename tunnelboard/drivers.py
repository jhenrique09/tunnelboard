# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The host-side driver registry.

One record per tunnel kind, carrying its label, its profile requirement, the
authentication methods its image can perform, and where that image comes from.
Everything the API, the wizard and the CLI show about a driver is derived from here.

This module knows about images and pins. It never imports the agent or a plugin:
the host talks to a driver only through the versioned command and JSON contract.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from tunnelboard_tunnel_contract import CONTRACT_VERSION, AuthMethod

from .errors import TunnelBoardError
from .images import (
    BASE_IMAGE_KIND,
    DIAGNOSTICS_IMAGE_KIND,
    ImageRecordStore,
    ImageTrust,
    inspect_image_id,
    inspect_image_layers,
    layers_fingerprint,
    verify,
)
from .runtime import RuntimeAdapter


ROOT = Path(__file__).resolve().parent.parent
DRIVERS_ROOT = ROOT / "drivers"
IMAGES_ROOT = DRIVERS_ROOT / "images"
LOCAL_IMAGE_PREFIX = "tunnelboard"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
BUILD_ARG_VALUE_RE = re.compile(r"^[A-Za-z0-9@:/._+-]{1,512}$")
# The build argument that names the shared base. The host always sets it to the
# local base reference it has just verified, so no lock file may override it.
BASE_BUILD_ARG = "TUNNELBOARD_BASE"
RESERVED_BUILD_ARGS = frozenset({BASE_BUILD_ARG})


@dataclass(frozen=True)
class DriverDescriptor:
    """One tunnel kind the host knows how to configure and run."""

    kind: str
    label: str
    description_code: str
    auth_methods: tuple[AuthMethod, ...]
    default_auth: AuthMethod
    profile_suffix: str | None = None
    # Which shape the imported profile has, so the host knows how to read an
    # endpoint out of it without branching on the driver name. "openvpn" is an
    # .ovpn the host also normalises; "azure" is a vendor XML the driver converts;
    # None means the connection is described by fields instead.
    profile_format: str | None = None
    image_directory: str | None = None
    required_options: tuple[str, ...] = ()
    # Field-based drivers declare where their public bootstrap endpoint lives.
    endpoint_option: str | None = None
    endpoint_is_url: bool = False
    endpoint_default_port: int = 443
    contract_version: str = CONTRACT_VERSION
    # Container requirements, documented per driver as the image contract demands.
    # They are rendered into Compose rather than granted broadly, so no driver ends
    # up privileged because another one needed something. NET_RAW is not among
    # them: only the separate diagnostics container needs it, for ICMP.
    capabilities_added: tuple[str, ...] = ("NET_ADMIN",)
    devices: tuple[str, ...] = ()
    device_cgroup_rules: tuple[str, ...] = ()
    # Kernel modules the container cannot load itself. Most kernels load them on
    # first use; WSL refuses that to a process without CAP_SYS_MODULE.
    kernel_modules: tuple[str, ...] = ()
    # Persist only vendor session state that is explicitly reviewed. Compose uses
    # a root-owned named volume so credentials never enter generated files.
    persistent_state: bool = False
    # Whether the tunnel's transport peer is learned only after the driver starts,
    # such as a WireGuard peer handed out by a control plane. The host cannot know
    # that address in advance, so it can never keep it outside the host TUN.
    transport_discovered_at_runtime: bool = False

    @property
    def needs_profile(self) -> bool:
        """Whether this driver is configured by an imported file at all.

        OpenVPN and Azure bring a profile; a Fortinet gateway is described by
        fields. The wizard renders from this rather than assuming every VPN is a
        file upload.
        """
        return self.profile_suffix is not None

    @property
    def normalises_openvpn_profile(self) -> bool:
        """Whether the host rewrites this driver's profile before each start.

        Only for an actual `.ovpn`. An Azure profile is vendor XML that its own
        driver converts inside the container, and running an OpenVPN normaliser
        over it would be nonsense.
        """
        return self.profile_format == "openvpn"

    @property
    def publishable(self) -> bool:
        """A packaging fact the host knows before it starts anything.

        Locally built images are never pulled and never pushed, so the registry
        answers this rather than the driver declaring it.
        """
        return self.image_directory is None

    @property
    def image_path(self) -> Path | None:
        return IMAGES_ROOT / self.image_directory if self.image_directory else None

    def supports(self, method: AuthMethod) -> bool:
        return method in self.auth_methods

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "description_code": self.description_code,
            "profile_suffix": self.profile_suffix,
            "profile_format": self.profile_format,
            "needs_profile": self.needs_profile,
            "auth_methods": [method.value for method in self.auth_methods],
            "default_auth": self.default_auth.value,
            "required_options": list(self.required_options),
            "publishable": self.publishable,
            "contract_version": self.contract_version,
            "capabilities_added": list(self.capabilities_added),
            "devices": list(self.devices),
            "device_cgroup_rules": list(self.device_cgroup_rules),
            "persistent_state": self.persistent_state,
        }


# The registry. Adding a kind means adding a record here and an image beside it.
DRIVERS: tuple[DriverDescriptor, ...] = (
    DriverDescriptor(
        kind="openvpn",
        label="OpenVPN",
        description_code="driver.openvpn.description",
        auth_methods=(AuthMethod.PASSWORD, AuthMethod.CERTIFICATE, AuthMethod.OTP),
        default_auth=AuthMethod.PASSWORD,
        profile_suffix=".ovpn",
        profile_format="openvpn",
        image_directory="openvpn",
        devices=("/dev/net/tun:/dev/net/tun",),
    ),
    DriverDescriptor(
        kind="fortinet",
        label="Fortinet SSL VPN",
        description_code="driver.fortinet.description",
        auth_methods=(AuthMethod.PASSWORD, AuthMethod.OTP, AuthMethod.SAML),
        default_auth=AuthMethod.PASSWORD,
        profile_suffix=None,
        image_directory="fortinet",
        required_options=("gateway",),
        endpoint_option="gateway",
        # No image ships /dev/ppp and the runtime denies the major even once the
        # node exists, so the driver creates the node with MKNOD and the operator
        # grants the device cgroup rule. Neither is privileged mode.
        capabilities_added=("NET_ADMIN", "MKNOD"),
        device_cgroup_rules=("c 108:* rmw",),
        kernel_modules=("ppp_async",),
    ),
    DriverDescriptor(
        kind="pangolin",
        label="Pangolin",
        description_code="driver.pangolin.description",
        auth_methods=(AuthMethod.DEVICE,),
        default_auth=AuthMethod.DEVICE,
        profile_suffix=None,
        image_directory="pangolin",
        required_options=("endpoint",),
        endpoint_option="endpoint",
        endpoint_is_url=True,
        devices=("/dev/net/tun:/dev/net/tun",),
        persistent_state=True,
        transport_discovered_at_runtime=True,
    ),
    DriverDescriptor(
        kind="azure",
        label="Azure VPN (Microsoft Entra ID)",
        description_code="driver.azure.description",
        auth_methods=(AuthMethod.OIDC,),
        default_auth=AuthMethod.OIDC,
        # The Azure client configuration package's azurevpnconfig.xml, imported as
        # it is downloaded. The driver derives the OpenVPN profile from it.
        profile_suffix=".xml",
        profile_format="azure",
        image_directory="azure",
        devices=("/dev/net/tun:/dev/net/tun",),
    ),
)

DRIVERS_BY_KIND: dict[str, DriverDescriptor] = {
    driver.kind: driver for driver in DRIVERS
}
DEFAULT_DRIVER = "openvpn"
SUPPORTED_DRIVERS: tuple[str, ...] = tuple(driver.kind for driver in DRIVERS)
# Every image a packaged release carries and records. The base is not listed: its
# layers travel inside the others and it is never started.
RELEASE_IMAGE_KINDS: tuple[str, ...] = (*SUPPORTED_DRIVERS, DIAGNOSTICS_IMAGE_KIND)


def resolve_driver_kind(value: str | None) -> str:
    """Resolve a configured `driver` to a registered kind."""
    if not value:
        return DEFAULT_DRIVER
    if value in DRIVERS_BY_KIND:
        return value
    supported = ", ".join(sorted(DRIVERS_BY_KIND))
    raise TunnelBoardError(f"unknown tunnel driver {value!r}; supported: {supported}")


def driver_for(kind: str) -> DriverDescriptor:
    try:
        return DRIVERS_BY_KIND[resolve_driver_kind(kind)]
    except KeyError as error:  # pragma: no cover - resolve raises first
        raise TunnelBoardError(f"unknown tunnel driver: {kind}") from error


def parse_authentication(value: Any, kind: str, label: str) -> AuthMethod:
    """Reject a method outside the driver's declaration, even when the UI is bypassed."""
    driver = driver_for(kind)
    if value is None:
        return driver.default_auth
    try:
        method = AuthMethod(value)
    except (ValueError, TypeError) as error:
        raise TunnelBoardError(f"{label} is not a known authentication method: {value!r}") from error
    if not driver.supports(method):
        declared = ", ".join(sorted(item.value for item in driver.auth_methods))
        raise TunnelBoardError(
            f"{label} is {method.value}, which {driver.kind} cannot perform; "
            f"it declares: {declared}"
        )
    return method


# --------------------------------------------------------------------- images


@dataclass(frozen=True)
class ImageRecord:
    """What is known locally about one driver image.

    Two different things live here and only one of them costs the operator
    anything. `local_build` records what the last build produced and is written
    automatically. `build_args` are optional overrides: leave them empty and the
    image follows its Dockerfile defaults, which for a locally built image is
    usually what you want — pinning the base image digest means deliberately
    building on a base that no longer has this week's security fixes.
    """

    path: Path
    kind: str
    build_args: Mapping[str, str]
    platforms: tuple[str, ...]

    @property
    def overrides(self) -> tuple[str, ...]:
        """The build arguments this machine actually pins, if any."""
        return tuple(sorted(name for name, value in self.build_args.items() if value))


class LocalImage(Protocol):
    """Anything built from one directory under `drivers/images/`."""

    @property
    def kind(self) -> str: ...

    @property
    def image_path(self) -> Path | None: ...

    @property
    def contract_version(self) -> str: ...


@dataclass(frozen=True)
class SupportImage:
    """A local image that is not a driver: built here, never started as a tunnel."""

    kind: str
    image_directory: str
    contract_version: str = CONTRACT_VERSION

    @property
    def image_path(self) -> Path:
        return IMAGES_ROOT / self.image_directory


# Every driver runtime stage builds FROM this image. It carries the distribution,
# the interpreter, the kill-switch tooling, the contract and the agent once.
BASE_IMAGE = SupportImage(BASE_IMAGE_KIND, "base")
# The operator's network tools. Built on the same base, together with the driver
# images, and run beside a connected driver rather than inside it.
DIAGNOSTICS_IMAGE = SupportImage(DIAGNOSTICS_IMAGE_KIND, "diagnostics")


@dataclass(frozen=True)
class BaseImage:
    """The base image as it was verified immediately after its build."""

    reference: str
    image_id: str
    layers: tuple[str, ...]


def local_image_reference(kind: str) -> str:
    """The tag a locally built driver image carries. Never a registry reference."""
    return f"{LOCAL_IMAGE_PREFIX}/{kind}:{CONTRACT_VERSION}"


def base_image_reference() -> str:
    return local_image_reference(BASE_IMAGE.kind)


def diagnostics_image_reference() -> str:
    return local_image_reference(DIAGNOSTICS_IMAGE.kind)


def read_pins(driver: LocalImage) -> ImageRecord:
    path = driver.image_path
    if path is None:
        raise TunnelBoardError(f"{driver.kind} does not build a local image")
    lock = path / "digests.lock"
    try:
        document = json.loads(lock.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise TunnelBoardError(f"missing image pin file: {lock}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise TunnelBoardError(f"invalid JSON in {lock}: {error}") from error
    build_args = document.get("build_args", {})
    if not isinstance(build_args, dict):
        raise TunnelBoardError(f"{lock}: build_args must be a JSON object")
    for name, value in build_args.items():
        if name in RESERVED_BUILD_ARGS:
            raise TunnelBoardError(
                f"{lock}: build argument {name} is set by TunnelBoard and cannot be overridden"
            )
        if value and not BUILD_ARG_VALUE_RE.fullmatch(str(value)):
            raise TunnelBoardError(f"{lock}: build argument {name} has an unsupported value")
    platforms = document.get("platforms", [])
    return ImageRecord(
        path=lock,
        kind=str(document.get("kind", driver.kind)),
        build_args={name: str(value or "") for name, value in build_args.items()},
        platforms=tuple(str(item) for item in platforms) if isinstance(platforms, list) else (),
    )



def build_command(
    driver: LocalImage,
    runtime: RuntimeAdapter,
    record: ImageRecord,
    *,
    platform: str | None = None,
    base: BaseImage | None = None,
) -> list[str]:
    """Render the local image build. Argument array, never a shell string.

    Only build arguments the operator actually set are passed; the rest are left to
    the Dockerfile defaults. An image built on the shared base is always told which
    base to use, and that reference is the one just verified by content ID.
    """
    if driver.image_path is None:
        raise TunnelBoardError(f"{driver.kind} does not build a local image")
    command = [
        runtime.executable,
        "build",
        "--file",
        str(driver.image_path / "Dockerfile"),
        "--tag",
        local_image_reference(driver.kind),
    ]
    if platform:
        command.extend(["--platform", platform])
    for name in sorted(record.build_args):
        if name in RESERVED_BUILD_ARGS:
            raise TunnelBoardError(f"build argument {name} cannot be overridden")
        value = record.build_args[name]
        if value:
            command.extend(["--build-arg", f"{name}={value}"])
    if base is not None:
        command.extend(["--build-arg", f"{BASE_BUILD_ARG}={base.reference}"])
        if runtime.kind == "podman":
            # Every FROM in an image built on the base names the base, so Podman can
            # be told outright never to consult a registry for it. Docker has no such
            # switch; there the presence check before the build and the layer check
            # after it are what keep a registry image out.
            command.append("--pull=never")
    command.append(str(DRIVERS_ROOT))
    return command


def _build_failure(result) -> TunnelBoardError:
    return TunnelBoardError((result.stderr or result.stdout or "the image build failed").strip())


def build_base_image(
    runtime: RuntimeAdapter,
    runner,
    *,
    platform: str | None = None,
    probe=None,
    layers=None,
    store: ImageRecordStore | None = None,
) -> BaseImage:
    """Build the shared base and record the content ID it produced.

    Every driver build runs this first. The runtime's build cache makes an unchanged
    base a cache hit with the same layers, so the drivers already built on it stay
    trusted even when build attestations give the rebuilt base a new image ID; a
    changed base has different layers, and every driver built on the old one is
    rebuilt the next time it is needed.
    """
    record = read_pins(BASE_IMAGE)
    result = runner(build_command(BASE_IMAGE, runtime, record, platform=platform))
    if result.returncode != 0:
        raise _build_failure(result)
    reference = base_image_reference()
    inspect = probe or (lambda value: inspect_image_id(runtime, runner, value))
    read_layers = layers or (lambda value: inspect_image_layers(runtime, runner, value))
    image_id = inspect(reference)
    base_layers = read_layers(reference) if image_id is not None else None
    if image_id is None or not base_layers:
        raise TunnelBoardError(
            f"the build reported success but {reference} is not present in this runtime"
        )
    if store is not None:
        store.record(BASE_IMAGE.kind, image_id, layers=layers_fingerprint(base_layers))
    return BaseImage(reference, image_id, tuple(base_layers))


def build_local_image(
    driver: LocalImage,
    runtime: RuntimeAdapter,
    runner,
    *,
    platform: str | None = None,
    probe=None,
    layers=None,
    store: ImageRecordStore | None = None,
    base: BaseImage | None = None,
) -> str:
    """Build the image locally on the verified shared base and record what it produced.

    The image is built here and never pulled or pushed, because it is not published.
    Version pinning is left to the operator: `digests.lock` can override any build
    argument, and an image built without overrides simply tracks upstream, which is
    the safer default for something rebuilt on demand on the machine that runs it.

    The base is built (or, when the caller already built it, re-verified) first.
    A container runtime resolves a FROM reference it does not have locally from a
    registry, so this refuses to start the driver build unless exactly the base just
    verified is present, and afterwards refuses to record a driver whose layers do
    not begin with that base's layers.
    """
    if driver.image_path is None:
        raise TunnelBoardError(f"{driver.kind} uses a published image and is not built here")
    record = read_pins(driver)
    inspect = probe or (lambda reference: inspect_image_id(runtime, runner, reference))
    read_layers = layers or (lambda reference: inspect_image_layers(runtime, runner, reference))
    if base is None:
        base = build_base_image(
            runtime,
            runner,
            platform=platform,
            probe=inspect,
            layers=read_layers,
            store=store,
        )
    present_base = inspect(base.reference)
    if present_base != base.image_id:
        # Missing or replaced since it was verified. Building now would let the
        # runtime resolve the reference from a registry or use someone else's image.
        raise TunnelBoardError(
            f"the base image {base.reference} is missing or is not the one TunnelBoard "
            "built; refusing to build a driver on it"
        )
    result = runner(build_command(driver, runtime, record, platform=platform, base=base))
    if result.returncode != 0:
        raise _build_failure(result)
    reference = local_image_reference(driver.kind)
    digest = inspect(reference)
    if digest is None:
        raise TunnelBoardError(
            f"the build reported success but {reference} is not present in this runtime"
        )
    driver_layers = read_layers(reference)
    if not driver_layers or tuple(driver_layers[: len(base.layers)]) != base.layers:
        raise TunnelBoardError(
            f"{reference} was not built on the verified base image {base.reference}; "
            "it will not be trusted"
        )
    if store is not None:
        # The ID of what was just built, and the layers of the base under it. Every
        # later check compares against both, so an image wearing this tag that we did
        # not build, or one built on another base, is never started.
        store.record(driver.kind, digest, base_layers=layers_fingerprint(base.layers))
    return digest


@dataclass(frozen=True)
class DriverAvailability:
    """Where a driver's image comes from. Whether it can be trusted is `trust()`."""

    kind: str
    available: bool
    reason: str | None
    image: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "unavailable_reason_code": (
                "driver.unavailable" if self.reason is not None else None
            ),
            "unavailable_reason_arguments": {},
            "unavailable_fallback": self.reason,
            "image": self.image,
        }


def trust(
    driver: DriverDescriptor,
    store: ImageRecordStore,
    runtime: RuntimeAdapter | None = None,
    runner=None,
) -> ImageTrust:
    """Whether this driver's image is the one this machine built."""
    return verify(driver.kind, local_image_reference(driver.kind), store, runtime, runner)


def availability(driver: DriverDescriptor) -> DriverAvailability:
    """Every registered driver is selectable; a missing image is built on start."""
    return DriverAvailability(
        driver.kind,
        True,
        None,
        local_image_reference(driver.kind) if driver.image_path else None,
    )


def catalogue() -> list[dict[str, Any]]:
    """The payload behind `GET /api/v1/drivers`, capabilities inline."""
    return [
        {**driver.to_dict(), **availability(driver).to_dict()} for driver in DRIVERS
    ]
