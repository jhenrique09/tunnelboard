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
from typing import Any, Callable, Mapping

from vpnhub_tunnel_contract import CONTRACT_VERSION, AuthMethod

from .errors import VpnHubError
from .images import ImageRecordStore, ImageTrust, inspect_image_id, verify
from .runtime import RuntimeAdapter


ROOT = Path(__file__).resolve().parent.parent
DRIVERS_ROOT = ROOT / "drivers"
IMAGES_ROOT = DRIVERS_ROOT / "images"
LOCAL_IMAGE_PREFIX = "vpnhub"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
BUILD_ARG_VALUE_RE = re.compile(r"^[A-Za-z0-9@:/._+-]{1,512}$")


@dataclass(frozen=True)
class DriverDescriptor:
    """One tunnel kind the host knows how to configure and run."""

    kind: str
    label: str
    description: str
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
    # Some field-based protocols need more than their control-plane transport
    # before they can report dynamic peers. Each entry reuses the resolved address
    # of endpoint_option and remains a narrow literal-IP firewall hole.
    additional_endpoint_transports: tuple[tuple[int, str], ...] = ()
    contract_version: str = CONTRACT_VERSION
    # Container requirements, documented per driver as the image contract demands.
    # They are rendered into Compose rather than granted broadly, so no driver ends
    # up privileged because another one needed something.
    capabilities_added: tuple[str, ...] = ("NET_ADMIN",)
    devices: tuple[str, ...] = ()
    device_cgroup_rules: tuple[str, ...] = ()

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
            "description": self.description,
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
        }


# The registry. Adding a kind means adding a record here and an image beside it.
DRIVERS: tuple[DriverDescriptor, ...] = (
    DriverDescriptor(
        kind="openvpn",
        label="OpenVPN",
        description=(
            "OpenVPN 2, driven over the client's own management interface. It is one "
            "binary that opens /dev/net/tun, so it runs with NET_ADMIN and nothing "
            "else — where OpenVPN 3 Linux is a desktop client whose D-Bus services "
            "need most of what the container template withholds. The image carries "
            "its own kill switch and SOCKS5 endpoint, so a connection is one "
            "container and no proxy sidecar."
        ),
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
        description=(
            "Fortinet SSL VPN through openfortivpn, which is the client that runs "
            "headless. It is configured by gateway fields rather than an imported "
            "profile, and it is the only Fortinet path that can complete a SAML "
            "sign-in from inside a container."
        ),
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
    ),
    DriverDescriptor(
        kind="pangolin",
        label="Pangolin",
        description=(
            "Pangolin private resources through the official, version-pinned CLI. "
            "Device authorization is completed in the browser and the WireGuard "
            "interface remains confined to the driver container behind the same "
            "kill switch and SOCKS5 contract as every other tunnel."
        ),
        auth_methods=(AuthMethod.DEVICE,),
        default_auth=AuthMethod.DEVICE,
        profile_suffix=None,
        image_directory="pangolin",
        required_options=("endpoint",),
        endpoint_option="endpoint",
        endpoint_is_url=True,
        # Olm must announce its NAT mapping to Gerbil before Pangolin will return
        # the peer configuration exposed by the status socket. The self-hosted
        # server's documented/default client hole-punch port is UDP 21820.
        additional_endpoint_transports=((21820, "udp"),),
        devices=("/dev/net/tun:/dev/net/tun",),
    ),
    DriverDescriptor(
        kind="azure",
        label="Azure VPN (Microsoft Entra ID)",
        description=(
            "Azure point-to-site with Entra ID sign-in, on released OpenVPN source "
            "with the control-channel buffer raised so the access token fits. No "
            "Microsoft code is involved: their Linux client is retired on 31 August "
            "2026 and this has no such date. If Entra ID is not required, switching "
            "the gateway to certificate authentication needs no driver at all."
        ),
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


def resolve_driver_kind(value: str | None) -> str:
    """Resolve a configured `driver` to a registered kind."""
    if not value:
        return DEFAULT_DRIVER
    if value in DRIVERS_BY_KIND:
        return value
    supported = ", ".join(sorted(DRIVERS_BY_KIND))
    raise VpnHubError(f"unknown tunnel driver {value!r}; supported: {supported}")


def driver_for(kind: str) -> DriverDescriptor:
    try:
        return DRIVERS_BY_KIND[resolve_driver_kind(kind)]
    except KeyError as error:  # pragma: no cover - resolve raises first
        raise VpnHubError(f"unknown tunnel driver: {kind}") from error


def parse_authentication(value: Any, kind: str, label: str) -> AuthMethod:
    """Reject a method outside the driver's declaration, even when the UI is bypassed."""
    driver = driver_for(kind)
    if value is None:
        return driver.default_auth
    try:
        method = AuthMethod(value)
    except (ValueError, TypeError) as error:
        raise VpnHubError(f"{label} is not a known authentication method: {value!r}") from error
    if not driver.supports(method):
        declared = ", ".join(sorted(item.value for item in driver.auth_methods))
        raise VpnHubError(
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


# Kept as the historical name while callers migrate.
ImagePins = ImageRecord


def local_image_reference(kind: str) -> str:
    """The tag a locally built driver image carries. Never a registry reference."""
    return f"{LOCAL_IMAGE_PREFIX}/{kind}:{CONTRACT_VERSION}"


def read_pins(driver: DriverDescriptor) -> ImageRecord:
    path = driver.image_path
    if path is None:
        raise VpnHubError(f"{driver.kind} does not build a local image")
    lock = path / "digests.lock"
    try:
        document = json.loads(lock.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise VpnHubError(f"missing image pin file: {lock}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VpnHubError(f"invalid JSON in {lock}: {error}") from error
    build_args = document.get("build_args", {})
    if not isinstance(build_args, dict):
        raise VpnHubError(f"{lock}: build_args must be a JSON object")
    for name, value in build_args.items():
        if value and not BUILD_ARG_VALUE_RE.fullmatch(str(value)):
            raise VpnHubError(f"{lock}: build argument {name} has an unsupported value")
    platforms = document.get("platforms", [])
    return ImageRecord(
        path=lock,
        kind=str(document.get("kind", driver.kind)),
        build_args={name: str(value or "") for name, value in build_args.items()},
        platforms=tuple(str(item) for item in platforms) if isinstance(platforms, list) else (),
    )



def build_command(
    driver: DriverDescriptor,
    runtime: RuntimeAdapter,
    record: ImageRecord,
    *,
    platform: str | None = None,
) -> list[str]:
    """Render the local image build. Argument array, never a shell string.

    Only build arguments the operator actually set are passed; the rest are left to
    the Dockerfile defaults.
    """
    if driver.image_path is None:
        raise VpnHubError(f"{driver.kind} does not build a local image")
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
        value = record.build_args[name]
        if value:
            command.extend(["--build-arg", f"{name}={value}"])
    command.append(str(DRIVERS_ROOT))
    return command


def build_local_image(
    driver: DriverDescriptor,
    runtime: RuntimeAdapter,
    runner,
    *,
    platform: str | None = None,
    probe=None,
    store: ImageRecordStore | None = None,
) -> str:
    """Build the image locally and record what it produced.

    The image is built here and never pulled or pushed, because it is not published.
    Version pinning is left to the operator: `digests.lock` can override any build
    argument, and an image built without overrides simply tracks upstream, which is
    the safer default for something rebuilt on demand on the machine that runs it.
    """
    if driver.image_path is None:
        raise VpnHubError(f"{driver.kind} uses a published image and is not built here")
    record = read_pins(driver)
    result = runner(build_command(driver, runtime, record, platform=platform))
    if result.returncode != 0:
        raise VpnHubError(
            (result.stderr or result.stdout or "the image build failed").strip()
        )
    reference = local_image_reference(driver.kind)
    inspect = probe or (lambda reference: inspect_image_id(runtime, runner, reference))
    digest = inspect(reference)
    if digest is None:
        raise VpnHubError(
            f"the build reported success but {reference} is not present in this runtime"
        )
    if store is not None:
        # The ID of what was just built. Every later check compares against it, so
        # an image wearing this tag that we did not build is never started.
        store.record(driver.kind, digest)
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
            "unavailable_reason": self.reason,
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
