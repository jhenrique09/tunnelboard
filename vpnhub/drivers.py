"""The host-side driver registry.

`VPN_TYPE_PROFILE_SUFFIX` used to be a one-entry map from a tunnel type to the
profile extension it required. This is that map grown up: a kind now carries its
label, its profile requirement, the authentication methods its image can perform,
and where its image comes from. `SUPPORTED_VPN_TYPES` is still derived from it, so
nothing that reads the old name breaks.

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
    external_image: str | None = None
    required_options: tuple[str, ...] = ()
    experimental: bool = False
    legacy: bool = False
    legacy_type: str | None = None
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
            "experimental": self.experimental,
            "legacy": self.legacy,
            "publishable": self.publishable,
            "contract_version": self.contract_version,
            "legacy_type": self.legacy_type,
            "capabilities_added": list(self.capabilities_added),
            "devices": list(self.devices),
            "device_cgroup_rules": list(self.device_cgroup_rules),
        }


# The registry. Adding a kind means adding a record here and an image beside it.
DRIVERS: tuple[DriverDescriptor, ...] = (
    DriverDescriptor(
        kind="gluetun-openvpn",
        label="OpenVPN (legacy Gluetun)",
        description=(
            "The original implementation: Gluetun owns the tunnel and a separate "
            "SOCKS5 sidecar publishes the endpoint. Kept so connections that work "
            "today keep working; nothing new is built on it."
        ),
        auth_methods=(AuthMethod.PASSWORD, AuthMethod.CERTIFICATE),
        default_auth=AuthMethod.PASSWORD,
        profile_suffix=".ovpn",
        profile_format="openvpn",
        external_image="gluetun",
        legacy=True,
        legacy_type="openvpn",
        devices=("/dev/net/tun:/dev/net/tun",),
    ),
    DriverDescriptor(
        kind="openvpn3-linux",
        label="OpenVPN",
        description=(
            "The official OpenVPN 3 Linux client, driven through its D-Bus services. "
            "The image carries its own kill switch and SOCKS5 endpoint, so it needs "
            "neither Gluetun nor a proxy sidecar."
        ),
        auth_methods=(AuthMethod.PASSWORD, AuthMethod.CERTIFICATE, AuthMethod.OTP),
        default_auth=AuthMethod.PASSWORD,
        profile_suffix=".ovpn",
        profile_format="openvpn",
        image_directory="openvpn3-linux",
        experimental=True,
        devices=("/dev/net/tun:/dev/net/tun",),
    ),
    DriverDescriptor(
        kind="fortinet-openfortivpn",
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
        image_directory="openfortivpn",
        required_options=("gateway",),
        experimental=True,
        # No image ships /dev/ppp and the runtime denies the major even once the
        # node exists, so the driver creates the node with MKNOD and the operator
        # grants the device cgroup rule. Neither is privileged mode.
        capabilities_added=("NET_ADMIN", "MKNOD"),
        device_cgroup_rules=("c 108:* rmw",),
    ),
    DriverDescriptor(
        kind="azure-openvpn",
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
        image_directory="azure-openvpn",
        experimental=True,
        devices=("/dev/net/tun:/dev/net/tun",),
    ),
)

DRIVERS_BY_KIND: dict[str, DriverDescriptor] = {
    driver.kind: driver for driver in DRIVERS
}
# Legacy `type` values from clients.json map onto a kind. This is the migration
# path the contract section describes: accept both, treat `driver` as the truth.
LEGACY_TYPE_ALIASES: dict[str, str] = {
    driver.legacy_type: driver.kind for driver in DRIVERS if driver.legacy_type
}
DEFAULT_DRIVER = "gluetun-openvpn"

# Derived, so every existing reader keeps working while the registry grows.
VPN_TYPE_PROFILE_SUFFIX: dict[str, str] = {
    driver.kind: driver.profile_suffix
    for driver in DRIVERS
    if driver.profile_suffix
}
VPN_TYPE_LABELS: dict[str, str] = {driver.kind: driver.label for driver in DRIVERS}
SUPPORTED_VPN_TYPES: tuple[str, ...] = tuple(driver.kind for driver in DRIVERS)


def resolve_driver_kind(value: str | None) -> str:
    """Map a configured `driver` or a legacy `type` onto a registered kind."""
    if not value:
        return DEFAULT_DRIVER
    if value in DRIVERS_BY_KIND:
        return value
    alias = LEGACY_TYPE_ALIASES.get(value)
    if alias:
        return alias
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
    image_digest: str | None
    built_at: str | None

    @property
    def overrides(self) -> tuple[str, ...]:
        """The build arguments this machine actually pins, if any."""
        return tuple(sorted(name for name, value in self.build_args.items() if value))

    @property
    def built(self) -> bool:
        return bool(self.image_digest)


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
    local = document.get("local_build", {})
    if not isinstance(local, dict):
        raise VpnHubError(f"{lock}: local_build must be a JSON object")
    digest = local.get("image_digest")
    if digest is not None and not DIGEST_RE.fullmatch(str(digest)):
        raise VpnHubError(f"{lock}: local_build.image_digest is not a sha256 digest")
    platforms = document.get("platforms", [])
    return ImageRecord(
        path=lock,
        kind=str(document.get("kind", driver.kind)),
        build_args={name: str(value or "") for name, value in build_args.items()},
        platforms=tuple(str(item) for item in platforms) if isinstance(platforms, list) else (),
        image_digest=str(digest) if digest else None,
        built_at=str(local["built_at"]) if local.get("built_at") else None,
    )


def record_local_build(driver: DriverDescriptor, digest: str, *, now: str | None = None) -> None:
    """Write back the digest and time of the build that just ran.

    This is not a supply-chain pin. It is how the host answers "has this image been
    built on this machine", so a driver that was never built is reported as
    unavailable with the command that fixes it instead of failing at start time.
    """
    if not DIGEST_RE.fullmatch(digest):
        raise VpnHubError(f"refusing to record an invalid image digest: {digest!r}")
    pins = read_pins(driver)
    document = json.loads(pins.path.read_text(encoding="utf-8"))
    document["local_build"] = {
        "image_digest": digest,
        "built_at": now or datetime.now(UTC).isoformat(),
    }
    temporary = pins.path.with_name(f".{pins.path.name}.vpnhub-{os.getpid()}")
    try:
        temporary.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        os.replace(temporary, pins.path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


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
    probe: ImageProbe | None = None,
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
    inspect = probe or image_probe(runtime, runner)
    digest = inspect(reference)
    if digest is None:
        raise VpnHubError(
            f"the build reported success but {reference} is not present in this runtime"
        )
    record_local_build(driver, digest)
    return digest


@dataclass(frozen=True)
class DriverAvailability:
    """Why a registered driver can or cannot be selected right now."""

    kind: str
    available: bool
    reason: str | None
    image: str | None = None
    image_digest: str | None = None
    built_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "unavailable_reason": self.reason,
            "image": self.image,
            "image_digest": self.image_digest,
            "built_at": self.built_at,
        }


ImageProbe = Callable[[str], str | None]


def image_probe(runtime: RuntimeAdapter, runner) -> ImageProbe:
    """Return a probe that reports a local image's digest, or None if absent."""

    def probe(reference: str) -> str | None:
        result = runner(
            [runtime.executable, "image", "inspect", "--format", "{{.Id}}", reference]
        )
        if result.returncode != 0:
            return None
        digest = (result.stdout or "").strip()
        return digest if DIGEST_RE.fullmatch(digest) else None

    return probe


def availability(
    driver: DriverDescriptor, *, probe: ImageProbe | None = None
) -> DriverAvailability:
    """Compute selectability from the pins and, when offered, the local runtime.

    A driver whose image is missing is listed as unavailable *with a reason*, not
    hidden, so an operator learns why a type cannot be used instead of wondering
    where it went.
    """
    if driver.image_path is None:
        return DriverAvailability(driver.kind, True, None, image=driver.external_image)
    try:
        record = read_pins(driver)
    except VpnHubError as error:
        return DriverAvailability(driver.kind, False, str(error))
    reference = local_image_reference(driver.kind)
    unbuilt = DriverAvailability(
        driver.kind,
        False,
        f"the {driver.kind} image has not been built on this machine yet. "
        f"Build it with: python3 vpn.py drivers build {driver.kind}",
        image=reference,
    )
    if probe is None:
        # No runtime to ask, so the recorded build is the only evidence there is.
        return (
            DriverAvailability(
                driver.kind,
                True,
                None,
                image=reference,
                image_digest=record.image_digest,
                built_at=record.built_at,
            )
            if record.built
            else unbuilt
        )
    present = probe(reference)
    if present is None:
        if record.built:
            # It was built here once and is gone now, which is a different problem
            # from never having been built and deserves a different sentence.
            return DriverAvailability(
                driver.kind,
                False,
                f"the {driver.kind} image was built here on {record.built_at} but is "
                "no longer present in this container runtime. Build it again with: "
                f"python3 vpn.py drivers build {driver.kind}",
                image=reference,
                built_at=record.built_at,
            )
        return unbuilt
    # The image is really there, which is what decides this. A digest that differs
    # from the recorded one only means it was built by some other route, and
    # refusing that would be a trap rather than a protection.
    return DriverAvailability(
        driver.kind,
        True,
        None,
        image=reference,
        image_digest=present,
        built_at=record.built_at,
    )


def catalogue(*, probe: ImageProbe | None = None) -> list[dict[str, Any]]:
    """The payload behind `GET /api/v1/drivers`, capabilities inline."""
    return [
        {**driver.to_dict(), **availability(driver, probe=probe).to_dict()}
        for driver in DRIVERS
    ]


def selectable_kinds(*, probe: ImageProbe | None = None) -> tuple[str, ...]:
    return tuple(
        driver.kind for driver in DRIVERS if availability(driver, probe=probe).available
    )
