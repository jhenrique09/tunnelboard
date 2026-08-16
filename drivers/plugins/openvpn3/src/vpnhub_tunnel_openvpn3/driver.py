"""The official OpenVPN 3 Linux client, driven through its D-Bus services.

The client is a set of privilege-separated backend services controlled over
D-Bus, and the Python module shipped with it is the supported way to speak to
them. That module is used here deliberately: parsing `openvpn3` command output
would make human-readable text the control protocol, which the contract forbids
and which breaks silently on any release that rewords a line.

D-Bus stays inside the container. It is never published to the host or the LAN.
"""

from __future__ import annotations

import asyncio
import ipaddress
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from vpnhub_tunnel_agent.plugin import (
    PluginContext,
    TunnelPlugin,
    VendorState,
    new_challenge_id,
)
from vpnhub_tunnel_agent.supervise import SupervisedProcess
from vpnhub_tunnel_contract import (
    CONFIG_MOUNT,
    AuthMethod,
    Challenge,
    ChallengeResponse,
    DriverConfig,
    ErrorCode,
    TunnelState,
    ValidationWarning,
)


KIND = "openvpn3-linux"
DBUS_SYSTEM_DIRECTORY = "/run/dbus"
DBUS_SYSTEM_SOCKET = f"{DBUS_SYSTEM_DIRECTORY}/system_bus_socket"
BUS_READY_TIMEOUT = 15.0

# OpenVPN 3 Linux supports routed TUN profiles only. Rejecting the rest before a
# container starts turns an obscure backend failure into a configuration error.
UNSUPPORTED_DEVICE_MODES = {"tap"}

# Variable names the backend uses for its credential slots. Mapping them to the
# response fields the host already speaks keeps the vendor vocabulary inside this
# module.
SLOT_FIELDS = {
    "username": "username",
    "password": "password",
    "static_challenge": "otp",
    "dynamic_challenge": "otp",
}


class Openvpn3Plugin(TunnelPlugin):
    """One OpenVPN 3 session, imported ephemerally and torn down with the container."""

    kind = KIND
    auth_methods = (AuthMethod.PASSWORD, AuthMethod.CERTIFICATE, AuthMethod.OTP)

    def __init__(self, context: PluginContext) -> None:
        super().__init__(context)
        self._session: Any = None
        self._config_object: Any = None
        self._modules: Any = None
        self._device: str | None = None
        self._challenge: Challenge | None = None
        self._pending_slots: list[Any] = []
        self._failure: tuple[ErrorCode, str] | None = None
        self._connect_started = False
        self._bus: SupervisedProcess | None = None

    # ------------------------------------------------------------- validation

    @classmethod
    def validate(cls, config: DriverConfig) -> Sequence[ValidationWarning]:
        super().validate(config)
        warnings: list[ValidationWarning] = []
        profile = config.require_option("profile")
        if not isinstance(profile, str) or "/" in profile or profile.startswith("."):
            raise ValueError("options.profile must be a plain file name")
        if config.option("dco", False) and not config.option("dco_verified", False):
            # DCO is optional and off by default; enabling it without the deep probe
            # having confirmed a compatible kernel module is how a tunnel silently
            # fails to come up.
            warnings.append(
                ValidationWarning(
                    "dco_unverified",
                    "data channel offload is requested but the runtime kernel module "
                    "was not verified; the driver will start without it",
                )
            )
        return warnings

    async def prepare(self) -> None:
        """Read and check the profile, then bring up the bus the backend needs."""
        text = self._profile_text()
        for warning in inspect_profile(text):
            self.context.log(warning.message)
        await self._start_system_bus()

    async def _start_system_bus(self) -> None:
        """Run the system bus in the foreground, supervised, and reaped by us.

        `--nofork` is not a preference. A daemonising bus reparents itself to the
        agent, which is PID 1, and a supervisor that then fails to reap it leaves a
        defunct process that still looks alive — the exact trap the FortiClient
        spike spent a day inside.
        """
        if self._bus is not None:
            return
        Path(DBUS_SYSTEM_DIRECTORY).mkdir(parents=True, exist_ok=True)
        self._bus = SupervisedProcess(
            [
                "dbus-daemon",
                "--system",
                "--nofork",
                "--nopidfile",
                f"--address=unix:path={DBUS_SYSTEM_SOCKET}",
            ],
            on_line=self.context.log,
        )
        await self._bus.start()
        for _ in range(int(BUS_READY_TIMEOUT * 10)):
            if Path(DBUS_SYSTEM_SOCKET).exists():
                self.context.log("system bus is up; OpenVPN 3 services can activate")
                return
            if not self._bus.running:
                raise ValueError("the D-Bus system daemon exited before it was ready")
            await asyncio.sleep(0.1)
        raise ValueError("the D-Bus system daemon did not become ready in time")

    def _profile_path(self) -> Path:
        return Path(CONFIG_MOUNT) / str(self.context.config.require_option("profile"))

    def _profile_text(self) -> str:
        path = self._profile_path()
        try:
            return path.read_text(encoding="utf-8-sig")
        except FileNotFoundError as error:
            raise ValueError(f"the OpenVPN profile is not mounted at {path}") from error
        except UnicodeDecodeError as error:
            raise ValueError("the OpenVPN profile must be UTF-8 text") from error

    # ------------------------------------------------------------------ start

    async def start(self) -> None:
        self._modules = await asyncio.to_thread(_load_openvpn3)
        text = self._profile_text()
        await asyncio.to_thread(self._import_and_connect, text)

    def _import_and_connect(self, profile: str) -> None:
        """Import ephemerally and open the session. Runs off the event loop."""
        modules = self._modules
        bus = modules.system_bus()
        config_manager = modules.openvpn3.ConfigurationManager(bus)
        # single_use and non-persistent: the durable profile lives under
        # clients/<client>/ on the host, and nothing may outlive this container.
        self._config_object = config_manager.Import(
            self.context.config.client, profile, True, False
        )
        session_manager = modules.openvpn3.SessionManager(bus)
        self._session = session_manager.NewTunnel(self._config_object)
        self.context.log("OpenVPN 3 session created; waiting for the backend")
        self._connect_started = False

    # ---------------------------------------------------------------- observe

    async def observe(self) -> VendorState:
        if self._failure is not None:
            code, message = self._failure
            return VendorState(TunnelState.FAILED, error_code=code, message=message)
        if self._session is None:
            return VendorState(TunnelState.STARTING)
        try:
            return await asyncio.to_thread(self._poll)
        except Exception as error:  # noqa: BLE001 - vendor errors are sanitized here
            return VendorState(
                TunnelState.DEGRADED,
                error_code=ErrorCode.VENDOR_PROCESS_FAILED,
                message=f"the OpenVPN 3 backend did not answer: {error}",
            )

    def _poll(self) -> VendorState:
        modules = self._modules
        slots = self._fetch_input_slots()
        if slots:
            return self._challenge_state(slots)

        if not self._connect_started:
            self._session.Connect()
            self._connect_started = True
            return VendorState(TunnelState.CONNECTING, message="Connecting")

        status = self._session.GetStatus()
        major = modules.name_of(status.get("major"))
        minor = modules.name_of(status.get("minor"))
        message = str(status.get("message", ""))

        if minor in {"CONN_CONNECTED", "CONN_DONE"}:
            return VendorState(TunnelState.CONNECTED, self._device_name(), message=message)
        if minor == "CONN_AUTH_FAILED":
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.CREDENTIALS_REJECTED,
                message="the gateway rejected the supplied credentials",
            )
        if minor in {"CONN_FAILED", "PROC_KILLED"}:
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.TUNNEL_SETUP_FAILED,
                message=message or "the OpenVPN 3 session failed",
            )
        if minor in {"CONN_DISCONNECTED", "CONN_DISCONNECTING", "PROC_STOPPED"}:
            return VendorState(
                TunnelState.STOPPED,
                error_code=ErrorCode.TUNNEL_LOST,
                message=message or "the OpenVPN 3 session ended",
            )
        if minor in {"CFG_ERROR", "CFG_INLINE_MISSING"}:
            return VendorState(
                TunnelState.FAILED,
                error_code=ErrorCode.CONFIG_INVALID,
                message=message or "the profile was rejected by OpenVPN 3",
            )
        if minor in {"CONN_RECONNECTING", "CONN_PAUSED", "CONN_PAUSING", "CONN_RESUMING"}:
            return VendorState(
                TunnelState.DEGRADED,
                error_code=ErrorCode.TUNNEL_LOST,
                message=message or "reconnecting",
            )
        if major == "PROCESS" and minor == "PROC_STARTED":
            return VendorState(TunnelState.CONNECTING, message="Backend started")
        return VendorState(TunnelState.CONNECTING, message=message or "Connecting")

    def _device_name(self) -> str | None:
        if self._device:
            return self._device
        try:
            device = self._session.GetProperty("device_name")
        except Exception:  # noqa: BLE001 - absent until the tunnel really exists
            return None
        self._device = str(device) if device else None
        return self._device

    # ----------------------------------------------------------- credentials

    def _fetch_input_slots(self) -> list[Any]:
        """Ask the backend what it is waiting for, if anything."""
        try:
            self._session.Ready()
        except Exception:  # noqa: BLE001 - the documented signal that input is due
            pass
        else:
            self._pending_slots = []
            return []
        try:
            slots = list(self._session.FetchUserInputSlots())
        except Exception:  # noqa: BLE001 - nothing queued after all
            slots = []
        self._pending_slots = slots
        return slots

    def _challenge_state(self, slots: list[Any]) -> VendorState:
        fields = [self._slot_field(slot) for slot in slots]
        method = AuthMethod.OTP if "otp" in fields else AuthMethod.PASSWORD
        label = ""
        for slot in slots:
            try:
                label = str(slot.GetLabel())
            except Exception:  # noqa: BLE001 - label is cosmetic
                label = ""
            if label:
                break
        if self._challenge is None or self._challenge.method is not method:
            self._challenge = Challenge(
                id=new_challenge_id(),
                method=method,
                prompt=label or "The gateway is asking for credentials",
            )
        return VendorState(
            TunnelState.AUTH_REQUIRED,
            challenge=self._challenge,
            message=self._challenge.prompt,
        )

    @staticmethod
    def _slot_field(slot: Any) -> str:
        try:
            name = str(slot.GetVariableName())
        except Exception:  # noqa: BLE001 - unknown slots are answered as a password
            return "password"
        return SLOT_FIELDS.get(name, name)

    async def submit_auth(self, response: ChallengeResponse) -> None:
        if self._challenge is None or response.challenge_id != self._challenge.id:
            raise ValueError("there is no matching credential request")
        slots = self._pending_slots
        if not slots:
            raise ValueError("the OpenVPN 3 backend is no longer waiting for input")
        missing = [
            self._slot_field(slot)
            for slot in slots
            if self._slot_field(slot) not in response.fields
        ]
        if missing:
            raise ValueError(f"the gateway also requires: {', '.join(sorted(set(missing)))}")
        await asyncio.to_thread(self._provide_input, slots, dict(response.fields))
        self._challenge = None
        self._pending_slots = []

    def _provide_input(self, slots: list[Any], fields: dict[str, str]) -> None:
        for slot in slots:
            value = fields.get(self._slot_field(slot))
            if value is None:
                continue
            slot.ProvideInput(value)
        # The values only ever existed in this dictionary and in the D-Bus call.
        fields.clear()

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        session, self._session = self._session, None
        config_object, self._config_object = self._config_object, None
        if session is not None:
            await asyncio.to_thread(_disconnect, session)
        if config_object is not None:
            await asyncio.to_thread(_remove_config, config_object)
        bus, self._bus = self._bus, None
        if bus is not None:
            await bus.stop()


def _disconnect(session: Any) -> None:
    for method in ("Disconnect", "Shutdown"):
        try:
            getattr(session, method)()
            return
        except Exception:  # noqa: BLE001 - already gone, or the method is absent
            continue


def _remove_config(config_object: Any) -> None:
    try:
        config_object.Remove()
    except Exception:  # noqa: BLE001 - a single-use config expires on its own
        pass


def inspect_profile(text: str) -> list[ValidationWarning]:
    """Reject what OpenVPN 3 cannot run, and note what it will change.

    Pure text in, findings out: this is the part of the driver that is testable
    without a D-Bus daemon, so it carries the rules that actually block a start.
    """
    findings: list[ValidationWarning] = []
    remotes = 0
    inline: str | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("<") and not stripped.startswith("</") and stripped.endswith(">"):
            inline = stripped[1:-1].strip().lower()
            continue
        if stripped.startswith("</") and stripped.endswith(">"):
            inline = None
            continue
        if inline or not stripped or stripped.startswith(("#", ";")):
            continue
        try:
            parts = shlex.split(stripped, comments=False, posix=True)
        except ValueError as error:
            raise ValueError(f"cannot parse the profile at line {number}: {error}") from error
        if not parts:
            continue
        directive = parts[0].lower()
        if directive == "dev" and len(parts) >= 2:
            mode = parts[1].rstrip("0123456789").lower()
            if mode in UNSUPPORTED_DEVICE_MODES:
                raise ValueError(
                    "OpenVPN 3 Linux supports routed TUN profiles only; this profile "
                    f"asks for {parts[1]!r}"
                )
        if directive == "dev-type" and len(parts) >= 2 and parts[1].lower() in UNSUPPORTED_DEVICE_MODES:
            raise ValueError("OpenVPN 3 Linux cannot run a TAP or bridged profile")
        if directive == "remote":
            remotes += 1
            if len(parts) >= 2 and not _is_address(parts[1]):
                findings.append(
                    ValidationWarning(
                        "remote_hostname",
                        f"line {number} names the endpoint by hostname; the host "
                        "resolves it so the kill switch can open the right hole",
                    )
                )
    if remotes == 0:
        raise ValueError("the profile has no remote directive")
    return findings


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class _Openvpn3Modules:
    """The vendor Python module, loaded lazily so this file imports anywhere."""

    def __init__(self, openvpn3: Any, dbus: Any) -> None:
        self.openvpn3 = openvpn3
        self.dbus = dbus

    def system_bus(self) -> Any:
        return self.dbus.SystemBus()

    @staticmethod
    def name_of(value: Any) -> str:
        """Return an enum member's name without depending on its numeric value.

        Status codes are read symbolically on purpose: a release that renumbers or
        adds a member degrades to "unrecognised" here instead of being silently
        mapped onto the wrong state.
        """
        name = getattr(value, "name", None)
        return str(name) if name else str(value)


def _load_openvpn3() -> _Openvpn3Modules:
    try:
        import dbus  # type: ignore[import-not-found]
        import openvpn3  # type: ignore[import-not-found]
    except ImportError as error:  # pragma: no cover - image build error
        raise ValueError(
            "this image does not provide the OpenVPN 3 Linux Python module; "
            "the driver cannot reach the backend services"
        ) from error
    return _Openvpn3Modules(openvpn3, dbus)
