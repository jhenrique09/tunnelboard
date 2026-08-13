"""Transactional activation of generated sing-box routes."""

from __future__ import annotations

import json
import os
import platform
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .core import (
    Settings,
    command_deactivate,
    command_install,
    command_reload,
    generate,
    load_settings,
    sha256_file,
    socket_reachable,
    tun_interface_state,
)
from .errors import ServiceSetupError, VpnHubError
from .services import native_service_logs


@dataclass(frozen=True)
class RouteApplyStatus:
    pending: bool
    source_current: bool
    generated_sha256: str | None
    installed_sha256: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class RouteApplyService:
    def __init__(
        self,
        *,
        generator=generate,
        installer=command_install,
        reloader=command_reload,
        deactivator=command_deactivate,
        verifier=None,
        activation_timeout: float = 10.0,
    ) -> None:
        self.generator = generator
        self.installer = installer
        self.reloader = reloader
        self.deactivator = deactivator
        self.verifier = verifier or self._verify_activation
        self.activation_timeout = activation_timeout

    def status(self, config_path: Path) -> RouteApplyStatus:
        settings = load_settings(config_path)
        generated = settings.source.parent / "generated" / "sing-box" / "config.json"
        manifest_path = settings.source.parent / "generated" / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            manifest = {}
        generated_hash = sha256_file(generated)
        installed_hash = sha256_file(settings.install_path)
        source_current = manifest.get("source_sha256") == sha256_file(settings.source)
        approved = manifest.get("host_checks_passed") is True
        pending = not (
            source_current
            and approved
            and generated_hash is not None
            and generated_hash == installed_hash
        )
        return RouteApplyStatus(pending, source_current, generated_hash, installed_hash)

    def apply(self, config_path: Path, update=lambda _step, _message: None) -> RouteApplyStatus:
        settings = load_settings(config_path)
        target = settings.install_path
        previous = target.read_bytes() if target.is_file() else None
        previous_mode = stat.S_IMODE(target.stat().st_mode) if target.is_file() else None
        installed = False
        try:
            update("validating_routes", "Generating and validating sing-box routes")
            self.generator(settings, skip_host_checks=False)
            update("installing_routes", f"Installing routes at {target}")
            self.installer(settings)
            installed = True
            update(
                "reloading_sing_box",
                "Activating the native sing-box service; approve the macOS prompt if shown",
            )
            self.reloader(settings)
            update("verifying_routes", "Verifying the activated configuration")
            self.verifier(settings)
        except Exception as error:
            if installed:
                self._restore(target, previous, previous_mode)
                if isinstance(error, ServiceSetupError):
                    raise
                try:
                    if previous is None:
                        self.deactivator(settings)
                    else:
                        self.reloader(settings)
                except Exception as rollback_error:
                    raise VpnHubError(
                        f"route apply failed ({error}); configuration rollback succeeded, "
                        f"but service rollback failed: {rollback_error}"
                    ) from error
            raise
        return self.status(config_path)

    def _verify_activation(self, settings: Settings) -> None:
        generated = settings.source.parent / "generated" / "sing-box" / "config.json"
        if sha256_file(generated) != sha256_file(settings.install_path):
            raise VpnHubError(
                "installed sing-box configuration does not match the generated routes"
            )
        host, port_text = settings.clash_api.rsplit(":", 1)
        system = platform.system()
        deadline = time.monotonic() + self.activation_timeout
        while time.monotonic() < deadline:
            tun_ready = (
                system in {"Darwin", "Windows"}
                or tun_interface_state() == "present"
            )
            if tun_ready and socket_reachable(host, int(port_text), timeout=0.25):
                return
            time.sleep(0.25)
        last_error = native_service_logs(settings).last_error
        detail = f": {last_error}" if last_error else ""
        readiness_target = (
            "local API"
            if system in {"Darwin", "Windows"}
            else "TUN interface and local API"
        )
        raise VpnHubError(
            f"sing-box reloaded but its {readiness_target} did not become ready{detail}"
        )

    @staticmethod
    def _restore(target: Path, previous: bytes | None, mode: int | None) -> None:
        if previous is None:
            target.unlink(missing_ok=True)
            return
        temporary = target.with_name(f".{target.name}.rollback-{os.getpid()}")
        try:
            temporary.write_bytes(previous)
            if mode is not None:
                temporary.chmod(mode)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
