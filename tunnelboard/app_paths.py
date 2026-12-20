# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Resolve immutable application resources and mutable operator data."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping

from .errors import TunnelBoardError


APPLICATION_NAME = "TunnelBoard"
APPLICATION_DIRECTORY = "tunnelboard"
IMAGE_RECORDS_NAME = "driver-images.json"


class RuntimeEnvironment(str, Enum):
    """The two path layouts supported by TunnelBoard."""

    CHECKOUT = "checkout"
    BUNDLED = "bundled"


@dataclass(frozen=True)
class ApplicationPaths:
    """All roots used by an application process.

    Only this module knows how PyInstaller and platform data directories are laid
    out. Services receive the resulting paths and never have to infer them from
    ``__file__`` or from the current working directory.
    """

    environment: RuntimeEnvironment
    resources_root: Path
    data_root: Path

    @classmethod
    def detect(
        cls,
        *,
        checkout_root: Path | None = None,
        frozen: bool | None = None,
        bundle_root: Path | None = None,
        system: str | None = None,
        home: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> "ApplicationPaths":
        is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
        if not is_frozen:
            root = (checkout_root or Path(__file__).resolve().parent.parent).resolve()
            return cls(RuntimeEnvironment.CHECKOUT, root, root)

        resources = bundle_root or getattr(sys, "_MEIPASS", None)
        if resources is None:
            raise TunnelBoardError("the bundled application resource root is unavailable")
        return cls(
            RuntimeEnvironment.BUNDLED,
            Path(resources).resolve(),
            cls.platform_data_root(
                system=system,
                home=home,
                environ=environ,
            ),
        )

    @classmethod
    def checkout_with_platform_data(
        cls,
        *,
        checkout_root: Path | None = None,
        system: str | None = None,
        home: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> "ApplicationPaths":
        """Use checkout resources with the platform application data directory."""
        root = (checkout_root or Path(__file__).resolve().parent.parent).resolve()
        return cls(
            RuntimeEnvironment.CHECKOUT,
            root,
            cls.platform_data_root(system=system, home=home, environ=environ),
        )

    @staticmethod
    def platform_data_root(
        *,
        system: str | None = None,
        home: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> Path:
        operating_system = system or platform.system()
        variables = os.environ if environ is None else environ
        user_home = (home or Path.home()).resolve()
        if operating_system == "Windows":
            local_app_data = variables.get("LOCALAPPDATA")
            if not local_app_data:
                raise TunnelBoardError("LOCALAPPDATA is unavailable")
            return (Path(local_app_data) / APPLICATION_NAME).resolve()
        if operating_system == "Linux":
            xdg_data_home = variables.get("XDG_DATA_HOME")
            base = Path(xdg_data_home) if xdg_data_home else user_home / ".local/share"
            return (base / APPLICATION_DIRECTORY).resolve()
        if operating_system == "Darwin":
            return (user_home / "Library/Application Support" / APPLICATION_NAME).resolve()
        raise TunnelBoardError(
            f"desktop application data is not supported on {operating_system}"
        )

    @property
    def bundled(self) -> bool:
        return self.environment is RuntimeEnvironment.BUNDLED

    @property
    def config(self) -> Path:
        return self.data_root / "clients.json"

    @property
    def config_template(self) -> Path:
        return self.resources_root / "clients.example.json"

    @property
    def clients(self) -> Path:
        return self.data_root / "clients"

    @property
    def generated(self) -> Path:
        return self.data_root / "generated"

    @property
    def data(self) -> Path:
        return self.data_root / "data"

    @property
    def image_records(self) -> Path:
        """The record of driver images this installation built or imported."""
        return self.data / IMAGE_RECORDS_NAME

    @property
    def database(self) -> Path:
        return self.data / "tunnelboard.sqlite3"

    @property
    def preferences(self) -> Path:
        return self.data / "preferences.json"

    @property
    def webview_storage(self) -> Path:
        return self.data / "webview"

    @property
    def staging(self) -> Path:
        return self.data / "staging"

    @property
    def trash(self) -> Path:
        return self.data / "trash"

    @property
    def logs(self) -> Path:
        return self.data / "logs"

    @property
    def runtime(self) -> Path:
        return self.data / "runtime"

    @property
    def templates(self) -> Path:
        return self.resources_root / "templates"

    @property
    def web(self) -> Path:
        return self.resources_root / "web" / "build"

    @property
    def drivers(self) -> Path:
        return self.resources_root / "drivers"

    @property
    def driver_images(self) -> Path:
        return self.resources_root / "driver-images"

    @property
    def driver_images_manifest(self) -> Path:
        return self.resources_root / "driver-images.manifest.json"

    @property
    def routing_service(self) -> Path:
        filename = (
            "tunnelboard-routing-service.exe"
            if platform.system() == "Windows"
            else "tunnelboard-routing-service"
        )
        return self.resources_root / "native" / "routing-service" / filename

    @property
    def bundled_sing_box(self) -> Path:
        filename = "sing-box.exe" if platform.system() == "Windows" else "sing-box"
        return self.resources_root / "native" / "routing-service" / filename

    @property
    def routing_service_catalogue(self) -> Path:
        resource_root = self._packaged_resource_root()
        return (
            resource_root
            / "native"
            / "routing-service"
            / "routing-service.manifest.json"
        )

    @property
    def build_info(self) -> Path:
        return self._packaged_resource_root() / "build-info.json"

    @property
    def native_package_info(self) -> Path:
        """Return package-manager metadata beside the frozen executable."""
        if not self.bundled:
            return self.resources_root / "native-package.json"
        return Path(sys.executable).resolve().parent / "native-package.json"

    def _packaged_resource_root(self) -> Path:
        resource_root = self.resources_root
        if (
            self.bundled
            and platform.system() == "Darwin"
            and resource_root.name == "Frameworks"
            and resource_root.parent.name == "Contents"
        ):
            resource_root = resource_root.parent / "Resources"
        return resource_root

    @property
    def icons(self) -> Path:
        return self.resources_root / "icons"

    @property
    def licenses(self) -> Path:
        return self.resources_root / "licenses"

    def initialize_data(self, *, clean_staging: bool = True) -> bool:
        """Prepare private mutable state and initialize ``clients.json`` once."""
        if not self.config_template.is_file():
            raise TunnelBoardError(
                f"configuration template not found: {self.config_template}"
            )
        private_directories = (
            self.data_root,
            self.clients,
            self.generated,
            self.data,
            self.webview_storage,
            self.logs,
            self.runtime,
            self.staging,
            self.trash,
        )
        for directory in private_directories:
            directory.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                directory.chmod(0o700)
        if clean_staging:
            self._clear_staging()
        return self._copy_initial_config()

    def _clear_staging(self) -> None:
        for entry in self.staging.iterdir():
            if entry.is_symlink() or entry.is_file():
                entry.unlink()
            elif entry.is_dir():
                shutil.rmtree(entry)

    def _copy_initial_config(self) -> bool:
        if self.config.exists():
            if not self.config.is_file() or self.config.is_symlink():
                raise TunnelBoardError(
                    f"refusing to replace invalid configuration path: {self.config}"
                )
            return False
        temporary = self.config.with_name(f".{self.config.name}.tunnelboard-{os.getpid()}")
        try:
            with self.config_template.open("rb") as source:
                descriptor = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(descriptor, "wb") as target:
                    shutil.copyfileobj(source, target)
                    target.flush()
                    os.fsync(target.fileno())
            if os.name != "nt":
                temporary.chmod(0o600)
            os.replace(temporary, self.config)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return True


DEFAULT_PATHS = ApplicationPaths.detect()
