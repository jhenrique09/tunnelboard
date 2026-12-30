# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Transactional activation of generated sing-box routes."""

from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import asdict, dataclass
from typing import Any
from pathlib import Path

from .core import (
    VPN_LOOKUP_SERVER_PREFIX,
    Client,
    Settings,
    build_sing_box_config,
    command_deactivate,
    command_install,
    command_reload,
    generate,
    load_settings,
    sha256_file,
)
from .errors import ServiceSetupError, TunnelBoardError
from .routes import client_routes
from .routing_service import routing_service_config_sha256
from .services import native_service_logs, native_service_manager


@dataclass(frozen=True)
class RouteApplyStatus:
    pending: bool
    source_current: bool
    generated_sha256: str | None
    installed_sha256: str | None
    route_changes_pending: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _objects(value: object) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _section(document: object, key: str) -> dict[str, Any]:
    if not isinstance(document, dict):
        return {}
    value = document.get(key)
    return value if isinstance(value, dict) else {}


def _optional_json_object(path: Path) -> dict[str, Any]:
    """Read optional generated state without breaking status inspection."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return document if isinstance(document, dict) else {}


def client_config_slice(document: object, client: Client) -> dict[str, Any]:
    """The part of a sing-box configuration that belongs to one client.

    Everything the generator emits for a client is keyed by its outbound tag, except
    local aliases, which share one hosts server and are matched by alias name. The
    rules of the VPN name lookup compare every connection with the others, so they
    are left out: an edit to one connection must not mark the rest as changed. Its
    own lookup server and networks still are part of the slice.
    """
    tag = client.tag
    tags = {tag, client.socks_tag}
    alias_names = {alias.name for alias in client.aliases}
    dns = _section(document, "dns")
    servers = _objects(dns.get("servers"))
    internal = [server for server in servers if server.get("detour") in tags]
    internal_tags = {server.get("tag") for server in internal}
    predefined = next(
        (
            _section(server, "predefined")
            for server in servers
            if server.get("type") == "hosts"
        ),
        {},
    )
    rules = _objects(dns.get("rules"))
    return {
        "outbounds": [
            outbound
            for outbound in _objects(document.get("outbounds") if isinstance(document, dict) else None)
            if outbound.get("tag") in tags
        ],
        "dns_servers": internal,
        "dns_rules": [
            rule
            for rule in rules
            if (
                rule.get("server") in internal_tags
                and not str(rule["server"]).startswith(VPN_LOOKUP_SERVER_PREFIX)
            )
            or (alias_names & set(rule.get("domain") or []))
        ],
        "route_rules": [
            rule
            for rule in _objects(_section(document, "route").get("rules"))
            if rule.get("outbound") == tag
        ],
        "aliases": {
            name: address
            for name, address in predefined.items()
            if name in alias_names
        },
    }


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
        manifest = _optional_json_object(manifest_path)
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
        return RouteApplyStatus(
            pending,
            source_current,
            generated_hash,
            installed_hash,
            self.has_pending_route_changes(config_path),
        )

    def has_pending_route_changes(self, config_path: Path) -> bool:
        """Distinguish deployable route edits from unrelated source drift."""
        if self.pending_clients(config_path):
            return True
        settings = load_settings(config_path)
        try:
            installed = json.loads(settings.install_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return False
        current_tags = {client.tag for client in settings.clients}
        installed_tags = {
            rule.get("outbound")
            for rule in _objects(_section(installed, "route").get("rules"))
            if isinstance(rule.get("outbound"), str)
            and rule["outbound"].startswith("vpn-")
        }
        installed_tags.update(
            "vpn-" + server["detour"].split("-", 1)[1]
            for server in _objects(_section(installed, "dns").get("servers"))
            if isinstance(server.get("detour"), str)
            and server["detour"].startswith(("vpn-", "socks-"))
        )
        return bool(installed_tags - current_tags)

    def pending_clients(self, config_path: Path) -> tuple[str, ...]:
        """Clients whose own routes are not in the installed configuration yet.

        Built from the current source rather than from ``generated/``, because a
        route edit changes ``clients.json`` without regenerating anything.

        A newly added connection with no routes is not pending merely because its
        unused outbound is absent. A connection whose last route was removed is
        pending because its installed slice still contains routing material.
        """
        settings = load_settings(config_path)
        try:
            desired = build_sing_box_config(settings)
        except TunnelBoardError:
            return tuple(
                client.name for client in settings.clients if client_routes(client)
            )
        try:
            installed = json.loads(settings.install_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            installed = {}
        pending: list[str] = []
        for client in settings.clients:
            desired_slice = client_config_slice(desired, client)
            installed_slice = client_config_slice(installed, client)
            desired_routes = {
                key: desired_slice[key]
                for key in ("dns_servers", "dns_rules", "route_rules", "aliases")
            }
            installed_routes = {
                key: installed_slice[key]
                for key in ("dns_servers", "dns_rules", "route_rules", "aliases")
            }
            if not any(desired_routes.values()) and not any(installed_routes.values()):
                continue
            if desired_slice != installed_slice:
                pending.append(client.name)
        return tuple(pending)

    def apply(
        self,
        config_path: Path,
        update=lambda *_args: None,
        *,
        transport_exclusions: tuple[str, ...] | None = None,
        preserve_runtime: tuple[str, ...] = (),
    ) -> RouteApplyStatus:
        """Generate, install, activate, and verify routes, rolling back on failure.

        ``transport_exclusions`` and ``preserve_runtime`` come from the experimental
        transport endpoint exclusion plan and are passed to the generator only when
        a plan exists.
        """
        settings = load_settings(config_path)
        target = settings.install_path
        previous = target.read_bytes() if target.is_file() else None
        previous_mode = stat.S_IMODE(target.stat().st_mode) if target.is_file() else None
        installed = False
        generator_options: dict[str, Any] = {}
        if transport_exclusions is not None:
            generator_options["transport_exclusions"] = transport_exclusions
        if preserve_runtime:
            generator_options["preserve_runtime"] = preserve_runtime
        try:
            update("validating_routes", "operation.routes.validating")
            self.generator(settings, skip_host_checks=False, **generator_options)
            update("installing_routes", "operation.routes.installing")
            self.installer(settings)
            installed = True
            update(
                "reloading_sing_box",
                "operation.routes.activating",
            )
            self.reloader(settings)
            update("verifying_routes", "operation.routes.verifying")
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
                    raise TunnelBoardError(
                        f"route apply failed ({error}); configuration rollback succeeded, "
                        f"but service rollback failed: {rollback_error}"
                    ) from error
            raise
        return self.status(config_path)

    def _verify_activation(self, settings: Settings) -> None:
        generated = settings.source.parent / "generated" / "sing-box" / "config.json"
        if sha256_file(generated) != sha256_file(settings.install_path):
            raise TunnelBoardError(
                "installed sing-box configuration does not match the generated routes"
            )
        try:
            installed = json.loads(settings.install_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise TunnelBoardError(
                "installed sing-box configuration is invalid"
            ) from error
        if not isinstance(installed, dict):
            raise TunnelBoardError("installed sing-box configuration must be an object")
        expected_hash = routing_service_config_sha256(installed)
        deadline = time.monotonic() + self.activation_timeout
        while time.monotonic() < deadline:
            inspection = native_service_manager(settings).inspect()
            if (
                inspection.status == "ready"
                and inspection.details.get("config_sha256") == expected_hash
                and inspection.details.get("tun_ready") is True
                and inspection.details.get("controller_ready") is True
                and inspection.details.get("endpoint_ready") is True
            ):
                return
            time.sleep(0.25)
        last_error = native_service_logs(settings).last_error
        detail = f": {last_error}" if last_error else ""
        raise TunnelBoardError(
            "routing was applied but the service did not confirm matching config, "
            f"TUN, controller, endpoint, and resolver readiness{detail}"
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
