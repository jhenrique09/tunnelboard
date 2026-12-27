# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Restricted typed pywebview bridge for the TunnelBoard SPA."""

from __future__ import annotations

import re
import webbrowser
from collections.abc import Callable, Mapping
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlparse

from .application import TunnelBoardApplication
from .application_models import (
    CreateVpnInput,
    FavoriteServiceInput,
    FirstResourceSetupInput,
    ImportConnectionsInput,
    RouteEditInput,
    RouteInput,
    UpdateVpnInput,
    UploadedFile,
)
from .clients import MAX_SUPPORT_FILES
from .connection_archives import MAX_ARCHIVE_BYTES
from .desktop_clipboard import MAX_CLIPBOARD_TEXT, write_desktop_clipboard
from .desktop_security import (
    DesktopSession,
    DesktopUploadStore,
    validate_correlation_id,
)
from .desktop_shell import DesktopShellManager
from .diagnostic_logging import report_exception
from .credentials import CredentialStoreError, CredentialStoreReadiness
from .errors import (
    OrganizationConflictError,
    RouteConflictError,
    RouteReviewStaleError,
    TunnelBoardError,
    operator_message_of,
)
from .runtime import ContainerRuntimeUnavailableError

_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")

class DesktopBridge:
    """Expose only declared application and terminal operations to JavaScript."""

    def javascript_api(self) -> SimpleNamespace:
        """Keep pywebview introspection away from application and native objects."""
        return SimpleNamespace(**{
            name: getattr(self, name)
            for name in (
                "handshake", "invoke", "open_external", "save_connection_archive", "read_clipboard",
                "write_clipboard", "upload_begin", "upload_chunk", "upload_cancel", "shell_open",
                "shell_read", "shell_write", "shell_resize", "shell_close",
            )
        })

    def __init__(
        self,
        application: TunnelBoardApplication,
        *,
        owner: str,
        session: DesktopSession | None = None,
        uploads: DesktopUploadStore | None = None,
        shells: DesktopShellManager | None = None,
        origin_checker: Callable[[], bool] | None = None,
        external_opener: Callable[[str], Any] = webbrowser.open,
        archive_saver: Callable[[str, str], bool] | None = None,
        clipboard_reader: Callable[[], str | None] | None = None,
        clipboard_writer: Callable[[str], bool] = write_desktop_clipboard,
        window_action: Callable[[str], Mapping[str, object]] | None = None,
        window_platform: str | None = None,
    ) -> None:
        if not owner:
            raise ValueError("desktop bridge owner must not be empty")
        self.application = application
        self.owner = owner
        self._session = session or DesktopSession()
        self.uploads = uploads or DesktopUploadStore(application.paths.staging)
        self.shells = shells or DesktopShellManager(application.open_shell)
        self.origin_checker = origin_checker or (lambda: True)
        self.external_opener = external_opener
        self.archive_saver = archive_saver
        self._clipboard_reader = clipboard_reader
        self._clipboard_writer = clipboard_writer
        self.window_action = window_action
        self.window_platform = window_platform
        self._operations: dict[str, Callable[[dict[str, Any]], Any]] = {
            "system": self._system_info,
            "window_action": self._window_action,
            "application_preferences": lambda _payload: application.application_preferences(),
            "update_application_preferences": self._update_application_preferences,
            "drivers": lambda _payload: application.drivers(),
            "driver_capabilities": self._driver_capabilities,
            "host_tun_provider": lambda _payload: application.host_tun_provider_info(),
            "prerequisites": lambda _payload: application.prerequisites(),
            "check_prerequisites": self._check_prerequisites,
            "vpn_snapshot": lambda _payload: application.vpn_snapshot(),
            "organization_snapshot": lambda _payload: application.organization_snapshot(),
            "set_connection_favorite": self._set_connection_favorite,
            "assign_connection_group": self._assign_connection_group,
            "rename_connection_group": self._rename_connection_group,
            "remove_connection_group": self._remove_connection_group,
            "group_lifecycle": self._group_lifecycle,
            "wait_vpn_status": self._wait_vpn_status,
            "compose_logs": self._compose_logs,
            "diagnostic": self._diagnostic,
            "destination_diagnostic": self._destination_diagnostic,
            "cancel_destination_diagnostic": self._cancel_destination_diagnostic,
            "preview_favorite_service": self._preview_favorite_service,
            "add_favorite_service": self._add_favorite_service,
            "edit_favorite_service": self._edit_favorite_service,
            "reorder_favorite_services": self._reorder_favorite_services,
            "remove_favorite_service": self._remove_favorite_service,
            "test_favorite_service": self._test_favorite_service,
            "cancel_favorite_service_test": self._cancel_favorite_service_test,
            "favorite_service_action": self._favorite_service_action,
            "preview_legacy_service_conversion": self._preview_legacy_service_conversion,
            "convert_legacy_services": self._convert_legacy_services,
            "preview_first_resource": self._preview_first_resource,
            "save_first_resource": self._save_first_resource,
            "test_first_resource": self._test_first_resource,
            "service_logs": self._service_logs,
            "create_vpn": self._create_vpn,
            "update_vpn": self._update_vpn,
            "operation": self._operation,
            "lifecycle": self._lifecycle,
            "remove_vpn": self._remove_vpn,
            "export_connections": self._export_connections,
            "inspect_connection_archive": self._inspect_connection_archive,
            "import_connections": self._import_connections,
            "submit_auth": self._submit_auth,
            "cancel_auth": self._cancel_auth,
            "confirm_gateway_certificate": self._confirm_gateway_certificate,
            "list_routes": self._list_routes,
            "add_route": self._add_route,
            "update_route": self._update_route,
            "remove_route": self._remove_route,
            "route_apply_status": lambda _payload: application.route_apply_status(),
            "route_sync_status": self._route_sync_status,
            "route_sync_review": self._route_sync_review,
            "route_sync_check": self._route_sync_check,
            "route_sync_save": self._route_sync_save,
            "route_sync_mark_reviewed": self._route_sync_mark_reviewed,
            "route_sync_settings": self._route_sync_settings,
            "route_sync_restore_ignored": self._route_sync_restore_ignored,
            "route_origin_set": self._route_origin_set,
            "route_origin_clear_all": self._route_origin_clear_all,
            "take_ui_actions": lambda _payload: application.take_ui_actions(),
            "transport_exclusion_report": lambda _payload: application.transport_exclusion_report(),
            "route_change_review": lambda _payload: application.route_change_review(),
            "routing_history": self._routing_history,
            "routing_revision_diff": self._routing_revision_diff,
            "restore_routing_revision_preview": self._restore_routing_revision_preview,
            "restore_routing_revision": self._restore_routing_revision,
            "apply_routes": self._apply_routes,
            "setup_routing_service": lambda _payload: application.setup_routing_service(),
            "stop_routing_service": lambda _payload: application.stop_routing_service(),
            "uninstall_routing_service": lambda _payload: application.uninstall_routing_service(),
            "prepare_uninstall": lambda _payload: application.prepare_uninstall(),
            "unavailable_page": lambda _payload: application.unavailable_page_info(),
            "install_unavailable_page_certificate": lambda _payload: application.install_unavailable_page_certificate(),
            "remove_unavailable_page_certificate": lambda _payload: application.remove_unavailable_page_certificate(),
        }

    def _system_info(self, _payload: dict[str, Any]) -> dict[str, object]:
        information = dict(self.application.system_info(transport="pywebview"))
        information["window_controls"] = {
            "enabled": self.window_action is not None,
            "platform": self.window_platform if self.window_action is not None else None,
        }
        return information

    def _window_action(self, payload: dict[str, Any]) -> Mapping[str, object]:
        if set(payload) != {"action"} or self.window_action is None:
            raise TunnelBoardError("desktop window action is unavailable")
        action = payload.get("action")
        if action not in {"minimize", "toggle_maximize", "start_drag", "close"}:
            raise TunnelBoardError("desktop window action is invalid")
        return self.window_action(action)

    def _wait_vpn_status(self, payload: dict[str, Any]) -> dict[str, int]:
        if set(payload) != {"after"}:
            raise TunnelBoardError("status event payload is invalid")
        after = self._integer(payload.get("after"), "after", 0, 0, 2_147_483_647)
        return self.application.wait_for_status_change(after)

    def invoke(
        self,
        token: object,
        correlation_id: object,
        operation: object,
        payload: object = None,
    ) -> dict[str, object]:
        return self._guarded(
            token,
            correlation_id,
            lambda: self._invoke(operation, payload),
        )

    def handshake(self, correlation_id: object) -> dict[str, object]:
        """Complete the bridge bootstrap without persisting or URL-encoding a token."""
        correlation = correlation_id if isinstance(correlation_id, str) else "invalid"
        try:
            correlation = validate_correlation_id(correlation_id)
            self._validate_origin()
            return {
                "ok": True,
                "correlation_id": correlation,
                "result": {"token": self._session.token},
            }
        except TunnelBoardError as error:
            report_exception(error, context=f"[desktop request {correlation}] failed")
            return self._failure(
                correlation,
                400,
                {"code": "error.invalid_request", "arguments": {}},
            )
        except Exception as error:
            report_exception(error, context=f"[desktop request {correlation}] failed")
            return self._failure(
                correlation,
                500,
                {"code": "error.internal", "arguments": {}},
            )

    def open_external(
        self, token: object, correlation_id: object, url: object
    ) -> dict[str, object]:
        def open_url() -> dict[str, bool]:
            if not isinstance(url, str) or len(url) > 4096:
                raise TunnelBoardError("external URL is invalid")
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise TunnelBoardError("only HTTP and HTTPS links may open externally")
            self.external_opener(url)
            return {"opened": True}

        return self._guarded(token, correlation_id, open_url)

    def read_clipboard(self, token: object, correlation_id: object) -> dict[str, object]:
        return self._guarded(
            token, correlation_id,
            lambda: {"text": self._clipboard_reader() if self._clipboard_reader else None},
        )

    def write_clipboard(
        self, token: object, correlation_id: object, text: object
    ) -> dict[str, object]:
        """Copy text for an explicit copy action; `written` false defers to the browser."""

        def write() -> dict[str, bool]:
            if not isinstance(text, str) or not text or len(text) > MAX_CLIPBOARD_TEXT:
                raise TunnelBoardError("clipboard text is invalid")
            return {"written": self._clipboard_writer(text) is True}

        return self._guarded(token, correlation_id, write)

    def save_connection_archive(
        self,
        token: object,
        correlation_id: object,
        filename: object,
        content: object,
    ) -> dict[str, object]:
        def save() -> dict[str, bool]:
            if filename != "tunnelboard-connections.json":
                raise TunnelBoardError("connection archive filename is invalid")
            if not isinstance(content, str):
                raise TunnelBoardError("connection archive content is invalid")
            if not content or len(content.encode("utf-8")) > MAX_ARCHIVE_BYTES:
                raise TunnelBoardError("connection archive size is invalid")
            if self.archive_saver is None:
                raise TunnelBoardError("connection archive saving is unavailable")
            return {"saved": self.archive_saver(filename, content)}

        return self._guarded(token, correlation_id, save)

    def upload_begin(
        self,
        token: object,
        correlation_id: object,
        name: object,
        expected_size: object,
        kind: object,
    ) -> dict[str, object]:
        return self._guarded(
            token,
            correlation_id,
            lambda: {
                "upload_id": self.uploads.begin(name, expected_size, kind),
            },
        )

    def upload_chunk(
        self,
        token: object,
        correlation_id: object,
        upload_id: object,
        encoded: object,
        final: object,
    ) -> dict[str, object]:
        return self._guarded(
            token,
            correlation_id,
            lambda: self.uploads.append(upload_id, encoded, final=final is True),
        )

    def upload_cancel(
        self, token: object, correlation_id: object, upload_id: object
    ) -> dict[str, object]:
        def cancel() -> dict[str, bool]:
            self.uploads.cancel(upload_id)
            return {"cancelled": True}

        return self._guarded(token, correlation_id, cancel)

    def shell_open(
        self, token: object, correlation_id: object, client: object
    ) -> dict[str, object]:
        return self._guarded(
            token,
            correlation_id,
            lambda: {
                "session_id": self.shells.open(
                    self._string(client, "client", 63), self.owner
                )
            },
        )

    def shell_read(
        self,
        token: object,
        correlation_id: object,
        session_id: object,
        maximum: object = 4096,
    ) -> dict[str, object]:
        return self._guarded(
            token,
            correlation_id,
            lambda: self.shells.read(session_id, self.owner, maximum),
        )

    def shell_write(
        self,
        token: object,
        correlation_id: object,
        session_id: object,
        encoded: object,
    ) -> dict[str, object]:
        return self._guarded(
            token,
            correlation_id,
            lambda: self.shells.write(session_id, self.owner, encoded),
        )

    def shell_resize(
        self,
        token: object,
        correlation_id: object,
        session_id: object,
        rows: object,
        columns: object,
    ) -> dict[str, object]:
        def resize() -> dict[str, bool]:
            self.shells.resize(session_id, self.owner, rows, columns)
            return {"resized": True}

        return self._guarded(token, correlation_id, resize)

    def shell_close(
        self, token: object, correlation_id: object, session_id: object
    ) -> dict[str, object]:
        def close() -> dict[str, bool]:
            self.shells.close(session_id, self.owner)
            return {"closed": True}

        return self._guarded(token, correlation_id, close)

    def close(self) -> None:
        self._session.revoke()
        self.shells.close_owner(self.owner)
        self.uploads.clear()

    def _guarded(
        self,
        token: object,
        correlation_id: object,
        operation: Callable[[], Any],
    ) -> dict[str, object]:
        correlation = correlation_id if isinstance(correlation_id, str) else "invalid"
        try:
            self._session.validate(token)
            correlation = validate_correlation_id(correlation_id)
            self._validate_origin()
            return {"ok": True, "correlation_id": correlation, "result": operation()}
        except RouteConflictError as error:
            return self._failure(correlation, 409, error.to_dict())
        except RouteReviewStaleError as error:
            return self._failure(correlation, 409, error.to_dict())
        except OrganizationConflictError as error:
            return self._failure(correlation, 409, error.to_dict())
        except ContainerRuntimeUnavailableError as error:
            return self._failure(
                correlation,
                503,
                {
                    "code": "prerequisite.runtime.unavailable",
                    "arguments": {},
                    "runtime": error.availability.to_dict(),
                },
            )

        except TunnelBoardError as error:
            report_exception(error, context=f"[desktop request {correlation}] failed")
            # The same mapping as the HTTP API: the message may come from a wrapped
            # cause, and an unreachable vault is a temporary condition.
            operator_message = operator_message_of(error)
            unavailable = isinstance(error, CredentialStoreError) and error.outcome in {
                CredentialStoreReadiness.SERVICE_UNAVAILABLE,
                CredentialStoreReadiness.LOCKED_OR_DENIED,
                CredentialStoreReadiness.DEPENDENCY_MISSING,
            }
            return self._failure(
                correlation,
                503 if unavailable else 400,
                {
                    "code": (
                        operator_message.code
                        if operator_message
                        else "error.invalid_request"
                    ),
                    "arguments": (
                        dict(operator_message.arguments)
                        if operator_message
                        else {}
                    ),
                },
            )
        except (TypeError, ValueError) as error:
            report_exception(error, context=f"[desktop request {correlation}] rejected")
            return self._failure(
                correlation,
                422,
                {"code": "error.validation", "arguments": {}},
            )
        except Exception as error:
            report_exception(error, context=f"[desktop request {correlation}] failed")
            return self._failure(
                correlation,
                500,
                {"code": "error.internal", "arguments": {}},
            )

    def _validate_origin(self) -> None:
        if not self.origin_checker():
            raise TunnelBoardError("the desktop page origin is not allowed")

    @staticmethod
    def _failure(correlation: str, status: int, body: dict[str, object]):
        return {
            "ok": False,
            "correlation_id": correlation,
            "error": {"status": status, **body},
        }

    def _invoke(self, operation: object, payload: object) -> Any:
        if not isinstance(operation, str) or operation not in self._operations:
            raise TunnelBoardError("desktop operation is not allowed")
        document = {} if payload is None else payload
        if not isinstance(document, dict):
            raise TunnelBoardError("desktop operation payload must be an object")
        return self._operations[operation](document)

    @staticmethod
    def _string(
        value: object,
        label: str,
        maximum: int,
        *,
        empty: bool = False,
    ) -> str:
        if not isinstance(value, str) or len(value) > maximum or (not empty and not value):
            raise TunnelBoardError(f"{label} is invalid")
        return value

    @staticmethod
    def _boolean(value: object, label: str, default: bool = False) -> bool:
        if value is None:
            return default
        if not isinstance(value, bool):
            raise TunnelBoardError(f"{label} must be true or false")
        return value

    @staticmethod
    def _integer(value: object, label: str, default: int, minimum: int, maximum: int) -> int:
        if value is None:
            return default
        if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
            raise TunnelBoardError(f"{label} is outside the allowed range")
        return value

    def _uploaded(self, value: object) -> UploadedFile | None:
        if value is None:
            return None
        if not isinstance(value, dict) or set(value) != {"upload_id"}:
            raise TunnelBoardError("upload reference is invalid")
        name, content = self.uploads.consume(value["upload_id"])
        return UploadedFile(name, content)

    def _uploaded_many(self, value: object) -> tuple[UploadedFile, ...]:
        if value is None:
            return ()
        if not isinstance(value, list) or len(value) > MAX_SUPPORT_FILES:
            raise TunnelBoardError("support upload references are invalid")
        return tuple(self._uploaded(item) for item in value if item is not None)

    def _driver_capabilities(self, payload):
        return self.application.driver_capabilities(self._string(payload.get("kind"), "kind", 63))

    def _check_prerequisites(self, payload):
        if set(payload) - {"runtime"}:
            raise TunnelBoardError("prerequisite check payload is invalid")
        runtime = payload.get("runtime", "auto")
        if runtime not in {"auto", "docker", "podman"}:
            raise TunnelBoardError("runtime is invalid")
        return self.application.check_prerequisites(runtime=runtime)

    def _update_application_preferences(self, payload):
        required = {"show_in_tray", "start_at_login", "locale"}
        if set(payload) not in (required, required | {"unavailable_page"}):
            raise TunnelBoardError("application preferences payload is invalid")
        locale = self._string(payload["locale"], "locale", 6)
        if locale not in {"system", "en", "pt-BR"}:
            raise TunnelBoardError("application locale is invalid")
        options = {}
        if "unavailable_page" in payload:
            options["unavailable_page"] = self._boolean(
                payload["unavailable_page"], "unavailable_page"
            )
        return self.application.update_application_preferences(
            show_in_tray=self._boolean(payload["show_in_tray"], "show_in_tray"),
            start_at_login=self._boolean(payload["start_at_login"], "start_at_login"),
            locale=locale,
            **options,
        )

    def _compose_logs(self, payload):
        return self.application.compose_logs(
            self._string(payload.get("client"), "client", 63),
            self._integer(payload.get("tail"), "tail", 500, 1, 2000),
        )

    def _diagnostic(self, payload):
        tool = payload.get("tool")
        if tool not in {"ping", "traceroute", "curl"}:
            raise TunnelBoardError("diagnostic tool is invalid")
        return self.application.run_diagnostic(
            self._string(payload.get("client"), "client", 63),
            tool,
            self._string(payload.get("target"), "target", 2048),
        )

    def _destination_diagnostic(self, payload):
        if set(payload) - {"client", "destination", "port"} or not {
            "client", "destination"
        }.issubset(payload):
            raise TunnelBoardError("destination diagnostic payload is invalid")
        port = payload.get("port")
        return self.application.diagnose_destination(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("destination"), "destination", 2048),
            None
            if port is None
            else self._integer(port, "port", 0, 1, 65_535),
        )

    def _cancel_destination_diagnostic(self, payload):
        if set(payload) != {"client"}:
            raise TunnelBoardError("destination diagnostic cancellation payload is invalid")
        return self.application.cancel_destination_diagnostic(
            self._string(payload.get("client"), "client", 63)
        )

    def _service_input(self, payload):
        allowed = {
            "client", "service_id", "name", "protocol", "host", "port", "path",
            "action", "probe_interval_seconds", "routing_pending",
        }
        if set(payload) - allowed:
            raise TunnelBoardError("service payload is invalid")
        protocol = payload.get("protocol")
        action = payload.get("action")
        interval = payload.get("probe_interval_seconds")
        if protocol not in {"http", "https", "ssh", "tcp"}:
            raise TunnelBoardError("service protocol is invalid")
        if action not in {"open", "copy"}:
            raise TunnelBoardError("service action is invalid")
        if interval is not None and interval not in {60, 300, 900, 1800}:
            raise TunnelBoardError("service probe interval is invalid")
        path = payload.get("path")
        return FavoriteServiceInput(
            self._string(payload.get("name"), "name", 80),
            protocol,
            self._string(payload.get("host"), "host", 253),
            self._integer(payload.get("port"), "port", 0, 1, 65_535),
            None if path is None else self._string(path, "path", 2048, empty=True),
            action,
            interval,
            self._boolean(payload.get("routing_pending"), "routing_pending"),
        )

    def _preview_favorite_service(self, payload):
        return self.application.preview_favorite_service(
            self._string(payload.get("client"), "client", 63),
            self._service_input(payload),
        )

    def _add_favorite_service(self, payload):
        return self.application.add_favorite_service(
            self._string(payload.get("client"), "client", 63),
            self._service_input(payload),
        )

    def _edit_favorite_service(self, payload):
        return self.application.edit_favorite_service(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("service_id"), "service_id", 68),
            self._service_input(payload),
        )

    def _reorder_favorite_services(self, payload):
        if set(payload) != {"client", "service_ids"} or not isinstance(payload.get("service_ids"), list):
            raise TunnelBoardError("service order payload is invalid")
        service_ids = tuple(
            self._string(item, "service_id", 68) for item in payload["service_ids"]
        )
        return self.application.reorder_favorite_services(
            self._string(payload.get("client"), "client", 63), service_ids
        )

    def _service_reference(self, payload):
        if set(payload) != {"client", "service_id"}:
            raise TunnelBoardError("service reference payload is invalid")
        return (
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("service_id"), "service_id", 68),
        )

    def _remove_favorite_service(self, payload):
        return self.application.remove_favorite_service(*self._service_reference(payload))

    def _test_favorite_service(self, payload):
        return self.application.test_favorite_service(*self._service_reference(payload))

    def _cancel_favorite_service_test(self, payload):
        return self.application.cancel_favorite_service_test(*self._service_reference(payload))

    def _favorite_service_action(self, payload):
        if set(payload) not in (
            {"client", "service_id"},
            {"client", "service_id", "action"},
        ):
            raise TunnelBoardError("service action payload is invalid")
        action = payload.get("action")
        if action is not None and action not in {"open", "copy"}:
            raise TunnelBoardError("service action is invalid")
        return self.application.favorite_service_action(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("service_id"), "service_id", 68),
            action,
        )

    def _preview_legacy_service_conversion(self, payload):
        if set(payload) != {"client"}:
            raise TunnelBoardError("legacy conversion payload is invalid")
        return self.application.preview_legacy_service_conversion(
            self._string(payload.get("client"), "client", 63)
        )

    def _convert_legacy_services(self, payload):
        if set(payload) != {"client"}:
            raise TunnelBoardError("legacy conversion payload is invalid")
        return self.application.convert_legacy_services(
            self._string(payload.get("client"), "client", 63)
        )

    def _service_logs(self, payload):
        return self.application.routing_service_logs(
            self._integer(payload.get("tail"), "tail", 500, 1, 2000)
        )

    def _create_vpn(self, payload):
        profile = self._uploaded(payload.get("profile"))
        support = self._uploaded_many(payload.get("support_files"))
        config = payload.get("driver_config", {})
        if not isinstance(config, dict):
            raise TunnelBoardError("driver_config must be an object")
        return self.application.create_vpn(
            CreateVpnInput(
                name=self._string(payload.get("name"), "name", 63),
                username=self._string(payload.get("username", ""), "username", 1024, empty=True),
                password=self._string(payload.get("password", ""), "password", 4096, empty=True),
                driver=self._string(payload.get("driver", "openvpn"), "driver", 63),
                authentication=self._string(payload.get("authentication", ""), "authentication", 32, empty=True),
                driver_config=config,
                profile=profile,
                support_files=support,
            )
        )

    def _update_vpn(self, payload):
        credentials = payload.get("credentials", "keep")
        if credentials not in {"keep", "replace", "remove"}:
            raise TunnelBoardError("credentials is invalid")
        config = payload.get("driver_config", {})
        if not isinstance(config, dict):
            raise TunnelBoardError("driver_config must be an object")
        return self.application.update_vpn_configuration(
            self._string(payload.get("client"), "client", 63),
            UpdateVpnInput(
                name=self._string(payload.get("name"), "name", 63),
                authentication=self._string(payload.get("authentication"), "authentication", 32),
                driver_config=config,
                credentials=credentials,
                username=self._string(payload.get("username", ""), "username", 1024, empty=True),
                password=self._string(payload.get("password", ""), "password", 4096, empty=True),
                profile=self._uploaded(payload.get("profile")),
                support_files=self._uploaded_many(payload.get("support_files")),
            ),
        )

    def _operation(self, payload):
        return self.application.operation(self._string(payload.get("id"), "id", 128))

    def _lifecycle(self, payload):
        action = payload.get("action")
        if action == "remove-container":
            action = "remove_container"
        return self.application.lifecycle(
            self._string(payload.get("client"), "client", 63),
            self._string(action, "action", 32),
        )

    def _revision(self, value: object, *, optional: bool = False) -> str | None:
        if value is None and optional:
            return None
        return self._string(value, "revision", 64)

    def _set_connection_favorite(self, payload):
        return self.application.set_connection_favorite(
            self._string(payload.get("client"), "client", 63),
            self._boolean(payload.get("favorite"), "favorite"),
            self._revision(payload.get("revision"), optional=True),
        )

    def _assign_connection_group(self, payload):
        group = payload.get("group")
        return self.application.assign_connection_group(
            self._string(payload.get("client"), "client", 63),
            None if group is None else self._string(group, "group", 64),
            self._revision(payload.get("revision"), optional=True),
        )

    def _rename_connection_group(self, payload):
        return self.application.rename_connection_group(
            self._string(payload.get("group"), "group", 64),
            self._string(payload.get("name"), "name", 64),
            self._revision(payload.get("revision")) or "",
        )

    def _remove_connection_group(self, payload):
        return self.application.remove_connection_group(
            self._string(payload.get("group"), "group", 64),
            self._revision(payload.get("revision")) or "",
        )

    def _group_lifecycle(self, payload):
        action = self._string(payload.get("action"), "action", 16)
        return self.application.group_lifecycle(
            self._string(payload.get("group"), "group", 64), action
        )

    def _remove_vpn(self, payload):
        return self.application.remove_vpn(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("confirm_name"), "confirm_name", 63),
        )

    def _export_connections(self, payload):
        connections = payload.get("connections")
        if not isinstance(connections, list) or not all(isinstance(item, str) for item in connections):
            raise TunnelBoardError("connections must be an array of names")
        return self.application.export_connections(
            tuple(connections),
            self._boolean(payload.get("include_credentials"), "include_credentials"),
        )

    def _inspect_connection_archive(self, payload):
        archive = self._uploaded(payload.get("archive"))
        if archive is None:
            raise TunnelBoardError("archive upload is required")
        return self.application.inspect_connection_archive(archive)

    def _import_connections(self, payload):
        archive = self._uploaded(payload.get("archive"))
        connections = payload.get("connections")
        if archive is None or not isinstance(connections, list) or not all(isinstance(item, str) for item in connections):
            raise TunnelBoardError("connection import payload is invalid")
        return self.application.import_connections(
            ImportConnectionsInput(
                archive,
                tuple(connections),
                self._string(payload.get("secret_key", ""), "secret_key", 128, empty=True),
                self._boolean(payload.get("restore_credentials"), "restore_credentials", True),
            )
        )

    def _submit_auth(self, payload):
        fields = payload.get("fields")
        if not isinstance(fields, dict) or not 1 <= len(fields) <= 8 or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in fields.items()
        ):
            raise TunnelBoardError("authentication fields are invalid")
        return self.application.submit_auth(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("challenge"), "challenge", 128),
            fields,
            remember=self._boolean(payload.get("remember"), "remember"),
        )

    def _cancel_auth(self, payload):
        return self.application.cancel_auth(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("challenge"), "challenge", 128),
        )

    def _confirm_gateway_certificate(self, payload):
        return self.application.confirm_gateway_certificate(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("challenge"), "challenge", 128),
            self._string(payload.get("digest"), "digest", 64),
        )

    def _list_routes(self, payload):
        return self.application.list_routes(self._string(payload.get("client"), "client", 63))

    def _route(self, payload) -> RouteInput:
        kind = payload.get("kind")
        if kind not in {"domain", "ip", "network"}:
            raise TunnelBoardError("route kind is invalid")
        return RouteInput(
            kind=kind,
            value=self._string(payload.get("value"), "value", 253),
            end=self._string(payload["end"], "end", 45) if payload.get("end") is not None else None,
            alias=self._string(payload["alias"], "alias", 253) if payload.get("alias") is not None else None,
            transfer=self._boolean(payload.get("transfer"), "transfer"),
        )

    def _first_resource(self, payload: dict[str, Any]) -> tuple[str, FirstResourceSetupInput]:
        allowed = {
            "client", "route", "destination", "destination_port", "internal_dns", "service"
        }
        if set(payload) - allowed:
            raise TunnelBoardError("resource setup contains unsupported fields")
        route_value = payload.get("route")
        if not isinstance(route_value, dict):
            raise TunnelBoardError("resource setup route is required")
        destination = payload.get("destination")
        internal_dns = payload.get("internal_dns")
        service = payload.get("service")
        if destination is not None and not isinstance(destination, str):
            raise TunnelBoardError("destination must be text")
        if internal_dns is not None and not isinstance(internal_dns, str):
            raise TunnelBoardError("internal_dns must be text")
        if service is not None and not isinstance(service, dict):
            raise TunnelBoardError("service must be an object")
        if service is not None and set(service) - {
            "name", "protocol", "host", "port", "path", "action",
            "probe_interval_seconds", "routing_pending",
        }:
            raise TunnelBoardError("service payload is invalid")
        port = payload.get("destination_port")
        return (
            self._string(payload.get("client"), "client", 63),
            FirstResourceSetupInput(
                route=self._route(route_value),
                destination=destination,
                destination_port=(
                    self._integer(port, "destination_port", 0, 1, 65535)
                    if port is not None else None
                ),
                internal_dns=internal_dns,
                service=self._service_input(service) if service is not None else None,
            ),
        )

    def _preview_first_resource(self, payload):
        client, request = self._first_resource(payload)
        return self.application.preview_first_resource(client, request)

    def _save_first_resource(self, payload):
        client, request = self._first_resource(payload)
        return self.application.save_first_resource(client, request)

    def _test_first_resource(self, payload):
        if set(payload) != {"client", "destination", "port"}:
            raise TunnelBoardError("resource setup test fields are invalid")
        return self.application.test_first_resource(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("destination"), "destination", 2048),
            self._integer(payload.get("port"), "port", 0, 1, 65535),
        )

    def _add_route(self, payload):
        return self.application.add_route(
            self._string(payload.get("client"), "client", 63),
            self._route(payload),
        )

    def _update_route(self, payload):
        route = self._route(payload)
        original_kind = payload.get("original_kind")
        if original_kind not in {"domain", "ip", "network"}:
            raise TunnelBoardError("original route kind is invalid")
        return self.application.edit_route(
            self._string(payload.get("client"), "client", 63),
            RouteEditInput(
                **route.__dict__,
                original_kind=original_kind,
                original_value=self._string(payload.get("original_value"), "original_value", 253),
            ),
        )

    def _remove_route(self, payload):
        kind = payload.get("kind")
        if kind not in {"domain", "ip", "network"}:
            raise TunnelBoardError("route kind is invalid")
        return self.application.remove_route(
            self._string(payload.get("client"), "client", 63),
            kind,
            self._string(payload.get("value"), "value", 253),
        )

    def _client_only(self, payload) -> str:
        if set(payload) != {"client"}:
            raise TunnelBoardError("route sync payload is invalid")
        return self._string(payload.get("client"), "client", 63)

    def _route_sync_status(self, payload):
        return self.application.route_sync_status(self._client_only(payload))

    def _route_sync_review(self, payload):
        return self.application.route_sync_review(self._client_only(payload))

    def _route_sync_check(self, payload):
        return self.application.route_sync_check(self._client_only(payload))

    def _networks(self, value: object, label: str, *, optional: bool = False):
        if value is None and optional:
            return None
        if value is None:
            return ()
        if not isinstance(value, list) or len(value) > 1024:
            raise TunnelBoardError(f"{label} is invalid")
        return tuple(self._string(item, label, 43) for item in value)

    @staticmethod
    def _fingerprint(value: object) -> str:
        # The HTTP model's rule, failing the same way: 422 error.validation.
        if not isinstance(value, str) or not _FINGERPRINT.fullmatch(value):
            raise ValueError("expected_fingerprint must be a lowercase SHA-256 digest")
        return value

    def _route_sync_save(self, payload):
        allowed = {"client", "expected_fingerprint", "expected_revision", "add", "remove", "ignore"}
        if set(payload) - allowed:
            raise TunnelBoardError("route sync save payload is invalid")
        return self.application.route_sync_save(
            self._string(payload.get("client"), "client", 63),
            expected_fingerprint=self._fingerprint(payload.get("expected_fingerprint")),
            expected_revision=self._string(
                payload.get("expected_revision"), "expected_revision", 128
            ),
            add=self._networks(payload.get("add"), "add"),
            remove=self._networks(payload.get("remove"), "remove"),
            ignore=self._networks(payload.get("ignore"), "ignore"),
        )

    def _route_sync_mark_reviewed(self, payload):
        if set(payload) != {"client", "expected_fingerprint"}:
            raise TunnelBoardError("route sync payload is invalid")
        return self.application.route_sync_mark_reviewed(
            self._string(payload.get("client"), "client", 63),
            self._fingerprint(payload.get("expected_fingerprint")),
        )

    def _route_sync_settings(self, payload):
        if set(payload) != {"client", "mode"}:
            raise TunnelBoardError("route sync payload is invalid")
        mode = payload.get("mode")
        if mode not in {"off", "notify", "sync_automatically"}:
            raise TunnelBoardError("route update mode is invalid")
        return self.application.route_sync_settings(
            self._string(payload.get("client"), "client", 63), mode
        )

    def _route_sync_restore_ignored(self, payload):
        if set(payload) - {"client", "networks"}:
            raise TunnelBoardError("route sync payload is invalid")
        return self.application.route_sync_restore_ignored(
            self._string(payload.get("client"), "client", 63),
            self._networks(payload.get("networks"), "networks", optional=True),
        )

    def _route_origin_set(self, payload):
        if set(payload) != {"client", "value", "origin", "expected_revision"}:
            raise TunnelBoardError("route origin payload is invalid")
        origin = payload.get("origin")
        if origin not in {"manual", "vpn"}:
            raise TunnelBoardError("route origin is invalid")
        return self.application.route_origin_set(
            self._string(payload.get("client"), "client", 63),
            self._string(payload.get("value"), "value", 43),
            origin,
            self._string(payload.get("expected_revision"), "expected_revision", 128),
        )

    def _route_origin_clear_all(self, payload):
        if set(payload) - {"expected_revision"}:
            raise TunnelBoardError("route origin payload is invalid")
        expected = payload.get("expected_revision")
        return self.application.route_origin_clear_all(
            self._string(expected, "expected_revision", 128) if expected is not None else None
        )

    def _apply_routes(self, payload):
        acknowledgements = payload.get("acknowledged_connections")
        if (
            not isinstance(acknowledgements, list)
            or not all(isinstance(item, str) for item in acknowledgements)
            or len(acknowledgements) > 256
        ):
            raise TunnelBoardError("acknowledged_connections is invalid")
        return self.application.apply_routes(
            force=self._boolean(payload.get("force"), "force"),
            expected_revision_id=self._string(
                payload.get("expected_revision_id"), "expected_revision_id", 128
            ),
            acknowledged_connections=tuple(acknowledgements),
        )

    def _routing_history(self, payload):
        return self.application.routing_history_page(
            limit=self._integer(payload.get("limit"), "limit", 20, 1, 50),
            offset=self._integer(payload.get("offset"), "offset", 0, 0, 10_000),
        )

    def _routing_revision_diff(self, payload):
        return self.application.routing_revision_diff(
            self._string(payload.get("revision_id"), "revision_id", 128)
        )

    def _restore_routing_revision_preview(self, payload):
        return self.application.restore_routing_revision_preview(
            self._string(payload.get("revision_id"), "revision_id", 128)
        )

    def _restore_routing_revision(self, payload):
        return self.application.restore_routing_revision(
            self._string(payload.get("revision_id"), "revision_id", 128),
            self._string(
                payload.get("expected_current_revision_id"),
                "expected_current_revision_id",
                128,
            ),
        )
