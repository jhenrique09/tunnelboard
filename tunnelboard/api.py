# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Loopback-only FastAPI adapter for the TunnelBoard application facade."""

from __future__ import annotations

import asyncio
import json
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, Query, Request, UploadFile, WebSocket, WebSocketDisconnect, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.staticfiles import StaticFiles

from .app_paths import ApplicationPaths, DEFAULT_PATHS
from .application import API_VERSION, TunnelBoardApplication, validated_driver_options
from .application_models import CreateVpnInput, FavoriteServiceInput, FirstResourceSetupInput, ImportConnectionsInput, RouteEditInput, RouteInput, UpdateVpnInput, UploadedFile
from .clients import MAX_BUNDLE_BYTES, MAX_PROFILE_BYTES, MAX_SUPPORT_FILES
from .containers import DEFAULT_LOG_TAIL, MAX_LOG_TAIL, ContainerService
from .core import DEFAULT_CONFIG
from .credentials import CredentialStoreError, CredentialStoreReadiness
from .diagnostic_logging import report_exception
from .diagnostics import ContainerDiagnosticService
from .destination_diagnostics import DestinationDiagnosticService
from .errors import (
    OrganizationConflictError,
    RouteConflictError,
    RouteReviewStaleError,
    TunnelBoardError,
    operator_message_of,
)
from .monitoring import VpnStateStore
from .operations import OperationExecutor
from .prerequisites import check_prerequisites
from .preferences import PreferenceService
from .route_apply import RouteApplyService
from .runtime import ContainerRuntimeUnavailableError, resolve_runtime
from .services import DEFAULT_SERVICE_LOG_TAIL, MAX_SERVICE_LOG_TAIL


MAX_REQUEST_BYTES = 65 * 1024 * 1024
MAX_DRIVER_CONFIG_BYTES = 8 * 1024
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'self'; object-src 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
DEFAULT_STATIC_DIRECTORY = DEFAULT_PATHS.web


class RouteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["domain", "ip", "network"]
    value: str = Field(min_length=1, max_length=253)
    end: str | None = Field(default=None, min_length=1, max_length=45)
    alias: str | None = Field(default=None, min_length=1, max_length=253)
    transfer: bool = False


class RouteEditRequest(RouteRequest):
    original_kind: Literal["domain", "ip", "network"]
    original_value: str = Field(min_length=1, max_length=253)


class PrerequisiteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    runtime: Literal["auto", "docker", "podman"] = "auto"


class RemoveVpnRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm_name: str = Field(min_length=1, max_length=63)


class ExportConnectionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    connections: list[str] = Field(min_length=1, max_length=256)
    include_credentials: bool = False


class AuthSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fields: dict[str, str] = Field(min_length=1, max_length=8)
    remember: bool = False


class GatewayCertificateConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    gateway_certificate_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class DiagnosticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: Literal["ping", "traceroute", "curl"]
    target: str = Field(min_length=1, max_length=2048)


class NameLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str = Field(min_length=1, max_length=2048)


class DestinationDiagnosticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    destination: str = Field(min_length=1, max_length=2048)
    port: int | None = Field(default=None, ge=1, le=65535)


class FavoriteServiceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    protocol: Literal["http", "https", "ssh", "tcp"]
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    path: str | None = Field(default=None, max_length=2048)
    action: Literal["open", "copy"]
    probe_interval_seconds: Literal[60, 300, 900, 1800] | None = None
    routing_pending: bool = False


class FavoriteServiceOrderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service_ids: list[str] = Field(max_length=256)


class FirstResourceSetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    route: RouteRequest
    destination: str | None = Field(default=None, max_length=2048)
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    internal_dns: str | None = Field(default=None, max_length=45)
    service: FavoriteServiceRequest | None = None

    def to_input(self) -> FirstResourceSetupInput:
        return FirstResourceSetupInput(
            route=RouteInput(**self.route.model_dump()),
            destination=self.destination,
            destination_port=self.destination_port,
            internal_dns=self.internal_dns,
            service=(
                FavoriteServiceInput(**self.service.model_dump())
                if self.service is not None
                else None
            ),
        )


class ApplicationPreferencesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    show_in_tray: bool
    start_at_login: bool
    locale: Literal["system", "en", "pt-BR"]


class ApplyRoutesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision_id: str = Field(min_length=1, max_length=128)
    acknowledged_connections: list[str] = Field(default_factory=list, max_length=256)


class RouteSyncSaveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_revision: str = Field(min_length=1, max_length=128)
    add: list[str] = Field(default_factory=list, max_length=1024)
    remove: list[str] = Field(default_factory=list, max_length=1024)
    ignore: list[str] = Field(default_factory=list, max_length=1024)


class RouteSyncReviewedRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")


class RouteSyncSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["off", "notify", "sync_automatically"]


class RouteSyncRestoreIgnoredRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    networks: list[str] | None = Field(default=None, max_length=1024)


class RouteOriginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1, max_length=255)
    origin: Literal["manual", "vpn"]
    expected_revision: str = Field(min_length=1, max_length=128)


class RouteOriginClearRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_revision: str | None = Field(default=None, max_length=128)


class RestoreRoutingRevisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_current_revision_id: str = Field(min_length=1, max_length=128)


class FavoriteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    favorite: bool
    revision: str | None = Field(default=None, max_length=64)


class GroupAssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    group: str | None = Field(default=None, max_length=64)
    revision: str | None = Field(default=None, max_length=64)


class GroupRenameRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)
    revision: str = Field(min_length=1, max_length=64)


class OrganizationRevisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(min_length=1, max_length=64)


def _host_name(host_header: str) -> str | None:
    try:
        return urlparse(f"//{host_header}").hostname
    except ValueError:
        return None


def _origin_is_loopback(origin: str | None) -> bool:
    if not origin:
        return False
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and parsed.hostname in LOOPBACK_HOSTS


def _request_origin(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if origin:
        return origin
    referer = request.headers.get("referer")
    if not referer:
        return None
    parsed = urlparse(referer)
    return f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else None


def _driver_options(raw: str) -> dict[str, object]:
    try:
        document = json.loads(raw or "{}")
    except json.JSONDecodeError as error:
        raise TunnelBoardError(f"driver_config is not valid JSON: {error}") from error
    return validated_driver_options(document)


def _error(
    status_code: int,
    code: str,
    arguments: dict[str, object] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "arguments": arguments or {}},
    )


def _secure(response: Response) -> Response:
    for name, value in SECURITY_HEADERS.items():
        if name == "Content-Security-Policy" and response.headers.get("content-type", "").startswith("text/html"):
            continue
        response.headers[name] = value
    response.headers["Cache-Control"] = "no-store"
    return response


async def _uploads(profile: UploadFile | None, support_files: list[UploadFile] | None) -> tuple[UploadedFile | None, tuple[UploadedFile, ...]]:
    support = support_files or []
    if len(support) > MAX_SUPPORT_FILES:
        if profile is not None:
            await profile.close()
        for upload in support:
            await upload.close()
        raise TunnelBoardError(f"an imported bundle can contain at most {MAX_SUPPORT_FILES} support files")
    primary = None
    total = 0
    if profile is not None:
        content = await profile.read(MAX_PROFILE_BYTES + 1)
        await profile.close()
        total = len(content)
        primary = UploadedFile(profile.filename or "", content)
    files = []
    for upload in support:
        content = await upload.read(max(0, MAX_BUNDLE_BYTES - total) + 1)
        await upload.close()
        total += len(content)
        files.append(UploadedFile(upload.filename or "", content))
    return primary, tuple(files)


def create_app(
    config_path: Path = DEFAULT_CONFIG,
    *,
    static_directory: Path | None = DEFAULT_STATIC_DIRECTORY,
    csrf_token: str | None = None,
    application: TunnelBoardApplication | None = None,
    prerequisite_checker=check_prerequisites,
    client_service=None,
    container_service: ContainerService | None = None,
    operation_executor: OperationExecutor | None = None,
    state_store: VpnStateStore | None = None,
    route_apply_service: RouteApplyService | None = None,
    image_builder=None,
    diagnostic_service: ContainerDiagnosticService | None = None,
    destination_diagnostic_service: DestinationDiagnosticService | None = None,
    notification_sink=None,
    status_sink=None,
    activity_sink=None,
    preference_service: PreferenceService | None = None,
    host_tun_provider_factory=None,
    monitor_connections: bool = False,
) -> FastAPI:
    """Build the local API.

    ``monitor_connections`` polls connections even without a notification or
    status sink: the browser server has neither, and without the poll the status
    long-poll never advanced and the unavailable-page lease was never published.
    """
    token = csrf_token or secrets.token_urlsafe(32)
    owns_application = application is None
    options = {
        "prerequisite_checker": prerequisite_checker,
        "client_service": client_service,
        "container_service": container_service,
        "operation_executor": operation_executor,
        "state_store": state_store,
        "route_apply_service": route_apply_service,
        "diagnostic_service": diagnostic_service,
        "destination_diagnostic_service": destination_diagnostic_service,
        "notification_sink": notification_sink,
        "status_sink": status_sink,
        "activity_sink": activity_sink,
        "runtime_resolver": lambda preference: resolve_runtime(preference),
        "preference_service": preference_service,
    }
    if image_builder is not None:
        options["image_builder"] = image_builder
    if host_tun_provider_factory is not None:
        options["host_tun_provider_factory"] = host_tun_provider_factory
    domain = application or TunnelBoardApplication(config_path, **options)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        domain.start_background_services()
        if domain.abandoned_operations:
            print(f"{domain.abandoned_operations} operation(s) left running by a previous process were marked as interrupted")
        monitor = (
            asyncio.create_task(domain.monitor_connections())
            if monitor_connections or notification_sink is not None or status_sink is not None
            else None
        )
        try:
            yield
        finally:
            if monitor is not None:
                monitor.cancel()
                try:
                    await monitor
                except asyncio.CancelledError:
                    pass
            if owns_application:
                domain.shutdown()

    app = FastAPI(title="TunnelBoard local API", version="1.0", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.csrf_token = token
    app.state.application = domain

    @app.middleware("http")
    async def local_security(request: Request, call_next):
        if _host_name(request.headers.get("host", "")) not in LOOPBACK_HOSTS:
            return _secure(_error(400, "error.invalid_host"))
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) > MAX_REQUEST_BYTES:
                    return _secure(_error(413, "error.request_too_large"))
            except ValueError:
                return _secure(_error(400, "error.invalid_content_length"))
        if request.method in MUTATING_METHODS:
            if not _origin_is_loopback(_request_origin(request)):
                return _secure(_error(403, "error.invalid_origin"))
            supplied = request.headers.get("x-tunnelboard-csrf")
            if not supplied or not secrets.compare_digest(supplied, token):
                return _secure(_error(403, "error.invalid_csrf"))
        return _secure(await call_next(request))

    @app.exception_handler(RouteConflictError)
    async def route_conflict_handler(_request: Request, error: RouteConflictError):
        return JSONResponse(
            status_code=409,
            content={**error.to_dict(), "code": "error.route_conflict", "arguments": {}},
        )

    @app.exception_handler(RouteReviewStaleError)
    async def stale_route_review_handler(_request: Request, error: RouteReviewStaleError):
        return JSONResponse(status_code=409, content=error.to_dict())

    @app.exception_handler(OrganizationConflictError)
    async def organization_conflict_handler(
        _request: Request, error: OrganizationConflictError
    ):
        return JSONResponse(status_code=409, content=error.to_dict())

    @app.exception_handler(ContainerRuntimeUnavailableError)
    async def runtime_unavailable_handler(_request: Request, error: ContainerRuntimeUnavailableError):
        return JSONResponse(
            status_code=503,
            content={
                "code": "prerequisite.runtime.unavailable",
                "arguments": {},
                "runtime": error.availability.to_dict(),
            },
        )

    @app.exception_handler(TunnelBoardError)
    async def vpn_hub_error_handler(_request: Request, error: TunnelBoardError):
        operator_message = operator_message_of(error)
        if isinstance(error, CredentialStoreError) and error.outcome in {
            CredentialStoreReadiness.SERVICE_UNAVAILABLE,
            CredentialStoreReadiness.LOCKED_OR_DENIED,
            CredentialStoreReadiness.DEPENDENCY_MISSING,
        }:
            # The request was valid; the vault could not serve it right now.
            status_code = 503
        else:
            status_code = 400
        return _error(
            status_code,
            operator_message.code if operator_message else "error.invalid_request",
            dict(operator_message.arguments) if operator_message else None,
        )

    @app.exception_handler(Exception)
    async def unexpected_error_handler(_request: Request, error: Exception):
        # A JSON body the interface can localize, never a traceback.
        report_exception(error, context="unexpected API error")
        return _error(500, "error.internal")

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_request: Request, error: RequestValidationError):
        return _error(422, "error.validation")

    @app.get(f"/api/{API_VERSION}/system")
    def system_info(request: Request):
        return {
            **domain.system_info(
                transport="http",
                accept_language=request.headers.get("accept-language"),
            ),
            "csrf_token": token,
        }

    # POST, so the loopback origin and CSRF checks guard the outbound request.
    @app.post(f"/api/{API_VERSION}/updates/check")
    def check_for_updates():
        return domain.check_for_updates()

    @app.get(f"/api/{API_VERSION}/preferences")
    def application_preferences():
        return domain.application_preferences()

    @app.put(f"/api/{API_VERSION}/preferences")
    def update_application_preferences(payload: ApplicationPreferencesRequest):
        return domain.update_application_preferences(
            show_in_tray=payload.show_in_tray,
            start_at_login=payload.start_at_login,
            locale=payload.locale,
        )

    @app.get(f"/api/{API_VERSION}/drivers")
    def list_drivers():
        return domain.drivers()

    @app.get(f"/api/{API_VERSION}/drivers/{{kind}}/capabilities")
    def driver_capabilities(kind: str):
        return domain.driver_capabilities(kind)

    @app.get(f"/api/{API_VERSION}/host-tun-provider")
    def host_tun_provider_info():
        return domain.host_tun_provider_info()

    @app.get(f"/api/{API_VERSION}/prerequisites")
    def prerequisites():
        return domain.prerequisites()

    @app.post(f"/api/{API_VERSION}/prerequisites/check")
    def run_prerequisite_check(payload: PrerequisiteRequest):
        return domain.check_prerequisites(runtime=payload.runtime)

    @app.get(f"/api/{API_VERSION}/vpns")
    def list_vpns():
        return domain.vpn_snapshot()

    @app.get(f"/api/{API_VERSION}/connection-organization")
    def connection_organization():
        return domain.organization_snapshot()

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/favorite")
    def set_connection_favorite(client: str, payload: FavoriteRequest):
        return domain.set_connection_favorite(client, payload.favorite, payload.revision)

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/group")
    def assign_connection_group(client: str, payload: GroupAssignmentRequest):
        return domain.assign_connection_group(client, payload.group, payload.revision)

    @app.put(f"/api/{API_VERSION}/connection-groups/{{group}}")
    def rename_connection_group(group: str, payload: GroupRenameRequest):
        return domain.rename_connection_group(group, payload.name, payload.revision)

    @app.delete(f"/api/{API_VERSION}/connection-groups/{{group}}")
    def remove_connection_group(group: str, payload: OrganizationRevisionRequest):
        return domain.remove_connection_group(group, payload.revision)

    @app.post(
        f"/api/{API_VERSION}/connection-groups/{{group}}/{{action}}",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def connection_group_lifecycle(
        group: str, action: Literal["start", "stop", "restart"]
    ):
        return domain.group_lifecycle(group, action)

    @app.post(f"/api/{API_VERSION}/connections/export")
    def export_connections(payload: ExportConnectionsRequest):
        return domain.export_connections(
            tuple(payload.connections), payload.include_credentials
        )

    @app.post(f"/api/{API_VERSION}/connections/import/inspect")
    async def inspect_connection_archive(archive: UploadFile = File()):
        content = await archive.read(MAX_REQUEST_BYTES + 1)
        return await asyncio.to_thread(
            domain.inspect_connection_archive,
            UploadedFile(archive.filename or "", content),
        )

    @app.post(f"/api/{API_VERSION}/connections/import", status_code=status.HTTP_202_ACCEPTED)
    async def import_connections(
        archive: UploadFile = File(),
        connections: str = Form(max_length=16 * 1024),
        secret_key: str = Form(default="", max_length=128),
        restore_credentials: bool = Form(default=True),
    ):
        try:
            selected = json.loads(connections)
        except json.JSONDecodeError as error:
            raise TunnelBoardError("connections must be a JSON array") from error
        if not isinstance(selected, list) or not all(isinstance(item, str) for item in selected):
            raise TunnelBoardError("connections must be a JSON array of names")
        content = await archive.read(MAX_REQUEST_BYTES + 1)
        return await asyncio.to_thread(
            domain.import_connections,
            ImportConnectionsInput(
                UploadedFile(archive.filename or "", content),
                tuple(selected),
                secret_key,
                restore_credentials,
            ),
        )

    @app.get(f"/api/{API_VERSION}/vpns/events")
    def wait_for_vpn_status(after: int = Query(default=0, ge=0, le=2_147_483_647)):
        return domain.wait_for_status_change(after)

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/logs")
    def compose_logs(client: str, tail: int = Query(default=DEFAULT_LOG_TAIL, ge=1, le=MAX_LOG_TAIL)):
        return domain.compose_logs(client, tail)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/diagnostics")
    def run_diagnostic(client: str, payload: DiagnosticRequest):
        return domain.run_diagnostic(client, payload.tool, payload.target)

    @app.post(f"/api/{API_VERSION}/name-lookup")
    async def lookup_name(payload: NameLookupRequest):
        return await asyncio.to_thread(domain.lookup_name, payload.address)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/destination-diagnostics")
    async def diagnose_destination(client: str, payload: DestinationDiagnosticRequest):
        return await asyncio.to_thread(
            domain.diagnose_destination,
            client,
            payload.destination,
            payload.port,
        )

    @app.delete(f"/api/{API_VERSION}/vpns/{{client}}/destination-diagnostics")
    def cancel_destination_diagnostic(client: str):
        return domain.cancel_destination_diagnostic(client)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/resource-setup/preview")
    def preview_first_resource(client: str, payload: FirstResourceSetupRequest):
        return domain.preview_first_resource(client, payload.to_input())

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/resource-setup")
    def save_first_resource(client: str, payload: FirstResourceSetupRequest):
        return domain.save_first_resource(client, payload.to_input())

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/resource-setup/test")
    async def test_first_resource(client: str, payload: DestinationDiagnosticRequest):
        if payload.port is None:
            raise TunnelBoardError("resource setup tests require a port")
        return await asyncio.to_thread(
            domain.test_first_resource,
            client,
            payload.destination,
            payload.port,
        )

    @app.websocket(f"/api/{API_VERSION}/vpns/{{client}}/shell")
    async def container_shell(websocket: WebSocket, client: str):
        protocols = [value.strip() for value in websocket.headers.get("sec-websocket-protocol", "").split(",") if value.strip()]
        supplied = protocols[1] if len(protocols) == 2 and protocols[0] == "tunnelboard" else ""
        if (_host_name(websocket.headers.get("host", "")) not in LOOPBACK_HOSTS or not _origin_is_loopback(websocket.headers.get("origin")) or not supplied or not secrets.compare_digest(supplied, token)):
            await websocket.close(code=1008)
            return
        await websocket.accept(subprotocol="tunnelboard")
        try:
            # Opening a shell inspects the runtime and spawns a process.
            process = await asyncio.to_thread(domain.open_shell, client)
        except (OSError, TunnelBoardError) as error:
            localized = getattr(domain, "operator_text", None)
            text = (
                localized(error, accept_language=websocket.headers.get("accept-language"))
                if localized is not None
                else None
            )
            await websocket.send_text(
                f"{text}\n" if text else f"Could not open the container shell: {error}\n"
            )
            await websocket.close(code=1011)
            return

        async def send_output() -> None:
            while chunk := await asyncio.to_thread(process.read, 4096):
                await websocket.send_bytes(chunk)

        async def receive_input() -> None:
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    raise WebSocketDisconnect(message.get("code", 1000))
                if message.get("bytes") is not None:
                    await asyncio.to_thread(process.write, message["bytes"])
                    continue
                try:
                    control = json.loads(message.get("text") or "null")
                except json.JSONDecodeError:
                    continue
                if not isinstance(control, dict) or control.get("type") != "resize":
                    continue
                rows, columns = control.get("rows"), control.get("columns")
                if isinstance(rows, int) and not isinstance(rows, bool) and 5 <= rows <= 200 and isinstance(columns, int) and not isinstance(columns, bool) and 10 <= columns <= 500:
                    await asyncio.to_thread(process.resize, rows, columns)

        output_task = asyncio.create_task(send_output())
        input_task = asyncio.create_task(receive_input())
        try:
            done, pending = await asyncio.wait({output_task, input_task}, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            for task in pending:
                task.cancel()
        except (OSError, RuntimeError, WebSocketDisconnect):
            pass
        finally:
            for task in (output_task, input_task):
                task.cancel()
            try:
                await asyncio.to_thread(process.close)
            except (EOFError, OSError):
                pass

    def lifecycle_endpoint(selected_action: str):
        # A closure, not a default argument: FastAPI exposes every parameter of an
        # endpoint, so a default would let a query string choose the action.
        def endpoint(client: str):
            return domain.lifecycle(client, selected_action)

        return endpoint

    for action, path, method in (("start", "start", "POST"), ("stop", "stop", "POST"), ("restart", "restart", "POST"), ("test", "test", "POST"), ("remove_container", "container", "DELETE")):
        endpoint = lifecycle_endpoint(action)
        app.add_api_route(f"/api/{API_VERSION}/vpns/{{client}}/{path}", endpoint, methods=[method], status_code=status.HTTP_202_ACCEPTED)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/auth/{{challenge}}/submit")
    def submit_auth(client: str, challenge: str, payload: AuthSubmitRequest):
        return domain.submit_auth(
            client, challenge, payload.fields, remember=payload.remember
        )

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/gateway-certificate/{{challenge}}/confirm")
    def confirm_gateway_certificate(client: str, challenge: str, payload: GatewayCertificateConfirmRequest):
        return domain.confirm_gateway_certificate(client, challenge, payload.gateway_certificate_sha256)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/auth/{{challenge}}/cancel")
    def cancel_auth(client: str, challenge: str):
        return domain.cancel_auth(client, challenge)

    @app.delete(f"/api/{API_VERSION}/vpns/{{client}}", status_code=status.HTTP_202_ACCEPTED)
    def remove_vpn(client: str, payload: RemoveVpnRequest):
        return domain.remove_vpn(client, payload.confirm_name)

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/configuration")
    async def update_vpn_configuration(client: str, name: str | None = Form(default=None, min_length=1, max_length=63), authentication: str = Form(min_length=1, max_length=32), driver_config: str = Form(default="{}", max_length=MAX_DRIVER_CONFIG_BYTES), credentials: Literal["keep", "replace", "remove"] = Form(default="keep"), username: str = Form(default="", max_length=1024), password: str = Form(default="", max_length=4096), profile: UploadFile | None = File(default=None), support_files: list[UploadFile] | None = File(default=None)):
        primary, files = await _uploads(profile, support_files)
        return await asyncio.to_thread(
            domain.update_vpn_configuration,
            client,
            UpdateVpnInput(name=name or client, authentication=authentication, driver_config=_driver_options(driver_config), credentials=credentials, username=username, password=password, profile=primary, support_files=files),
        )

    @app.post(f"/api/{API_VERSION}/vpns", status_code=status.HTTP_202_ACCEPTED)
    async def create_vpn(name: str = Form(min_length=1, max_length=63), username: str = Form(default="", max_length=1024), password: str = Form(default="", max_length=4096), driver: str = Form(default="openvpn", max_length=63), authentication: str = Form(default="", max_length=32), driver_config: str = Form(default="{}", max_length=MAX_DRIVER_CONFIG_BYTES), profile: UploadFile | None = File(default=None), support_files: list[UploadFile] | None = File(default=None)):
        primary, files = await _uploads(profile, support_files)
        # Creation validates, stores the profile and writes the vault before it
        # queues the start; none of that may run on the event loop.
        return await asyncio.to_thread(domain.create_vpn, CreateVpnInput(name=name, username=username, password=password, driver=driver, authentication=authentication, driver_config=_driver_options(driver_config), profile=primary, support_files=files))

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def list_routes(client: str):
        return domain.list_routes(client)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def add_route(client: str, payload: RouteRequest):
        return domain.add_route(client, RouteInput(**payload.model_dump()))

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def edit_route(client: str, payload: RouteEditRequest):
        return domain.edit_route(client, RouteEditInput(**payload.model_dump()))

    @app.delete(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def remove_route(client: str, kind: Literal["domain", "ip", "network"] = Query(), value: str = Query(min_length=1, max_length=253)):
        return domain.remove_route(client, kind, value)

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/route-sync")
    def route_sync_status(client: str):
        return domain.route_sync_status(client)

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/route-sync/review")
    def route_sync_review(client: str):
        return domain.route_sync_review(client)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/route-sync/check")
    def route_sync_check(client: str):
        return domain.route_sync_check(client)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/route-sync/save")
    def route_sync_save(client: str, payload: RouteSyncSaveRequest):
        return domain.route_sync_save(
            client,
            expected_fingerprint=payload.expected_fingerprint,
            expected_revision=payload.expected_revision,
            add=tuple(payload.add),
            remove=tuple(payload.remove),
            ignore=tuple(payload.ignore),
        )

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/route-sync/mark-reviewed")
    def route_sync_mark_reviewed(client: str, payload: RouteSyncReviewedRequest):
        return domain.route_sync_mark_reviewed(client, payload.expected_fingerprint)

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/route-sync/settings")
    def route_sync_settings(client: str, payload: RouteSyncSettingsRequest):
        return domain.route_sync_settings(client, payload.mode)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/route-sync/ignored/restore")
    def route_sync_restore_ignored(client: str, payload: RouteSyncRestoreIgnoredRequest):
        return domain.route_sync_restore_ignored(
            client, tuple(payload.networks) if payload.networks is not None else None
        )

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/routes/origin")
    def route_origin_set(client: str, payload: RouteOriginRequest):
        return domain.route_origin_set(
            client, payload.value, payload.origin, payload.expected_revision
        )

    @app.post(f"/api/{API_VERSION}/routes/origins/clear")
    def route_origin_clear_all(payload: RouteOriginClearRequest):
        return domain.route_origin_clear_all(payload.expected_revision)

    @app.post(f"/api/{API_VERSION}/ui-actions/take")
    def take_ui_actions():
        return domain.take_ui_actions()

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/services/preview")
    def preview_favorite_service(client: str, payload: FavoriteServiceRequest):
        return domain.preview_favorite_service(
            client, FavoriteServiceInput(**payload.model_dump())
        )

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/services")
    def add_favorite_service(client: str, payload: FavoriteServiceRequest):
        return domain.add_favorite_service(
            client, FavoriteServiceInput(**payload.model_dump())
        )

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/services/order")
    def reorder_favorite_services(client: str, payload: FavoriteServiceOrderRequest):
        return domain.reorder_favorite_services(client, tuple(payload.service_ids))

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/services/{{service_id}}")
    def edit_favorite_service(
        client: str, service_id: str, payload: FavoriteServiceRequest
    ):
        return domain.edit_favorite_service(
            client, service_id, FavoriteServiceInput(**payload.model_dump())
        )

    @app.delete(f"/api/{API_VERSION}/vpns/{{client}}/services/{{service_id}}")
    def remove_favorite_service(client: str, service_id: str):
        return domain.remove_favorite_service(client, service_id)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/services/{{service_id}}/test", status_code=status.HTTP_202_ACCEPTED)
    def test_favorite_service(client: str, service_id: str):
        return domain.test_favorite_service(client, service_id)

    @app.delete(f"/api/{API_VERSION}/vpns/{{client}}/services/{{service_id}}/test")
    def cancel_favorite_service_test(client: str, service_id: str):
        return domain.cancel_favorite_service_test(client, service_id)

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/services/{{service_id}}/action")
    def favorite_service_action(
        client: str, service_id: str, action: Literal["open", "copy"] | None = None
    ):
        return domain.favorite_service_action(client, service_id, action)

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/services/legacy-conversion")
    def preview_legacy_service_conversion(client: str):
        return domain.preview_legacy_service_conversion(client)

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/services/legacy-conversion")
    def convert_legacy_services(client: str):
        return domain.convert_legacy_services(client)

    @app.get(f"/api/{API_VERSION}/routes/apply-status")
    def route_apply_status():
        return domain.route_apply_status()

    @app.get(f"/api/{API_VERSION}/routes/transport-exclusion")
    def transport_exclusion_report():
        return domain.transport_exclusion_report()

    @app.get(f"/api/{API_VERSION}/routes/review")
    def route_change_review():
        return domain.route_change_review()

    @app.get(f"/api/{API_VERSION}/routes/history")
    def routing_history(limit: int = Query(default=20, ge=1, le=50), offset: int = Query(default=0, ge=0, le=10_000)):
        return domain.routing_history_page(limit=limit, offset=offset)

    @app.get(f"/api/{API_VERSION}/routes/history/{{revision_id}}/diff")
    def routing_revision_diff(revision_id: str):
        return domain.routing_revision_diff(revision_id)

    @app.get(f"/api/{API_VERSION}/routes/history/{{revision_id}}/restore-preview")
    def restore_routing_revision_preview(revision_id: str):
        return domain.restore_routing_revision_preview(revision_id)

    @app.post(f"/api/{API_VERSION}/routes/history/{{revision_id}}/restore")
    def restore_routing_revision(revision_id: str, payload: RestoreRoutingRevisionRequest):
        return domain.restore_routing_revision(
            revision_id, payload.expected_current_revision_id
        )

    @app.get(f"/api/{API_VERSION}/routing-service/logs")
    def routing_service_logs(tail: int = Query(default=DEFAULT_SERVICE_LOG_TAIL, ge=1, le=MAX_SERVICE_LOG_TAIL)):
        return domain.routing_service_logs(tail)

    @app.post(f"/api/{API_VERSION}/routing-service/setup", status_code=status.HTTP_202_ACCEPTED)
    def setup_routing_service():
        return domain.setup_routing_service()

    @app.post(f"/api/{API_VERSION}/container-runtime/rootful", status_code=status.HTTP_202_ACCEPTED)
    def enable_rootful_podman():
        return domain.enable_rootful_podman()

    @app.post(f"/api/{API_VERSION}/routing-service/stop", status_code=status.HTTP_202_ACCEPTED)
    def stop_routing_service():
        return domain.stop_routing_service()

    @app.post(f"/api/{API_VERSION}/routing-service/uninstall", status_code=status.HTTP_202_ACCEPTED)
    def uninstall_routing_service():
        return domain.uninstall_routing_service()

    @app.post(f"/api/{API_VERSION}/application/uninstall-preparation", status_code=status.HTTP_202_ACCEPTED)
    def prepare_uninstall():
        return domain.prepare_uninstall()

    @app.post(f"/api/{API_VERSION}/routes/apply", status_code=status.HTTP_202_ACCEPTED)
    def apply_routes(
        payload: ApplyRoutesRequest,
        force: bool = Query(default=False),
    ):
        return domain.apply_routes(
            force=force,
            expected_revision_id=payload.expected_revision_id,
            acknowledged_connections=tuple(payload.acknowledged_connections),
        )

    @app.get(f"/api/{API_VERSION}/operations/{{operation_id}}")
    def get_operation(operation_id: str):
        return domain.operation(operation_id)

    if static_directory is not None and static_directory.is_dir():
        app.mount("/", StaticFiles(directory=static_directory, html=True), name="web")
    return app


def create_app_data_development_app() -> FastAPI:
    """Create the browser development API against existing platform AppData."""
    paths = ApplicationPaths.checkout_with_platform_data()
    if not paths.config.is_file():
        raise TunnelBoardError(
            f"platform AppData configuration not found: {paths.config}"
        )
    return create_app(paths.config, monitor_connections=True)
