"""Loopback-only HTTP API for the VPN Hub web application."""

from __future__ import annotations

import json
import asyncio
import re
import secrets
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, Query, Request, UploadFile, WebSocket, WebSocketDisconnect, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.staticfiles import StaticFiles
from vpnhub_tunnel_contract import Challenge, ContractError, Observation

from .auth import AuthCoordinator, challenge_view, has_stored_credentials
from .build import ensure_image
from .clients import (
    MAX_BUNDLE_BYTES,
    MAX_PROFILE_BYTES,
    MAX_SUPPORT_FILES,
    ClientFileStore,
    ClientImport,
    ClientService,
    ClientUpdate,
)
from .containers import (
    DEFAULT_LOG_TAIL,
    MAX_LOG_TAIL,
    ContainerService,
)
from .core import (
    Client,
    DEFAULT_CONFIG,
    DEFAULT_DRIVER,
    ROOT,
    command_deactivate,
    command_uninstall_service,
    ensure_local_config,
    load_settings,
    sing_box_service_state,
)
from .drivers import catalogue, driver_for, resolve_driver_kind
from .drivers import trust as driver_trust
from .diagnostics import ContainerDiagnosticService
from .images import record_store
from .errors import RouteConflictError, VpnHubError
from .host_tun import host_tun_provider
from .installation import install_configured_sing_box
from .prerequisites import PrerequisiteReport, check_prerequisites
from .operations import OperationExecutor, OperationStore
from .monitoring import VpnStateStore
from .routes import RouteService, client_routes
from .route_activation import RouteActivationCoordinator
from .route_apply import RouteApplyService
from .runtime import (
    ContainerRuntimeUnavailableError,
    default_runner,
    resolve_runtime,
)
from .services import (
    DEFAULT_SERVICE_LOG_TAIL,
    MAX_SERVICE_LOG_TAIL,
    native_service_logs,
)
from .storage import ConfigRepository
from .tunnel import TunnelAdapter


API_VERSION = "v1"
MAX_REQUEST_BYTES = 12 * 1024 * 1024
MAX_DRIVER_CONFIG_BYTES = 8 * 1024
MAX_DRIVER_OPTIONS = 24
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
DEFAULT_STATIC_DIRECTORY = ROOT / "web" / "build"


def _first_use_fortinet_digest(
    client: Client, observation: Observation | None
) -> str | None:
    """Return a driver-discovered first-use pin, never a replacement."""
    if (
        client.driver != "fortinet"
        or client.driver_options.get("trusted_cert") is not None
        or observation is None
    ):
        return None
    digest = observation.gateway_certificate_sha256
    return digest if digest and re.fullmatch(r"[0-9a-f]{64}", digest) else None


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
    deep: bool = False
    confirm_ephemeral_container: bool = False


class RemoveVpnRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_name: str = Field(min_length=1, max_length=63)


class InstallSingBoxRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_version: str = Field(min_length=1, max_length=32)


class AuthSubmitRequest(BaseModel):
    """The operator's answer to one challenge.

    Bounded and typed, and deliberately not echoed anywhere: the response body is
    never returned, never logged, and never written to the operation record.
    """

    model_config = ConfigDict(extra="forbid")

    fields: dict[str, str] = Field(min_length=1, max_length=8)


class GatewayCertificateConfirmRequest(BaseModel):
    """One reviewed public fingerprint, never an instruction to trust any value."""

    model_config = ConfigDict(extra="forbid")

    gateway_certificate_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class DiagnosticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: Literal["ping", "traceroute", "curl"]
    target: str = Field(min_length=1, max_length=2048)


PrerequisiteChecker = Callable[..., PrerequisiteReport]
NotificationSink = Callable[[str, str, str | None], None]


def _host_name(host_header: str) -> str | None:
    try:
        parsed = urlparse(f"//{host_header}")
        return parsed.hostname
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
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}"


def _driver_options(raw: str) -> dict[str, object]:
    """Parse the typed driver options a connection was created with.

    A bounded object of scalars, not an arbitrary environment map: the selected
    driver validates it, and nothing here may become a container command argument
    without having passed that validation first.
    """
    try:
        document = json.loads(raw or "{}")
    except json.JSONDecodeError as error:
        raise VpnHubError(f"driver_config is not valid JSON: {error}") from error
    return _validated_driver_options(document)


def _validated_driver_options(document: object) -> dict[str, object]:
    if not isinstance(document, dict):
        raise VpnHubError("driver_config must be a JSON object")
    if len(document) > MAX_DRIVER_OPTIONS:
        raise VpnHubError("driver_config has too many fields")
    for key, value in document.items():
        if not isinstance(key, str) or not key:
            raise VpnHubError("driver_config keys must be non-empty strings")
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            raise VpnHubError(f"driver_config.{key} must be a scalar value")
    return dict(document)


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"code": code, "message": message})


def _secure(response: Response) -> Response:
    for name, value in SECURITY_HEADERS.items():
        if name == "Content-Security-Policy" and response.headers.get(
            "content-type", ""
        ).startswith("text/html"):
            continue
        response.headers[name] = value
    response.headers["Cache-Control"] = "no-store"
    return response


def create_app(
    config_path: Path = DEFAULT_CONFIG,
    *,
    static_directory: Path | None = DEFAULT_STATIC_DIRECTORY,
    csrf_token: str | None = None,
    prerequisite_checker: PrerequisiteChecker = check_prerequisites,
    client_service: ClientService | None = None,
    container_service: ContainerService | None = None,
    operation_executor: OperationExecutor | None = None,
    state_store: VpnStateStore | None = None,
    sing_box_installer=install_configured_sing_box,
    route_apply_service: RouteApplyService | None = None,
    image_builder=ensure_image,
    diagnostic_service: ContainerDiagnosticService | None = None,
    notification_sink: NotificationSink | None = None,
) -> FastAPI:
    ensure_local_config(config_path)
    repository = ConfigRepository(config_path)
    routes = RouteService(repository)
    route_apply = route_apply_service or RouteApplyService()
    token = csrf_token or secrets.token_urlsafe(32)
    project_root = config_path.resolve().parent
    clients = client_service or ClientService(
        repository, ClientFileStore(project_root)
    )
    containers = container_service or ContainerService()
    diagnostics = diagnostic_service or ContainerDiagnosticService(containers)
    # The container service owns one, but a caller may supply a service that does
    # not; the adapter is stateless, so building one here costs nothing.
    tunnels = getattr(containers, "tunnels", None) or TunnelAdapter()
    auth = AuthCoordinator(tunnels, project_root)
    owns_executor = operation_executor is None
    if owns_executor:
        store = OperationStore(project_root / "data" / "vpnhub.sqlite3")
        # Nothing from a previous process can still be running, and a record that
        # claims otherwise is one the interface would wait on forever.
        abandoned = store.abandon_running()
        executor = OperationExecutor(store)
    else:
        executor = operation_executor
        abandoned = 0
    states = state_store or VpnStateStore(project_root / "data" / "vpnhub.sqlite3")
    transition_messages = {
        "connected": "Connected",
        "disconnected": "Connection lost",
        "reconnected": "Reconnected successfully",
        "authentication_required": "Authentication required",
    }

    def observe_statuses(settings, observations):
        current = {}
        for client in settings.clients:
            state, transition = states.observe_with_transition(
                client.name, observations[client.name]
            )
            current[client.name] = state
            if transition is not None and notification_sink is not None:
                try:
                    action_url = None
                    if transition.kind == "authentication_required":
                        payload = observations[client.name].challenge
                        if payload:
                            try:
                                pending = Challenge.from_dict(payload)
                                action_url = challenge_view(
                                    pending,
                                    client,
                                    tunnels.sign_in_url(client),
                                ).sign_in_url
                            except ContractError:
                                pass
                    notification_sink(
                        f"{client.name} · {client.descriptor.label}",
                        transition_messages[transition.kind],
                        action_url,
                    )
                except Exception:
                    # Desktop notification support must never make monitoring fail.
                    pass
        return current

    async def monitor_connections() -> None:
        while True:
            try:
                settings = await asyncio.to_thread(load_settings, config_path)
                _runtime, observations = await asyncio.to_thread(
                    containers.inspect_all_with_runtime, settings
                )
                await asyncio.to_thread(observe_statuses, settings, observations)
            except asyncio.CancelledError:
                raise
            except Exception:
                # A stopped runtime is already surfaced by the API. Monitoring it
                # must remain retryable and must not take the local server down.
                pass
            await asyncio.sleep(5)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if abandoned:
            print(
                f"{abandoned} operation(s) left running by a previous process were "
                "marked as interrupted"
            )
        monitor_task = (
            asyncio.create_task(monitor_connections())
            if notification_sink is not None
            else None
        )
        try:
            yield
        finally:
            if monitor_task is not None:
                monitor_task.cancel()
                try:
                    await monitor_task
                except asyncio.CancelledError:
                    pass
            if owns_executor:
                executor.shutdown()

    app = FastAPI(
        title="VPN Hub local API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.csrf_token = token

    @app.middleware("http")
    async def local_security(request: Request, call_next):
        host = _host_name(request.headers.get("host", ""))
        if host not in LOOPBACK_HOSTS:
            return _secure(_error(400, "invalid_host", "Host must resolve to loopback"))
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) > MAX_REQUEST_BYTES:
                    return _secure(
                        _error(413, "request_too_large", "Request body is too large")
                    )
            except ValueError:
                return _secure(
                    _error(400, "invalid_content_length", "Invalid Content-Length")
                )
        if request.method in MUTATING_METHODS:
            if not _origin_is_loopback(_request_origin(request)):
                return _secure(
                    _error(403, "invalid_origin", "A loopback Origin is required")
                )
            supplied = request.headers.get("x-vpnhub-csrf")
            if not supplied or not secrets.compare_digest(supplied, token):
                return _secure(
                    _error(403, "invalid_csrf", "A valid CSRF token is required")
                )
        response = await call_next(request)
        return _secure(response)

    @app.exception_handler(RouteConflictError)
    async def route_conflict_handler(_request: Request, error: RouteConflictError):
        return JSONResponse(status_code=409, content=error.to_dict())

    @app.exception_handler(ContainerRuntimeUnavailableError)
    async def runtime_unavailable_handler(
        _request: Request, error: ContainerRuntimeUnavailableError
    ):
        return JSONResponse(
            status_code=503,
            content={
                "code": "container_runtime_unavailable",
                "message": str(error),
                "runtime": error.availability.to_dict(),
            },
        )

    @app.exception_handler(VpnHubError)
    async def vpn_hub_error_handler(_request: Request, error: VpnHubError):
        return _error(400, "invalid_request", str(error))

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_request: Request, error: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={"code": "validation_error", "errors": error.errors()},
        )

    def driver_catalogue():
        """List every driver with its capabilities and the state of its image.

        A missing image no longer makes a driver unselectable: starting one builds
        it. What the catalogue reports is whether that build is going to happen, so
        the interface can say "this will be built first" instead of "unavailable".
        """
        settings = load_settings(config_path)
        store = record_store(config_path.resolve().parent)
        try:
            runtime = resolve_runtime(settings.container_runtime)
            runner = default_runner
        except VpnHubError:
            runtime, runner = None, None
        items = []
        for entry in catalogue():
            descriptor = driver_for(entry["kind"])
            trust = driver_trust(descriptor, store, runtime, runner)
            items.append({**entry, **trust.to_dict(), "available": True,
                          "unavailable_reason": None})
        return items

    @app.get(f"/api/{API_VERSION}/system")
    def system_info():
        return {
            "api_version": API_VERSION,
            "authentication": "none",
            "bind_address": "127.0.0.1",
            "csrf_token": token,
        }

    @app.get(f"/api/{API_VERSION}/drivers")
    def list_drivers():
        return {"items": driver_catalogue()}

    @app.get(f"/api/{API_VERSION}/drivers/{{kind}}/capabilities")
    def driver_capabilities(kind: str):
        descriptor = driver_for(resolve_driver_kind(kind))
        entry = next(
            item for item in driver_catalogue() if item["kind"] == descriptor.kind
        )
        return entry

    @app.get(f"/api/{API_VERSION}/host-tun-provider")
    def host_tun_provider_info():
        settings = load_settings(config_path)
        return host_tun_provider(settings).inspect().to_dict()

    @app.get(f"/api/{API_VERSION}/prerequisites")
    def prerequisites():
        return prerequisite_checker(config_path).to_dict()

    @app.post(f"/api/{API_VERSION}/prerequisites/check")
    def run_prerequisite_check(payload: PrerequisiteRequest):
        if payload.deep and not payload.confirm_ephemeral_container:
            raise VpnHubError(
                "confirm_ephemeral_container must be true for a deep runtime probe"
            )
        return prerequisite_checker(
            config_path,
            runtime_preference=payload.runtime,
            deep=payload.deep,
            allow_deep_mutation=payload.confirm_ephemeral_container,
        ).to_dict()

    @app.post(
        f"/api/{API_VERSION}/prerequisites/install-sing-box",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def install_local_sing_box(payload: InstallSingBoxRequest):
        settings = load_settings(config_path)
        if payload.confirm_version != settings.sing_box_version:
            raise VpnHubError("confirm_version must exactly match the configured version")

        def work(update):
            update("downloading", f"Downloading sing-box {settings.sing_box_version}")
            result = sing_box_installer(config_path)
            return {
                "version": result.version,
                "asset": result.asset,
                "sha256": result.sha256,
            }

        return {"operation": executor.submit("install_sing_box", work).to_dict()}

    def pending_sign_in(observation, client):
        """The challenge on a connection, in the one shape the interface renders.

        The same view the operation record carries, so a sign-in left pending by an
        operation that ended — a restart, a timeout, a closed browser — is still
        answerable from the connection itself rather than only from the operation
        that happened to publish it first.
        """
        payload = observation.challenge
        if not payload:
            return None
        try:
            challenge = Challenge.from_dict(payload)
        except ContractError:
            return None
        return challenge_view(challenge, client, tunnels.sign_in_url(client)).to_dict()

    @app.get(f"/api/{API_VERSION}/vpns")
    def list_vpns():
        settings = load_settings(config_path)
        runtime, observations = containers.inspect_all_with_runtime(settings)
        pending_clients = set(route_apply.pending_clients(config_path))
        items = []
        current_states = observe_statuses(settings, observations)
        for client in settings.clients:
            state = current_states[client.name]
            items.append(
                {
                    "id": client.name,
                    "name": client.name,
                    "driver": client.driver,
                    "driver_label": client.descriptor.label,
                    "authentication": client.authentication.value,
                    "driver_config": dict(client.driver_options),
                    "profile_name": client.config,
                    "socks_port": client.socks_port,
                    "credentials_configured": has_stored_credentials(
                        config_path.resolve().parent, client
                    ),
                    **state.to_dict(),
                    **observations[client.name].driver_details(),
                    "challenge": pending_sign_in(observations[client.name], client),
                    "routes": [route.to_dict() for route in client_routes(client)],
                    "routes_pending_apply": client.name in pending_clients,
                }
            )
        return {"runtime": runtime.to_dict(), "items": items}

    def selected_client(client_name: str):
        settings = load_settings(config_path)
        selected = next(
            (client for client in settings.clients if client.name == client_name), None
        )
        if selected is None:
            raise VpnHubError(f"unknown client: {client_name}")
        return settings, selected

    def require_container_runtime(settings) -> None:
        availability = containers.runtime_availability(settings)
        if not availability.ready:
            raise ContainerRuntimeUnavailableError(availability)

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/logs")
    def compose_logs(
        client: str,
        tail: int = Query(default=DEFAULT_LOG_TAIL, ge=1, le=MAX_LOG_TAIL),
    ):
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        return {
            "client": selected.name,
            "tail": tail,
            "output": containers.logs(settings, selected, tail),
        }

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/diagnostics")
    def run_diagnostic(client: str, payload: DiagnosticRequest):
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        return diagnostics.run(
            settings,
            selected,
            payload.tool,
            payload.target,
        ).to_dict()

    @app.websocket(f"/api/{API_VERSION}/vpns/{{client}}/shell")
    async def container_shell(websocket: WebSocket, client: str):
        host = _host_name(websocket.headers.get("host", ""))
        origin = websocket.headers.get("origin")
        protocols = [
            value.strip()
            for value in websocket.headers.get("sec-websocket-protocol", "").split(",")
            if value.strip()
        ]
        supplied = protocols[1] if len(protocols) == 2 and protocols[0] == "vpnhub" else ""
        if (
            host not in LOOPBACK_HOSTS
            or not _origin_is_loopback(origin)
            or not supplied
            or not secrets.compare_digest(supplied, token)
        ):
            await websocket.close(code=1008)
            return
        await websocket.accept(subprotocol="vpnhub")
        try:
            settings, selected = selected_client(client)
            require_container_runtime(settings)
            process = diagnostics.open_shell(settings, selected)
        except (OSError, VpnHubError) as error:
            await websocket.send_text(f"Could not open the container shell: {error}\n")
            await websocket.close(code=1011)
            return

        async def send_output() -> None:
            while True:
                chunk = await asyncio.to_thread(process.read, 4096)
                if not chunk:
                    break
                await websocket.send_bytes(chunk)

        async def receive_input() -> None:
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    raise WebSocketDisconnect(message.get("code", 1000))
                data = message.get("bytes")
                if data is not None:
                    await asyncio.to_thread(process.write, data)
                    continue
                text = message.get("text")
                if not text:
                    continue
                try:
                    control = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(control, dict) or control.get("type") != "resize":
                    continue
                rows = control.get("rows")
                columns = control.get("columns")
                if (
                    isinstance(rows, int)
                    and not isinstance(rows, bool)
                    and 5 <= rows <= 200
                    and isinstance(columns, int)
                    and not isinstance(columns, bool)
                    and 10 <= columns <= 500
                ):
                    await asyncio.to_thread(process.resize, rows, columns)

        output_task = asyncio.create_task(send_output())
        input_task = asyncio.create_task(receive_input())
        try:
            done, pending = await asyncio.wait(
                {output_task, input_task}, return_when=asyncio.FIRST_COMPLETED
            )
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

    def _creation(imported: ClientImport):
        """The create-and-connect operation, identical for every driver."""

        def work(update):
            update("validating", f"Validating the {imported.descriptor.label} connection")
            client, warnings = clients.create(imported)
            settings = load_settings(config_path)
            image_builder(settings, client, update)
            update("starting_container", f"Starting the isolated {client.name} container")
            containers.start(settings, client)
            auth.await_authentication(settings, client, update)
            update("testing_connection", "Waiting for container health and local SOCKS")
            wait_ready_or_stop(settings, client, update)
            return {
                "client": client.name,
                "driver": client.driver,
                "socks_port": client.socks_port,
                "warnings": warnings,
            }

        return work

    def wait_ready_or_stop(
        settings,
        client,
        update,
        *,
        timeout: float = 90,
    ):
        try:
            ready = containers.wait_ready(settings, client, timeout=timeout)
            digest = None
            if (
                client.driver == "fortinet"
                and client.driver_options.get("trusted_cert") is None
            ):
                driver_status = containers.tunnels.status(settings, client)
                digest = _first_use_fortinet_digest(
                    client, driver_status.observation
                )
            if digest is not None:
                update(
                    "trusting_gateway_certificate",
                    "Saving the gateway certificate accepted on first use",
                )
                options = dict(client.driver_options)
                options["trusted_cert"] = digest
                clients.update_gateway(
                    client.name, client.authentication.value, options
                )
            return ready
        except Exception:
            try:
                containers.stop(settings, client)
            except Exception:
                pass
            raise

    def start_existing_connection(
        settings, client, update, *, force_recreate: bool = False
    ) -> None:
        """Restore one connection through the same authenticated start flow."""

        image_builder(settings, client, update)
        if force_recreate:
            update("recreating_container", f"Recreating {client.name}")
            containers.restart(settings, client)
        else:
            update("starting_container", f"Starting {client.name}")
            containers.start(settings, client)
        auth.await_authentication(settings, client, update)
        update("testing_connection", "Waiting for container health and local SOCKS")
        wait_ready_or_stop(settings, client, update)

    def recreate_existing_connection(settings, client, update) -> None:
        """Recreate after route changes without blocking on renewed sign-in."""

        image_builder(settings, client, update)
        update("recreating_container", f"Recreating {client.name}")
        containers.restart(settings, client)

        # Stored passwords still need the host coordinator, while browser and OTP
        # challenges must stay on the card after the route operation completes.
        # Run the established authentication coordinator detached from this route
        # operation, with no operation update callback to reopen a modal dialog.
        def resume_authentication() -> None:
            try:
                auth.await_authentication(
                    settings,
                    client,
                    lambda *_args, **_kwargs: None,
                )
            except Exception:
                # The driver's state and monitor remain authoritative and visible.
                pass

        threading.Thread(
            target=resume_authentication,
            name=f"vpnhub-route-auth-{client.name}",
            daemon=True,
        ).start()

    route_activation = RouteActivationCoordinator(
        route_apply,
        containers,
        recreate_existing_connection,
    )

    def lifecycle_operation(client_name: str, action: str):
        settings, selected = selected_client(client_name)
        require_container_runtime(settings)

        def work(update):
            if action == "start":
                start_existing_connection(settings, selected, update)
            elif action == "stop":
                update("stopping_container", f"Stopping {client_name}")
                containers.stop(settings, selected)
            elif action == "restart":
                image_builder(settings, selected, update)
                update("restarting_container", f"Restarting {client_name}")
                containers.restart(settings, selected)
                # A recreated container is a new connection attempt, so it asks for
                # its credential again. Skipping this left the driver holding a
                # sign-in nobody would answer while the readiness wait timed out.
                auth.await_authentication(settings, selected, update)
                update("testing_connection", "Waiting for health and local SOCKS")
                wait_ready_or_stop(settings, selected, update)
            elif action == "test":
                started_for_test = not containers.is_running(settings, selected)
                if started_for_test:
                    image_builder(settings, selected, update)
                    update("starting_container", f"Starting {client_name} before testing")
                    containers.start(settings, selected)
                    auth.await_authentication(settings, selected, update)
                update("testing_connection", "Checking container health and local SOCKS")
                if started_for_test:
                    wait_ready_or_stop(settings, selected, update, timeout=90)
                else:
                    containers.wait_ready(settings, selected, timeout=15)
            elif action == "remove_container":
                update("removing_container", f"Removing the {client_name} container")
                containers.remove(settings, selected)
            return {"client": client_name, "action": action}

        return {"operation": executor.submit(action, work).to_dict()}

    @app.post(
        f"/api/{API_VERSION}/vpns/{{client}}/start",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def start_vpn(client: str):
        return lifecycle_operation(client, "start")

    @app.post(
        f"/api/{API_VERSION}/vpns/{{client}}/stop",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def stop_vpn(client: str):
        return lifecycle_operation(client, "stop")

    @app.post(
        f"/api/{API_VERSION}/vpns/{{client}}/restart",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def restart_vpn(client: str):
        return lifecycle_operation(client, "restart")

    @app.post(
        f"/api/{API_VERSION}/vpns/{{client}}/test",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def test_vpn(client: str):
        return lifecycle_operation(client, "test")

    @app.delete(
        f"/api/{API_VERSION}/vpns/{{client}}/container",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def remove_vpn_container(client: str):
        return lifecycle_operation(client, "remove_container")

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/auth/{{challenge}}/submit")
    def submit_auth(client: str, challenge: str, payload: AuthSubmitRequest):
        """Deliver the answer in memory, keyed by challenge ID.

        Single use, expiry, replay rejection and the ban on automatic retry after a
        rejection are enforced by the driver, so they hold no matter which caller
        reaches this endpoint. The response body is never echoed back.
        """
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        auth.submit(settings, selected, challenge, payload.fields)
        return {"accepted": True, "client": selected.name}

    @app.post(
        f"/api/{API_VERSION}/vpns/{{client}}/gateway-certificate/"
        "{challenge}/confirm"
    )
    def confirm_gateway_certificate(
        client: str,
        challenge: str,
        payload: GatewayCertificateConfirmRequest,
    ):
        """Persist and answer the exact certificate challenge still in flight.

        The running driver remains blocked inside TLS verification until this
        endpoint first commits the reviewed pin to this connection and then answers
        that same single-use challenge. A stale or substituted fingerprint is never
        written and never reaches the container.
        """
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        if selected.driver != "fortinet":
            raise VpnHubError(
                "gateway certificate confirmation is available only for Fortinet"
            )
        status = tunnels.status(settings, selected)
        observation = status.observation
        pending = observation.challenge if observation is not None else None
        expected = pending.gateway_certificate_sha256 if pending is not None else None
        if (
            pending is None
            or pending.id != challenge
            or expected is None
            or expected != payload.gateway_certificate_sha256
        ):
            raise VpnHubError(
                "the gateway certificate confirmation expired or no longer matches"
            )

        options = dict(selected.driver_options)
        options["trusted_cert"] = expected
        clients.update_gateway(
            selected.name,
            selected.authentication.value,
            options,
        )
        auth.submit(
            settings,
            selected,
            challenge,
            {"gateway_certificate_sha256": expected},
        )
        return {
            "accepted": True,
            "client": selected.name,
            "gateway_certificate_sha256": expected,
        }

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/auth/{{challenge}}/cancel")
    def cancel_auth(client: str, challenge: str):
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        auth.cancel(settings, selected, challenge)
        return {"cancelled": True, "client": selected.name}

    @app.delete(
        f"/api/{API_VERSION}/vpns/{{client}}",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def remove_vpn(client: str, payload: RemoveVpnRequest):
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        if payload.confirm_name != client:
            raise VpnHubError("confirm_name must exactly match the client name")

        def work(update):
            update("removing_container", f"Removing the {client} container")
            containers.remove(settings, selected, purge_state=True)
            update("removing_registration", "Removing local profile, credentials and routes")
            removed, warnings = clients.remove(client)
            states.delete(client)
            return {"client": removed.name, "warnings": warnings}

        return {"operation": executor.submit("remove_vpn", work).to_dict()}

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/configuration")
    async def update_vpn_configuration(
        client: str,
        name: str | None = Form(default=None, min_length=1, max_length=63),
        authentication: str = Form(min_length=1, max_length=32),
        driver_config: str = Form(default="{}", max_length=MAX_DRIVER_CONFIG_BYTES),
        credentials: Literal["keep", "replace", "remove"] = Form(default="keep"),
        username: str = Form(default="", max_length=1024),
        password: str = Form(default="", max_length=4096),
        profile: UploadFile | None = File(default=None),
        support_files: list[UploadFile] | None = File(default=None),
    ):
        settings, selected = selected_client(client)
        require_container_runtime(settings)
        if containers.is_running(settings, selected):
            raise VpnHubError(
                "stop the connection before editing its configuration"
            )
        options = _driver_options(driver_config)
        uploads = support_files or []
        if len(uploads) > MAX_SUPPORT_FILES:
            if profile is not None:
                await profile.close()
            for upload in uploads:
                await upload.close()
            raise VpnHubError(
                f"an imported bundle can contain at most {MAX_SUPPORT_FILES} support files"
            )
        profile_filename: str | None = None
        profile_content: bytes | None = None
        bundle: list[tuple[str, bytes]] = []
        if profile is None:
            if uploads:
                for upload in uploads:
                    await upload.close()
                raise VpnHubError(
                    "support files can be replaced only with a new primary profile"
                )
        else:
            profile_filename = profile.filename or ""
            profile_content = await profile.read(MAX_PROFILE_BYTES + 1)
            await profile.close()
            total_bytes = len(profile_content)
            for upload in uploads:
                remaining = MAX_BUNDLE_BYTES - total_bytes
                support_content = await upload.read(max(0, remaining) + 1)
                await upload.close()
                total_bytes += len(support_content)
                bundle.append((upload.filename or "", support_content))
            if total_bytes > MAX_BUNDLE_BYTES:
                raise VpnHubError("the complete imported bundle must not exceed 10 MiB")
        updated, warnings = clients.update(
            client,
            ClientUpdate(
                name=name or selected.name,
                authentication=authentication,
                driver_options=options,
                credentials=credentials,
                username=username,
                password=password,
                profile_filename=profile_filename,
                profile=profile_content,
                support_files=tuple(bundle),
            ),
            # Configuration files are mounted into an isolated container. Removing
            # the stopped instance after validation ensures its next Start recreates
            # that mount and a rename cannot leave an old Compose project behind.
            before_commit=lambda _current: containers.remove(settings, selected),
        )
        states.delete(client)
        if updated.name != client:
            states.delete(updated.name)
        return {
            "previous_client": client,
            "client": updated.name,
            "authentication": updated.authentication.value,
            "driver_config": dict(updated.driver_options),
            "profile_name": updated.config,
            "warnings": warnings,
        }

    @app.post(f"/api/{API_VERSION}/vpns", status_code=status.HTTP_202_ACCEPTED)
    async def create_vpn(
        name: str = Form(min_length=1, max_length=63),
        username: str = Form(default="", max_length=1024),
        password: str = Form(default="", max_length=4096),
        driver: str = Form(default=DEFAULT_DRIVER, max_length=63),
        authentication: str = Form(default="", max_length=32),
        driver_config: str = Form(default="{}", max_length=MAX_DRIVER_CONFIG_BYTES),
        profile: UploadFile | None = File(default=None),
        support_files: list[UploadFile] | None = File(default=None),
    ):
        require_container_runtime(load_settings(config_path))
        kind = resolve_driver_kind(driver)
        descriptor = driver_for(kind)
        options = _driver_options(driver_config)
        if not descriptor.needs_profile:
            if profile is not None:
                await profile.close()
                raise VpnHubError(
                    f"{descriptor.label} is configured by fields rather than an "
                    "imported profile"
                )
            imported = ClientImport(
                name,
                username=username,
                password=password,
                driver=kind,
                authentication=authentication or None,
                driver_options=options,
            )
            return {"operation": executor.submit("create_vpn", _creation(imported)).to_dict()}

        if profile is None:
            raise VpnHubError(f"{descriptor.label} requires an imported profile")
        filename = profile.filename or ""
        content = await profile.read(MAX_PROFILE_BYTES + 1)
        await profile.close()
        uploads = support_files or []
        if len(uploads) > MAX_SUPPORT_FILES:
            for upload in uploads:
                await upload.close()
            raise VpnHubError(
                f"an imported bundle can contain at most {MAX_SUPPORT_FILES} support files"
            )
        bundle: list[tuple[str, bytes]] = []
        total_bytes = len(content)
        for upload in uploads:
            remaining = MAX_BUNDLE_BYTES - total_bytes
            support_content = await upload.read(max(0, remaining) + 1)
            await upload.close()
            total_bytes += len(support_content)
            bundle.append((upload.filename or "", support_content))
        if total_bytes > MAX_BUNDLE_BYTES:
            raise VpnHubError("the complete imported bundle must not exceed 10 MiB")
        imported = ClientImport(
            name,
            filename,
            content,
            username,
            password,
            tuple(bundle),
            driver=kind,
            authentication=authentication or None,
            driver_options=options,
        )
        return {"operation": executor.submit("create_vpn", _creation(imported)).to_dict()}

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def list_routes(client: str):
        settings = load_settings(config_path)
        selected = next((item for item in settings.clients if item.name == client), None)
        if selected is None:
            raise VpnHubError(f"unknown client: {client}")
        return {"items": [route.to_dict() for route in client_routes(selected)]}

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def add_route(client: str, payload: RouteRequest):
        added = routes.add(
            client,
            payload.kind,
            payload.value,
            payload.end,
            payload.alias,
            transfer=payload.transfer,
        )
        return {
            "routes": [route.to_dict() for route in added],
            "pending_apply": route_apply.status(config_path).pending,
        }

    @app.put(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def edit_route(client: str, payload: RouteEditRequest):
        updated = routes.replace(
            client,
            payload.original_kind,
            payload.original_value,
            payload.kind,
            payload.value,
            payload.end,
            payload.alias,
            transfer=payload.transfer,
        )
        return {
            "routes": [route.to_dict() for route in updated],
            "pending_apply": route_apply.status(config_path).pending,
        }

    @app.delete(f"/api/{API_VERSION}/vpns/{{client}}/routes")
    def remove_route(
        client: str,
        kind: Literal["domain", "ip", "network"] = Query(),
        value: str = Query(min_length=1, max_length=253),
    ):
        removed = routes.remove(client, kind, value)
        return {
            "route": removed.to_dict(),
            "pending_apply": route_apply.status(config_path).pending,
        }

    @app.get(f"/api/{API_VERSION}/routes/apply-status")
    def route_apply_status():
        return route_apply.status(config_path).to_dict()

    @app.get(f"/api/{API_VERSION}/routing-service/logs")
    def routing_service_logs(
        tail: int = Query(
            default=DEFAULT_SERVICE_LOG_TAIL,
            ge=1,
            le=MAX_SERVICE_LOG_TAIL,
        ),
    ):
        settings = load_settings(config_path)
        return native_service_logs(settings, tail).to_dict()

    @app.post(
        f"/api/{API_VERSION}/routing-service/setup",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def setup_routing_service():
        def work(update):
            update("preparing_service", "Preparing the native routing service")
            applied = route_apply.apply(config_path, update)
            return applied.to_dict()

        return {
            "operation": executor.submit("setup_routing_service", work).to_dict()
        }

    @app.post(
        f"/api/{API_VERSION}/routing-service/stop",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def stop_routing_service():
        def work(update):
            update("stopping_service", "Stopping the native routing service")
            settings = load_settings(config_path)
            command_deactivate(settings)
            return {"state": sing_box_service_state(settings)}

        return {"operation": executor.submit("stop_routing_service", work).to_dict()}

    @app.post(
        f"/api/{API_VERSION}/routing-service/uninstall",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def uninstall_routing_service():
        def work(update):
            update(
                "removing_service",
                "Removing the privileged routing helper; approve the macOS prompt",
            )
            settings = load_settings(config_path)
            command_uninstall_service(settings)
            return {"state": sing_box_service_state(settings)}

        return {
            "operation": executor.submit("uninstall_routing_service", work).to_dict()
        }

    @app.post(
        f"/api/{API_VERSION}/routes/apply",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def apply_routes(force: bool = Query(default=False)):
        settings = load_settings(config_path)
        if settings.clients:
            require_container_runtime(settings)

        def work(update):
            return route_activation.apply(config_path, update)

        operation_kind = "reapply_all_routes" if force else "apply_routes"
        return {"operation": executor.submit(operation_kind, work).to_dict()}

    @app.get(f"/api/{API_VERSION}/operations/{{operation_id}}")
    def get_operation(operation_id: str):
        return executor.store.get(operation_id).to_dict()

    if static_directory is not None and static_directory.is_dir():
        app.mount("/", StaticFiles(directory=static_directory, html=True), name="web")

    return app
