"""Loopback-only HTTP API for the VPN Hub web application."""

from __future__ import annotations

import json
import re
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, Query, Request, UploadFile, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.staticfiles import StaticFiles
from vpnhub_tunnel_contract import Challenge, ContractError, ErrorCode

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
    DriverReportedFailure,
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
from .images import record_store
from .errors import RouteConflictError, VpnHubError
from .host_tun import host_tun_provider
from .installation import install_configured_sing_box
from .prerequisites import PrerequisiteReport, check_prerequisites
from .operations import OperationExecutor, OperationStore
from .monitoring import VpnStateStore
from .routes import RouteService, client_routes
from .route_apply import RouteApplyService
from .runtime import default_runner, resolve_runtime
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
CERTIFICATE_FINGERPRINT_RE = re.compile(
    r"\b(?:[0-9a-f]{2}:){31}[0-9a-f]{2}\b", re.IGNORECASE
)
DEFAULT_STATIC_DIRECTORY = ROOT / "web" / "build"


def _first_use_fortinet_digest(
    client: Client, error: Exception
) -> str | None:
    """Return a new first-use pin, never a replacement for an existing pin."""
    if (
        client.driver != "fortinet"
        or client.driver_options.get("trusted_cert") is not None
        or not isinstance(error, DriverReportedFailure)
        or error.observation.error_code is not ErrorCode.CERTIFICATE_REJECTED
    ):
        return None
    match = CERTIFICATE_FINGERPRINT_RE.search(error.observation.message)
    return match.group(0).replace(":", "").lower() if match else None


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


class ConnectionConfigurationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=63)
    authentication: str = Field(min_length=1, max_length=32)
    driver_config: dict[str, str | int | float | bool | None] = Field(
        max_length=MAX_DRIVER_OPTIONS
    )
    credentials: Literal["keep", "replace", "remove"] = "keep"
    username: str = Field(default="", max_length=1024)
    password: str = Field(default="", max_length=1024)


PrerequisiteChecker = Callable[..., PrerequisiteReport]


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

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if abandoned:
            print(
                f"{abandoned} operation(s) left running by a previous process were "
                "marked as interrupted"
            )
        yield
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
        observations = containers.inspect_all(settings)
        pending_clients = set(route_apply.pending_clients(config_path))
        return {
            "items": [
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
                    **states.observe(client.name, observations[client.name]).to_dict(),
                    **observations[client.name].driver_details(),
                    "challenge": pending_sign_in(observations[client.name], client),
                    "routes": [route.to_dict() for route in client_routes(client)],
                    "routes_pending_apply": client.name in pending_clients,
                }
                for client in settings.clients
            ]
        }

    def selected_client(client_name: str):
        settings = load_settings(config_path)
        selected = next(
            (client for client in settings.clients if client.name == client_name), None
        )
        if selected is None:
            raise VpnHubError(f"unknown client: {client_name}")
        return settings, selected

    @app.get(f"/api/{API_VERSION}/vpns/{{client}}/logs")
    def compose_logs(
        client: str,
        tail: int = Query(default=DEFAULT_LOG_TAIL, ge=1, le=MAX_LOG_TAIL),
    ):
        settings, selected = selected_client(client)
        return {
            "client": selected.name,
            "tail": tail,
            "output": containers.logs(settings, selected, tail),
        }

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
        allow_first_use_trust: bool = True,
    ):
        try:
            return containers.wait_ready(settings, client, timeout=timeout)
        except Exception as error:
            digest = (
                _first_use_fortinet_digest(client, error)
                if allow_first_use_trust
                else None
            )
            if digest is not None:
                # The container cannot edit host configuration. Stop the failed
                # attempt, persist the first observed identity atomically, and
                # recreate it once with the resulting pin. An existing pin never
                # reaches this branch, so a changed certificate still needs the
                # operator's explicit confirmation.
                containers.stop(settings, client)
                update(
                    "trusting_gateway_certificate",
                    "Saving the gateway certificate on first use",
                )
                options = dict(client.driver_options)
                options["trusted_cert"] = digest
                trusted, _warnings = clients.update_gateway(
                    client.name, client.authentication.value, options
                )
                trusted_settings = load_settings(config_path)
                update(
                    "restarting_container",
                    f"Restarting {client.name} with its saved gateway identity",
                )
                try:
                    containers.start(trusted_settings, trusted)
                    auth.await_authentication(trusted_settings, trusted, update)
                except Exception:
                    try:
                        containers.stop(trusted_settings, trusted)
                    except Exception:
                        pass
                    raise
                return wait_ready_or_stop(
                    trusted_settings,
                    trusted,
                    update,
                    timeout=timeout,
                    allow_first_use_trust=False,
                )
            try:
                containers.stop(settings, client)
            except Exception:
                pass
            raise

    def lifecycle_operation(client_name: str, action: str):
        settings, selected = selected_client(client_name)

        def work(update):
            if action == "start":
                image_builder(settings, selected, update)
                update("starting_container", f"Starting {client_name}")
                containers.start(settings, selected)
                # The pause, if there is one. It returns immediately when the driver
                # asks for nothing, or when the host can answer from stored
                # credentials without involving the operator at all.
                auth.await_authentication(settings, selected, update)
                update("testing_connection", "Waiting for health and local SOCKS")
                wait_ready_or_stop(settings, selected, update)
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
        auth.submit(settings, selected, challenge, payload.fields)
        return {"accepted": True, "client": selected.name}

    @app.post(f"/api/{API_VERSION}/vpns/{{client}}/auth/{{challenge}}/cancel")
    def cancel_auth(client: str, challenge: str):
        settings, selected = selected_client(client)
        auth.cancel(settings, selected, challenge)
        return {"cancelled": True, "client": selected.name}

    @app.delete(
        f"/api/{API_VERSION}/vpns/{{client}}",
        status_code=status.HTTP_202_ACCEPTED,
    )
    def remove_vpn(client: str, payload: RemoveVpnRequest):
        settings, selected = selected_client(client)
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
    def update_vpn_configuration(
        client: str, payload: ConnectionConfigurationRequest
    ):
        settings, selected = selected_client(client)
        if containers.is_running(settings, selected):
            raise VpnHubError(
                "stop the connection before editing its configuration"
            )
        options = _validated_driver_options(payload.driver_config)
        updated, warnings = clients.update(
            client,
            ClientUpdate(
                name=payload.name or selected.name,
                authentication=payload.authentication,
                driver_options=options,
                credentials=payload.credentials,
                username=payload.username,
                password=payload.password,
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
        def work(update):
            applied = route_apply.apply(config_path, update)
            return applied.to_dict()

        operation_kind = "reapply_all_routes" if force else "apply_routes"
        return {"operation": executor.submit(operation_kind, work).to_dict()}

    @app.get(f"/api/{API_VERSION}/operations/{{operation_id}}")
    def get_operation(operation_id: str):
        return executor.store.get(operation_id).to_dict()

    if static_directory is not None and static_directory.is_dir():
        app.mount("/", StaticFiles(directory=static_directory, html=True), name="web")

    return app
