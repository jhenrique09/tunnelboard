# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Transport-neutral facade for every TunnelBoard application use case."""

from __future__ import annotations

import asyncio
import functools
import json
import platform
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Mapping, Sequence

from tunnelboard_tunnel_contract import Challenge, ContractError, Observation

from .app_paths import ApplicationPaths, DEFAULT_PATHS, RuntimeEnvironment
from .application_models import CreateVpnInput, FavoriteServiceInput, FirstResourceSetupInput, ImportConnectionsInput, RouteEditInput, RouteInput, UpdateVpnInput, UploadedFile
from .auth import AuthCoordinator, challenge_view
from .build import ensure_image, image_trust
from .clients import (
    MAX_BUNDLE_BYTES,
    MAX_PROFILE_BYTES,
    MAX_SUPPORT_FILES,
    ClientFileStore,
    ClientImport,
    ClientService,
    ClientUpdate,
    next_client_index,
)
from .containers import (
    DEFAULT_LOG_TAIL,
    MAX_LOG_TAIL,
    ContainerInspectionError,
    ContainerObservation,
    ContainerService,
)
from .connection_archives import ConnectionArchiveService
from .credentials import CredentialStore, VpnCredential, create_credential_store
from .core import (
    Client,
    Settings,
    ensure_local_config,
    load_settings,
    normalize_group_name,
    parse_clients,
    service_route_is_covered,
    sing_box_service_state,
)
from .diagnostics import ContainerDiagnosticService
from .destination_diagnostics import (
    DestinationDiagnosticService,
    default_destination_diagnostic_service,
    parse_destination,
)
from .drivers import catalogue, driver_for, resolve_driver_kind
from .drivers import trust as driver_trust
from .errors import TunnelBoardError
from .favorite_services import FavoriteServiceService, service_copy_value, service_to_dict, service_url
from .host_tun import host_tun_provider
from .images import record_store
from .diagnostic_logging import report_exception
from .localization import Message, effective_locale, localize, message
from .monitoring import VpnState, VpnStateStore
from .name_lookup import NameLookupService
from .operations import OperationExecutor, OperationStore
from .organization import ConnectionOrganizationService
from .group_operations import ConnectionGroupCoordinator
from .podman_machine import PodmanMachine
from .prerequisites import PrerequisiteReport, check_prerequisites
from .preferences import PreferenceService
from .route_activation import RouteActivationCoordinator
from .transport_exclusion import (
    active_transport_exclusions,
    bounded_resolver,
    exclusion_enabled,
    plan_transport_exclusions,
)
from .route_apply import RouteApplyService
from .route_review import RouteChangeReviewService
from .resource_setup import (
    FirstResourceSetupService,
    ResourceVerificationStore,
    derive_resource_setup_state,
    setup_metadata,
)
from .routing_history import RoutingHistoryError, RoutingHistoryStore, UnavailableRoutingHistoryStore
from .routes import RouteService, client_routes
from .route_sync import ROUTE_ORIGIN_VPN, RouteSyncStore
from .route_sync_service import RouteSyncNotification, RouteSyncService
from .service_probes import ServiceProbeScheduler, ServiceProbeStateStore, default_service_probe_service
from .routing_service import (
    RoutingServiceClient,
    enable_rootful_podman,
    routing_service_config_sha256,
)
from .unavailable_page import (
    ParkingTracker,
    UnavailablePagePublisher,
    UnavailablePageTrust,
    UnavailablePageTrustDeclined,
    lease_document,
)
from .unavailable_page_linux import LinuxUnavailablePageTrust
from .unavailable_page_windows import WindowsUnavailablePageTrust
from .runtime import (
    ContainerRuntimeUnavailableError,
    RuntimeUnavailableError,
    default_runner,
    resolve_runtime,
    rootful_switch,
)
from .services import DEFAULT_SERVICE_LOG_TAIL, MAX_SERVICE_LOG_TAIL, native_service_logs
from .storage import ConfigRepository
from .tunnel import TunnelAdapter
from .tray import AutostartManager
from .updates import check_for_updates


API_VERSION = "v1"
DEVELOPMENT_APPLICATION_VERSION = "dev"
DEVELOPMENT_BUILD_CHANNEL = "development"
CONNECTION_MONITOR_INTERVAL_SECONDS = 3.0
# How long startup waits for an installed routing service that is not answering yet.
STARTUP_SERVICE_WAIT_SECONDS = 15.0
STARTUP_SERVICE_POLL_SECONDS = 0.25
# An installed routing service in one of these states routes nothing.
INACTIVE_ROUTING_STATES = frozenset({"stopped", "failed", "outdated"})
# How long an operation waits for startup routing before it goes on regardless.
STARTUP_ROUTING_WAIT_SECONDS = 60.0
# How long a sign-in the operator asked to save waits for its connection to come up.
# It outlasts the three-minute sign-in window and the readiness wait after it.
PENDING_CREDENTIAL_TTL_SECONDS = 600.0
MAX_DRIVER_OPTIONS = 24
NotificationSink = Callable[[str, str, str | None], None]


def _release_image_ids(paths: ApplicationPaths) -> dict[str, tuple[str, ...]] | None:
    """Load the immutable driver IDs required by a packaged application."""
    if not paths.bundled:
        return None
    from .embedded_images import parse_catalogue

    try:
        return {
            kind: entry.accepted_image_ids for kind, entry in parse_catalogue().items()
        }
    except TunnelBoardError:
        # An invalid packaged trust root must never fall back to an older local
        # record. An empty authoritative map makes every container fail closed.
        return {}


StatusSink = Callable[[Mapping[str, ContainerObservation]], None]
ActivitySink = Callable[[bool], None]
PreferenceSink = Callable[[dict[str, bool | str]], None]
PrerequisiteChecker = Callable[..., PrerequisiteReport]


def application_build_info(paths: ApplicationPaths) -> dict[str, str | None]:
    """Expose safe diagnostics from embedded build metadata or checkout defaults."""
    fallback = {
        "application_version": DEVELOPMENT_APPLICATION_VERSION,
        "build_channel": DEVELOPMENT_BUILD_CHANNEL,
        "source_commit": None,
        "build_target": None,
        "package_format": "checkout" if not paths.bundled else "portable",
    }
    if not paths.bundled:
        return fallback
    try:
        document = json.loads(paths.build_info.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return fallback
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        return fallback
    version = (
        document.get("version")
        if isinstance(document.get("version"), str)
        else None
    )
    if not isinstance(version, str) or not version.strip() or len(version) > 64:
        return fallback
    version = version.strip()
    channel = document.get("channel")
    if channel not in {"development", "release"}:
        channel = (
            "development"
            if version == "dev" or version.startswith("0.0.0-ci.")
            else "release"
        )
    source_commit = document.get("source_commit")
    if not isinstance(source_commit, str) or re.fullmatch(
        r"[0-9a-fA-F]{7,64}", source_commit
    ) is None:
        source_commit = None
    target = document.get("target")
    if not isinstance(target, str) or not target.strip() or len(target) > 64:
        target = None
    package_format = "portable"
    try:
        package_document = json.loads(
            paths.native_package_info.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        package_document = None
    if (
        isinstance(package_document, dict)
        and package_document.get("schema_version") == 1
        and package_document.get("format") in {"deb", "rpm", "msi"}
        and package_document.get("version") == version
        and package_document.get("target") == target
        and package_document.get("source_commit") == source_commit
    ):
        package_format = package_document["format"]
    return {
        "application_version": version,
        "build_channel": channel,
        "source_commit": source_commit[:8] if source_commit else None,
        "build_target": target.strip() if target else None,
        "package_format": package_format,
    }


def application_version(paths: ApplicationPaths) -> str:
    """Use the checkout marker locally and embedded release metadata when bundled."""
    return (
        application_build_info(paths)["application_version"]
        or DEVELOPMENT_APPLICATION_VERSION
    )


def _first_use_fortinet_digest(
    client: Client, observation: Observation | None
) -> str | None:
    if (
        client.driver != "fortinet"
        or client.driver_options.get("trusted_cert") is not None
        or observation is None
    ):
        return None
    digest = observation.gateway_certificate_sha256
    return digest if digest and re.fullmatch(r"[0-9a-f]{64}", digest) else None


def validated_driver_options(document: object) -> dict[str, object]:
    if not isinstance(document, Mapping):
        raise TunnelBoardError("driver_config must be a JSON object")
    if len(document) > MAX_DRIVER_OPTIONS:
        raise TunnelBoardError("driver_config has too many fields")
    validated: dict[str, object] = {}
    for key, value in document.items():
        if not isinstance(key, str) or not key:
            raise TunnelBoardError("driver_config keys must be non-empty strings")
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            raise TunnelBoardError(f"driver_config.{key} must be a scalar value")
        validated[key] = value
    return validated


@dataclass
class _PendingCredential:
    """A password the operator asked to keep, held until the gateway accepts it."""

    credential: VpnCredential
    challenge_id: str
    expires_at: float

    def __repr__(self) -> str:
        return f"_PendingCredential(challenge_id={self.challenge_id!r})"


def _pending_credential_verdict(
    pending: _PendingCredential, observation, now: float
) -> str | None:
    """Save once the tunnel is up, discard once the answer clearly failed."""
    if observation is None:
        return "discard"
    if getattr(observation, "inspection_failed", False):
        # The runtime did not answer on this poll: decide on a confirmed one.
        return "discard" if now >= pending.expires_at else None
    if observation.status == "connected":
        return "save"
    if now >= pending.expires_at:
        return "discard"
    if getattr(observation, "error_code", None) == "credentials_rejected":
        return "discard"
    challenge = observation.challenge or {}
    if challenge.get("method") == "password" and challenge.get("id") != pending.challenge_id:
        # Asked for a password again: the gateway refused this one.
        return "discard"
    if observation.status in {"stopped", "failed", "untrusted"}:
        return "discard"
    return None


def _host_networks():
    from .core import local_interface_networks

    return local_interface_networks()


ROUTE_REVIEW_ACTION_PREFIX = "tunnelboard-action:route-review/"


def route_review_action(client: str) -> str:
    """The in-application action a route-update notification opens."""
    return f"{ROUTE_REVIEW_ACTION_PREFIX}{client}"


class TunnelBoardApplication:
    """Own shared services and expose transport-independent operations."""

    def __init__(
        self,
        config_path: Path | None = None,
        *,
        paths: ApplicationPaths | None = None,
        prerequisite_checker: PrerequisiteChecker = check_prerequisites,
        client_service: ClientService | None = None,
        container_service: ContainerService | None = None,
        operation_executor: OperationExecutor | None = None,
        state_store: VpnStateStore | None = None,
        route_apply_service: RouteApplyService | None = None,
        routing_history_store: RoutingHistoryStore | None = None,
        image_builder=ensure_image,
        diagnostic_service: ContainerDiagnosticService | None = None,
        destination_diagnostic_service: DestinationDiagnosticService | None = None,
        name_lookup_service: NameLookupService | None = None,
        first_resource_setup_service: FirstResourceSetupService | None = None,
        resource_verification_store: ResourceVerificationStore | None = None,
        notification_sink: NotificationSink | None = None,
        status_sink: StatusSink | None = None,
        activity_sink: ActivitySink | None = None,
        runtime_resolver=resolve_runtime,
        preference_service: PreferenceService | None = None,
        preference_sink: PreferenceSink | None = None,
        credential_store: CredentialStore | None = None,
        host_tun_provider_factory=host_tun_provider,
        favorite_service_service: FavoriteServiceService | None = None,
        service_probe_service=None,
        service_probe_scheduler: ServiceProbeScheduler | None = None,
        unavailable_page_client_factory=None,
        unavailable_page_trust: UnavailablePageTrust | None = None,
    ) -> None:
        selected_config = Path(config_path or (paths or DEFAULT_PATHS).config)
        resolved_config = selected_config.resolve()
        if paths is None:
            data_root = resolved_config.parent
            paths = ApplicationPaths(
                RuntimeEnvironment.CHECKOUT,
                DEFAULT_PATHS.resources_root,
                data_root,
            )
        self.paths = paths
        self.config_path = selected_config
        template = paths.config_template if resolved_config == paths.config.resolve() else None
        ensure_local_config(selected_config, template)
        try:
            self.routing_history = routing_history_store or RoutingHistoryStore(paths.database)
        except RoutingHistoryError as error:
            self.routing_history = UnavailableRoutingHistoryStore(paths.database, error)
        self.repository = ConfigRepository(selected_config, self.routing_history)
        try:
            baseline_existed = self.routing_history.latest() is not None
            baseline = self.repository.initialize_history()
            if baseline is not None and not baseline_existed:
                self.routing_history.mark_unknown(baseline.id)
        except RoutingHistoryError:
            baseline_existed = True
            baseline = None
        self.organization = ConnectionOrganizationService(self.repository)
        self.routes = RouteService(self.repository)
        self.favorite_services = favorite_service_service or FavoriteServiceService(
            self.repository
        )
        self.route_apply = route_apply_service or RouteApplyService()
        if credential_store is None and client_service is not None:
            credential_store = client_service.credentials
        self.credential_store = credential_store or create_credential_store()
        self.clients = client_service or ClientService(
            self.repository,
            ClientFileStore(paths.data_root),
            self.credential_store,
            running_clients=lambda settings: self._running_names(settings),
        )
        if client_service is not None and hasattr(client_service, "repository"):
            client_service.repository = self.repository
        self.connection_archives = ConnectionArchiveService(
            self.repository, self.clients.files.clients_root, self.credential_store
        )
        self.prerequisite_checker = (
            functools.partial(
                check_prerequisites,
                credential_store=self.credential_store,
                paths=paths,
            )
            if prerequisite_checker is check_prerequisites
            else prerequisite_checker
        )
        self.containers = container_service or ContainerService(
            release_image_ids=_release_image_ids(paths)
        )
        self.diagnostics = diagnostic_service or ContainerDiagnosticService(
            self.containers
        )
        self.tunnels = getattr(self.containers, "tunnels", None) or TunnelAdapter()
        self.auth = AuthCoordinator(self.tunnels, self.credential_store)
        self.owns_executor = operation_executor is None
        if operation_executor is None:
            store = OperationStore(paths.database)
            self.abandoned_operations = store.abandon_running()
            self.executor = OperationExecutor(store)
        else:
            self.abandoned_operations = 0
            self.executor = operation_executor
        self.states = state_store or VpnStateStore(paths.database)
        self.route_sync = RouteSyncService(
            self.repository,
            RouteSyncStore(paths.database),
            fetch_routes=self._fetch_offered_routes,
            host_networks=_host_networks,
        )
        self.image_builder = (
            functools.partial(image_builder, paths=paths)
            if image_builder is ensure_image
            else image_builder
        )
        self.notification_sink = notification_sink
        self.status_sink = status_sink
        self.activity_sink = activity_sink
        self._activity_count = 0
        self._activity_lock = threading.Lock()
        self.preference_sink = preference_sink
        self.runtime_resolver = runtime_resolver
        self.host_tun_provider_factory = (
            functools.partial(host_tun_provider_factory, paths=paths)
            if host_tun_provider_factory is host_tun_provider
            else host_tun_provider_factory
        )
        self.destination_diagnostics = (
            destination_diagnostic_service
            or default_destination_diagnostic_service(
                self.containers, self.host_tun_provider_factory
            )
        )
        self.name_lookup = name_lookup_service or NameLookupService()
        self._destination_diagnostic_lock = threading.Lock()
        self._destination_diagnostic_cancellations: dict[str, threading.Event] = {}
        self.service_probe_state = ServiceProbeStateStore(paths.database)
        self.service_probes = service_probe_service or default_service_probe_service(
            self.containers,
            self.host_tun_provider_factory,
            self.service_probe_state,
            self._current_route_revision,
        )
        self._service_probe_lock = threading.Lock()
        self._service_probe_cancellations: dict[tuple[str, str], threading.Event] = {}
        self.service_probe_scheduler = service_probe_scheduler or ServiceProbeScheduler(
            self._configured_recurring_service_probes,
            self._run_scheduled_service_probe,
        )
        self._background_services_started = False
        # Only the real provider talks to the installed routing service; a test or
        # an alternative provider must supply its own client to publish leases.
        if unavailable_page_client_factory is None and host_tun_provider_factory is host_tun_provider:
            unavailable_page_client_factory = functools.partial(
                lambda settings, paths: RoutingServiceClient(settings, paths=paths, timeout=2.0),
                paths=paths,
            )
        self.unavailable_page = (
            UnavailablePagePublisher(unavailable_page_client_factory)
            if unavailable_page_client_factory is not None
            else None
        )
        self.unavailable_parking = ParkingTracker()
        self._unavailable_page_failure: str | None = None
        self.unavailable_trust = unavailable_page_trust or (
            {
                "Linux": LinuxUnavailablePageTrust,
                "Windows": WindowsUnavailablePageTrust,
            }.get(platform.system(), UnavailablePageTrust)(unavailable_page_client_factory)
            if unavailable_page_client_factory is not None
            else None
        )
        # Set again whenever the service goes away, so its next start is noticed.
        self._unavailable_trust_due = True
        executable = Path(sys.executable) if bool(getattr(sys, "frozen", False)) else None
        self.preferences = preference_service or PreferenceService(
            paths.preferences,
            AutostartManager(
                selected_config,
                port=8844,
                project_root=paths.data_root,
                installed_executable=executable,
            ),
        )
        self.podman_machine_factory = PodmanMachine
        self.system = platform.system()
        self.system_podman_enabler = lambda: enable_rootful_podman(paths=self.paths)
        self.route_activation = RouteActivationCoordinator(
            self.route_apply,
            self.containers,
            self._recreate_existing_connection,
            reconnect_marker=self.states.expect_reconnections,
            reconnect_confirmation=self.states.confirm_expected_reconnections,
            reconnect_cancellation=self.states.cancel_expected_reconnection,
            exclusion_planner=self._plan_transport_exclusions,
        )
        self.route_review = RouteChangeReviewService(
            self.repository,
            self.routing_history,
            active_connections=lambda clients: self._running_names(
                load_settings(self.config_path), clients
            ),
            displayed_connections=lambda clients: self._displayed_running_names(
                load_settings(self.config_path), clients
            ),
            credential_store=self.credential_store,
            provider_info=self.host_tun_provider_info,
            route_status=lambda: self.route_apply.status(self.config_path).to_dict(),
        )
        self.first_resource_setup = first_resource_setup_service or FirstResourceSetupService(
            self.repository,
            self.routing_history,
            pending=self._route_changes_pending,
            favorite_services=self.favorite_services,
        )
        self.resource_verifications = (
            resource_verification_store or ResourceVerificationStore(paths.database)
        )
        if baseline is not None and not baseline_existed:
            try:
                route_status = self.route_apply.status(self.config_path)
                settings = load_settings(self.config_path)
                installed = json.loads(settings.install_path.read_text(encoding="utf-8"))
                provider = self.host_tun_provider_info()
                if (
                    not route_status.pending
                    and isinstance(installed, dict)
                    and provider.get("ready") is True
                    and provider.get("details", {}).get("config_sha256")
                    == routing_service_config_sha256(installed)
                ):
                    self.routing_history.mark_activation(
                        baseline.id, "activated", {"stage": "baseline_verified"}
                    )
            except Exception:
                pass
        self.group_operations = ConnectionGroupCoordinator(
            start=self._start_group_member,
            stop=self._stop_group_member,
            restart=self._restart_group_member,
            cleanup=lambda settings, client: self.containers.stop(settings, client),
            running=lambda settings, members: self._running_names(settings, members),
        )
        self._observation_lock = threading.RLock()
        self._status_condition = threading.Condition()
        # Never zero: a page asks with 0 first and takes the answer as its baseline.
        # Starting at zero made that first request wait for a change and swallow it.
        self._status_revision = 1
        self._status_signatures: dict[str, dict[str, object]] = {}
        self._desired_connections: set[str] = set()
        self._intentionally_stopped_connections: set[str] = set()
        self._desired_connections_initialized = False
        self._desired_connections_lock = threading.Lock()
        self._pending_credentials: dict[str, _PendingCredential] = {}
        self._credential_saves: dict[str, dict[str, object]] = {}
        self._credential_save_sequence = 0
        self._pending_credentials_lock = threading.Lock()
        self._operation_claims: dict[str, list[str]] = {}
        self._operation_claims_lock = threading.Lock()
        # Startup routing and operations never overlap: see
        # reconcile_host_routing_at_startup.
        self._startup_routing_condition = threading.Condition()
        self._startup_routing_active = False
        self._operations_running = 0
        self._shutdown = False
        self.organization_sink: Callable[[], None] | None = None

    def set_organization_sink(self, sink: Callable[[], None] | None) -> None:
        self.organization_sink = sink

    def start_background_services(self) -> None:
        if self._background_services_started:
            return
        self._background_services_started = True
        self.service_probe_scheduler.start()
        # Off the startup path: listing containers waits on the runtime.
        threading.Thread(
            target=self.remove_leftover_diagnostic_containers,
            name="tunnelboard-diagnostics-cleanup",
            daemon=True,
        ).start()
        threading.Thread(
            target=self.sweep_abandoned_files,
            name="tunnelboard-staging-cleanup",
            daemon=True,
        ).start()

    def sweep_abandoned_files(self) -> None:
        """Remove staging and trash entries an interrupted change left behind."""
        sweep = getattr(getattr(self.clients, "files", None), "sweep", None)
        if sweep is None:
            return
        try:
            sweep()
        except Exception:
            pass

    def _organization_changed(self) -> None:
        if self.organization_sink is not None:
            try:
                self.organization_sink()
            except Exception:
                pass

    def shutdown(self) -> None:
        if self._shutdown:
            return
        self._shutdown = True
        if self._background_services_started:
            self.service_probe_scheduler.stop()
        with self._status_condition:
            self._status_condition.notify_all()
        if self.owns_executor:
            self.executor.shutdown()

    def _change_activity(self, active: bool) -> None:
        if self.activity_sink is None:
            return
        with self._activity_lock:
            self._activity_count = max(
                0,
                self._activity_count + (1 if active else -1),
            )
            visible = self._activity_count > 0
        try:
            self.activity_sink(visible)
        except Exception:
            pass

    def _claim_operation(self, key: str, exclusive: bool) -> None:
        """Refuse an operation that would race another on the same subject.

        Lifecycle actions on one connection share it, so stop can still end a
        start that waits for a sign-in. Removing, editing or replacing a
        connection, and routing changes, need it alone.
        """
        with self._operation_claims_lock:
            held = self._operation_claims.setdefault(key, [])
            if (exclusive and held) or (not exclusive and "exclusive" in held):
                raise TunnelBoardError(
                    "another operation is still running for this subject",
                    operator_message=Message("error.operation_in_progress", {}),
                )
            held.append("exclusive" if exclusive else "shared")

    def _release_operation(self, key: str, exclusive: bool) -> None:
        with self._operation_claims_lock:
            held = self._operation_claims.get(key, [])
            mode = "exclusive" if exclusive else "shared"
            if mode in held:
                held.remove(mode)
            if not held:
                self._operation_claims.pop(key, None)

    def _submit_claimed_operation(
        self, key: str, exclusive: bool, kind, work, *, tray_activity: bool = False
    ):
        self._claim_operation(key, exclusive)

        def claimed_work(update):
            try:
                return work(update)
            finally:
                self._release_operation(key, exclusive)

        try:
            return self._submit_operation(kind, claimed_work, tray_activity=tray_activity)
        except Exception:
            self._release_operation(key, exclusive)
            raise

    def _submit_operation(self, kind, work, *, tray_activity: bool = False):
        operation_active = False

        def set_operation_active(active: bool) -> None:
            nonlocal operation_active
            if not tray_activity or operation_active == active:
                return
            operation_active = active
            self._change_activity(active)

        def tracked_work(update):
            def tracked_update(
                step,
                message_code,
                message_arguments=None,
                challenge=None,
            ):
                set_operation_active(challenge is None)
                update(step, message_code, message_arguments, challenge)

            with self._startup_routing_condition:
                self._startup_routing_condition.wait_for(
                    lambda: not self._startup_routing_active,
                    timeout=STARTUP_ROUTING_WAIT_SECONDS,
                )
                self._operations_running += 1
            try:
                return work(tracked_update)
            finally:
                with self._startup_routing_condition:
                    self._operations_running -= 1
                set_operation_active(False)

        set_operation_active(True)
        try:
            return self.executor.submit(kind, tracked_work)
        except Exception:
            set_operation_active(False)
            raise

    async def monitor_connections(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.poll_connections)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(CONNECTION_MONITOR_INTERVAL_SECONDS)

    def poll_connections(self) -> None:
        settings = load_settings(self.config_path)
        runtime, observations, statuses = self._observe_connections(settings)
        if self._background_services_started:
            self._publish_unavailable_page(settings, runtime, observations, statuses)

    def _publish_unavailable_page(self, settings, runtime, observations, statuses) -> None:
        """Tell the routing service which routed websites should show the page."""
        if self.unavailable_page is None:
            return
        try:
            https = bool(
                self.unavailable_trust is not None
                and self.unavailable_trust.trusted_cached(settings)
            )
            document = lease_document(
                settings.clients,
                statuses,
                observations,
                runtime_ready=bool(getattr(runtime, "ready", False)),
                locale=effective_locale(self.preferences.read().locale),
                https=https,
                tracker=self.unavailable_parking,
            )
            self.unavailable_page.publish(settings, document)
            failure = getattr(self.unavailable_page, "last_error", None)
            if (
                failure is None
                and self.unavailable_trust is not None
                and self.unavailable_trust.claim_new_browsers()
            ):
                self._unavailable_trust_due = True
            if failure is None and self._unavailable_trust_due:
                self._unavailable_trust_due = False
                # Off the monitor: the system may wait for the operator's answer.
                threading.Thread(
                    target=self._trust_unavailable_page_after_service_start,
                    args=(settings,),
                    name="tunnelboard-unavailable-trust-setup",
                    daemon=True,
                ).start()
        except Exception as error:
            # The page is a courtesy: it must never disturb connection monitoring.
            failure = f"{type(error).__name__}: {error}"
        if failure is not None:
            self._unavailable_trust_due = True
        self._report_unavailable_page_failure(failure)

    def _trust_unavailable_page_after_service_start(self, settings) -> None:
        """Trust the page certificate when the service or a new browser comes up."""
        trust = self.unavailable_trust
        if trust is None or not trust.supported:
            return
        try:
            outcome = trust.ensure(settings)
        except UnavailablePageTrustDeclined:
            return
        except Exception as error:
            print(f"Unavailable-page certificate was not trusted: {error}", file=sys.stderr)
            return
        if outcome == "installed" and self.unavailable_page is not None:
            self.unavailable_page.reset()

    def _report_unavailable_page_failure(self, failure: str | None) -> None:
        """Log a lease failure once per distinct cause, and its recovery once."""
        previous = self._unavailable_page_failure
        if failure == previous:
            return
        self._unavailable_page_failure = failure
        if failure is not None:
            print(
                f"Unavailable-page lease was not published: {failure}",
                file=sys.stderr,
            )
        elif previous is not None:
            print("Unavailable-page lease is published again", file=sys.stderr)

    def _observe_connections(self, settings):
        # Monitoring and UI requests must publish in the order they inspect.
        with self._observation_lock:
            runtime, observations = self.containers.inspect_all_with_runtime(settings)
            return runtime, observations, self.observe_statuses(settings, observations)

    def observe_statuses(self, settings, observations):
        with self._observation_lock:
            current = self._observe_statuses(settings, observations)
        self._settle_pending_credentials(observations)
        return current

    def _record_credential_save(self, client: str, outcome: str) -> None:
        # Called with the pending-credential lock held.
        self._credential_save_sequence += 1
        self._credential_saves[client] = {
            "outcome": outcome,
            "sequence": self._credential_save_sequence,
        }

    def credential_save(self, client: str) -> dict[str, object] | None:
        with self._pending_credentials_lock:
            saved = self._credential_saves.get(client)
            return dict(saved) if saved is not None else None

    def _settle_pending_credentials(self, observations) -> None:
        """Keep a sign-in only once the connection it opened is established.

        Saving on submit stored mistyped or expired passwords, which the host then
        replayed on every connect until the gateway rejected them again.
        """
        accepted: list[tuple[str, VpnCredential]] = []
        now = time.monotonic()
        with self._pending_credentials_lock:
            for name, pending in list(self._pending_credentials.items()):
                verdict = _pending_credential_verdict(
                    pending, observations.get(name), now
                )
                if verdict is None:
                    continue
                del self._pending_credentials[name]
                if verdict == "save":
                    accepted.append((name, pending.credential))
                else:
                    self._record_credential_save(name, "discarded")
        if accepted:
            # The vault and the configuration write happen off the status path, so
            # a slow keychain never holds up monitoring or a dashboard refresh.
            threading.Thread(
                target=self._save_accepted_credentials,
                args=(accepted,),
                name="tunnelboard-credential-save",
                daemon=True,
            ).start()

    def _save_accepted_credentials(
        self, accepted: list[tuple[str, VpnCredential]]
    ) -> None:
        for name, credential in accepted:
            try:
                self.clients.remember_credentials(name, credential)
                outcome = "saved"
            except Exception:
                outcome = "failed"
            with self._pending_credentials_lock:
                self._record_credential_save(name, outcome)
        accepted.clear()

    def _observe_statuses(self, settings, observations):
        transition_messages = {
            "connected": "notification.connection.connected",
            "disconnected": "notification.connection.disconnected",
            "reconnected": "notification.connection.reconnected",
            "stopped": "notification.connection.stopped",
            "authentication_required": "notification.connection.authentication_required",
        }
        locale = effective_locale(self.preferences.read().locale)
        current = {}
        notifications = []
        route_sync_notifications = []
        signatures = {}
        configured_names = {client.name for client in settings.clients}
        with self._desired_connections_lock:
            if not self._desired_connections_initialized:
                self._desired_connections.update(
                    client.name
                    for client in settings.clients
                    if (
                        (previous := self.states.get(client.name)) is not None
                        and previous.status != "stopped"
                    )
                )
                self._desired_connections_initialized = True
            self._desired_connections.intersection_update(configured_names)
            self._intentionally_stopped_connections.intersection_update(configured_names)
        for client in settings.clients:
            automatic_password_pending = self._automatic_password_pending(
                client, observations[client.name]
            )
            state, transition = self.states.observe_with_transition(
                client.name, observations[client.name],
                notify_authentication=not automatic_password_pending,
            )
            if automatic_password_pending and state.status == "auth_required":
                # The driver is asking, but the host is answering from the vault and
                # the operator has nothing to do. Reporting a sign-in here makes a
                # restart look stuck for the second the lookup takes, which is what a
                # route reapply shows on every connection with a stored password. The
                # tunnel is still being established, so report that. A lookup that
                # fails records the failure, which clears this predicate and lets the
                # real sign-in through. The stored state keeps the driver's own status.
                state = replace(state, status="connecting")
            current[client.name] = state
            state_document = state.to_dict()
            for internal_field in (
                "updated_at",
                "last_healthy_at",
                "last_disconnected_at",
                "consecutive_failures",
            ):
                state_document.pop(internal_field, None)
            route_sync_notification = self._observe_route_sync(
                client, settings.clients, state, observations[client.name]
            )
            if route_sync_notification is not None:
                route_sync_notifications.append((client, route_sync_notification))
            signature_details = observations[client.name].driver_details()
            challenge = signature_details.get("challenge")
            if isinstance(challenge, dict) and "expires_in" in challenge:
                # The remaining time changes every second; counting it as a change
                # turned the long-poll into a full refresh per second during a
                # sign-in. The interface counts down from the value it last read.
                signature_details["challenge"] = {
                    key: value for key, value in challenge.items() if key != "expires_in"
                }
            signatures[client.name] = {
                **state_document,
                **signature_details,
                "route_sync": self._route_sync_summary(client, settings.clients),
            }
            if transition is not None and self.notification_sink is not None:
                notifications.append((client, transition, observations[client.name]))
        with self._desired_connections_lock:
            self._desired_connections.update(
                name
                for name, state in current.items()
                if (
                    state.status != "stopped"
                    and name not in self._intentionally_stopped_connections
                )
            )
            tray_states = {
                name: observations[name]
                for name, state in current.items()
                if name in self._desired_connections
            }
        with self._status_condition:
            if signatures != self._status_signatures:
                self._status_signatures = signatures
                self._status_revision += 1
                self._status_condition.notify_all()
        if self.status_sink is not None:
            try:
                self.status_sink(tray_states)
            except Exception:
                pass
        for client, transition, observation in notifications:
            try:
                action_url = None
                if transition.kind == "authentication_required":
                    payload = observation.challenge
                    if payload:
                        try:
                            pending = Challenge.from_dict(payload)
                            action_url = challenge_view(
                                pending,
                                client,
                                self.tunnels.sign_in_url(client),
                            ).sign_in_url
                        except ContractError:
                            pass
                self.notification_sink(
                    localize(
                        message(
                            "notification.connection.title",
                            name=client.name,
                            driver=client.descriptor.label,
                        ),
                        locale,
                    ),
                    localize(message(transition_messages[transition.kind]), locale),
                    action_url,
                )
            except Exception:
                continue
        # Published after the status revision, like transition notifications.
        for client, decision in route_sync_notifications:
            self._notify_route_sync(client, decision, locale)
        return current

    # ------------------------------------------------------------ route sync

    def _fetch_offered_routes(self, name: str) -> object:
        settings = load_settings(self.config_path)
        client = next((item for item in settings.clients if item.name == name), None)
        if client is None:
            raise TunnelBoardError(f"unknown client: {name}")
        return self.tunnels.routes(settings, client)

    def _observe_route_sync(self, client, clients, state, observation):
        if getattr(observation, "inspection_failed", False):
            # The runtime did not answer on this poll; the observation repeats the
            # last confirmed one at best, so it must not advance route sync.
            return None
        try:
            expected = bool(self.states.reconnection_expected(client.name))
        except Exception:
            expected = False
        try:
            return self.route_sync.observe(
                client,
                clients,
                connection_status=state.status,
                driver_answered=observation.driver_state is not None and observation.ours,
                summary=observation.offered_routes,
                expected_reconnection=expected,
            )
        except Exception:
            return None

    def _route_sync_summary(self, client, clients) -> dict[str, object] | None:
        try:
            return self.route_sync.summary(client.name, client, clients)
        except Exception:
            return None

    def _notify_route_sync(self, client, decision: RouteSyncNotification, locale) -> None:
        if self.notification_sink is None:
            return
        codes = {
            "info": ("notification.route_sync.new", {"count": decision.new}),
            "warning": ("notification.route_sync.withdrawn", {"count": decision.withdrawn}),
            "first_sync": ("notification.route_sync.first_sync", {"count": decision.new}),
            "automatic": (
                "notification.route_sync.automatic",
                {"added": decision.added, "removed": decision.removed},
            ),
        }
        code, arguments = codes[decision.kind]
        try:
            self.notification_sink(
                localize(
                    message(
                        "notification.connection.title",
                        name=client.name,
                        driver=client.descriptor.label,
                    ),
                    locale,
                ),
                localize(message(code, name=client.name, **arguments), locale),
                route_review_action(client.name),
            )
        except Exception:
            pass

    def request_ui_action(self, kind: str, client: str) -> None:
        """Queue an in-application navigation, such as a notification's review action."""
        if kind != "route_review":
            raise TunnelBoardError("unknown in-application action")
        with self._status_condition:
            pending = getattr(self, "_ui_actions", [])
            pending.append({"kind": kind, "connection": client})
            self._ui_actions = pending[-8:]
        self._publish_status_change()

    def take_ui_actions(self) -> dict[str, object]:
        with self._status_condition:
            actions = list(getattr(self, "_ui_actions", []))
            self._ui_actions = []
        return {"items": actions}

    def route_sync_status(self, client: str) -> dict[str, object]:
        self.selected_client(client)
        return self.route_sync.summary(client)

    def route_sync_review(self, client: str) -> dict[str, object]:
        self.selected_client(client)
        return self.route_sync.review(client)

    def route_sync_check(self, client: str) -> dict[str, object]:
        """The explicit "Check now": only for a running, verified container."""
        settings, selected = self.selected_client(client)
        status = self.tunnels.status(settings, selected)
        observation = status.observation
        if observation is None:
            raise TunnelBoardError(
                "the connection is not running or could not be verified",
                operator_message=Message("error.route_sync_not_running", {}),
            )
        summary = getattr(observation, "offered_routes", None)
        document = summary.to_dict() if summary is not None and hasattr(summary, "to_dict") else None
        self.route_sync.check(client, document)
        self._publish_status_change()
        return self.route_sync.review(client)

    def route_sync_save(
        self,
        client: str,
        *,
        expected_fingerprint: str,
        expected_revision: str,
        add: tuple[str, ...] = (),
        remove: tuple[str, ...] = (),
        ignore: tuple[str, ...] = (),
    ) -> dict[str, object]:
        self.selected_client(client)
        result = self.route_sync.save(
            client,
            expected_fingerprint=expected_fingerprint,
            expected_revision=expected_revision,
            add=add,
            remove=remove,
            ignore=ignore,
        )
        self._publish_status_change()
        return {**result, "pending_apply": self._route_changes_pending()}

    def _route_changes_pending(self) -> bool:
        """Whether a saved change needs activation: generated route slices only.

        The source digest changes with any edit, including one that only changes
        a route's origin, which never reaches sing-box and needs no activation.
        """
        return self.route_apply.status(self.config_path).route_changes_pending

    def route_sync_mark_reviewed(self, client: str, expected_fingerprint: str) -> dict[str, object]:
        self.selected_client(client)
        result = self.route_sync.mark_reviewed(client, expected_fingerprint=expected_fingerprint)
        self._publish_status_change()
        return result

    def route_origin_set(
        self, client: str, value: str, origin: str, expected_revision: str
    ) -> dict[str, object]:
        self.selected_client(client)
        result = self.route_sync.origin_set(
            client, value, origin, expected_revision=expected_revision
        )
        self._publish_status_change()
        return result

    def route_origin_clear_all(self, expected_revision: str | None = None) -> dict[str, object]:
        result = self.route_sync.clear_all(expected_revision=expected_revision)
        self._publish_status_change()
        return result

    def route_sync_settings(self, client: str, mode: str) -> dict[str, object]:
        self.selected_client(client)
        result = self.route_sync.set_mode(client, mode)
        self._publish_status_change()
        return result

    def route_sync_restore_ignored(
        self, client: str, networks: tuple[str, ...] | None = None
    ) -> dict[str, object]:
        self.selected_client(client)
        result = self.route_sync.restore_ignored(client, networks)
        self._publish_status_change()
        return result

    def _automatic_password_pending(self, client, observation) -> bool:
        challenge = observation.challenge or {}
        return bool(
            challenge.get("method") == "password"
            and getattr(client, "credential_ref", None) is not None
            and self.auth.answering(client.name)
            and self.auth.lookup_failure(client.name, str(challenge.get("id", ""))) is None
        )

    def _credential_lookup_error(self, client, observation) -> str | None:
        """Why a stored password is not answering the pending challenge, if it is not.

        ``unattended`` covers a password challenge that no host loop is answering:
        reporting it as an automatic lookup kept the connection on "connecting"
        with the sign-in hidden and nothing left to complete it.
        """
        challenge = observation.challenge
        if not challenge:
            return None
        failure = self.auth.lookup_failure(client.name, str(challenge.get("id", "")))
        if failure is not None:
            return failure
        if (
            challenge.get("method") == "password"
            and client.credential_ref is not None
            and not self.auth.answering(client.name)
        ):
            return "unattended"
        return None

    def _set_connection_expected(self, client: str, expected: bool) -> None:
        with self._observation_lock, self._desired_connections_lock:
            if expected:
                self._intentionally_stopped_connections.discard(client)
                self._desired_connections.add(client)
            else:
                self._intentionally_stopped_connections.add(client)
                self._desired_connections.discard(client)

    def _publish_status_change(self) -> None:
        with self._status_condition:
            self._status_revision += 1
            self._status_condition.notify_all()

    def wait_for_status_change(
        self, after: int, *, timeout: float = 25.0
    ) -> dict[str, int]:
        """Long-poll the transport-neutral status revision without busy waiting."""
        if after < 0 or timeout <= 0 or timeout > 30:
            raise TunnelBoardError("status event request is invalid")
        with self._status_condition:
            # A revision ahead of ours was read from an earlier process, whose
            # counter this one restarted: answer at once so the caller resyncs
            # instead of waiting out every poll.
            self._status_condition.wait_for(
                lambda: self._status_revision != after or self._shutdown,
                timeout=timeout,
            )
            return {"revision": self._status_revision}

    def system_info(
        self, *, transport: str, accept_language: str | None = None
    ) -> dict[str, object]:
        preference = self.preferences.read().locale
        return {
            "api_version": API_VERSION,
            **application_build_info(self.paths),
            "authentication": "session" if transport == "pywebview" else "none",
            "bind_address": None if transport == "pywebview" else "127.0.0.1",
            "csrf_token": "" if transport == "pywebview" else None,
            "transport": transport,
            "window_controls": {"enabled": False, "platform": None},
            "locale_preference": preference,
            "effective_locale": effective_locale(
                preference, accept_language=accept_language
            ),
        }

    def check_for_updates(self) -> dict[str, str | None]:
        """Look up the newest published release; only ever on the operator's request."""
        return check_for_updates(application_build_info(self.paths))

    def application_preferences(self) -> dict[str, bool | str]:
        return self.preferences.read().to_dict()

    def reconcile_autostart_at_startup(self) -> bool:
        return self.preferences.reconcile_autostart()

    def update_application_preferences(
        self,
        *,
        show_in_tray: bool,
        start_at_login: bool,
        locale: str,
    ) -> dict[str, bool | str]:
        updated = self.preferences.update(
            show_in_tray=show_in_tray,
            start_at_login=start_at_login,
            locale=locale,
        ).to_dict()
        if self.preference_sink is not None:
            self.preference_sink(updated)
        return updated

    def driver_catalogue(self) -> list[dict[str, object]]:
        settings = load_settings(self.config_path)
        store = record_store(settings.source.parent)
        try:
            runtime = self.runtime_resolver(settings.container_runtime)
            runner = default_runner
        except TunnelBoardError:
            runtime, runner = None, None
        items = []
        for entry in catalogue():
            descriptor = driver_for(entry["kind"])
            trust = (
                image_trust(settings, descriptor, runner, paths=self.paths)
                if self.paths.bundled
                else driver_trust(descriptor, store, runtime, runner)
            )
            items.append(
                {
                    **entry,
                    **trust.to_dict(),
                    "available": True,
                    "unavailable_reason_code": None,
                    "unavailable_reason_arguments": {},
                    "unavailable_fallback": None,
                }
            )
        return items

    def drivers(self) -> dict[str, object]:
        return {"items": self.driver_catalogue()}

    def driver_capabilities(self, kind: str) -> dict[str, object]:
        descriptor = driver_for(resolve_driver_kind(kind))
        return next(
            item for item in self.driver_catalogue() if item["kind"] == descriptor.kind
        )

    def host_tun_provider_info(self) -> dict[str, object]:
        provider = self.host_tun_provider_factory(load_settings(self.config_path))
        inspection = provider.inspect()
        if hasattr(inspection, "to_dict"):
            return inspection.to_dict()
        state = str(getattr(inspection, "state", "failed"))
        return {
            "kind": str(getattr(provider, "kind", "unknown")),
            "state": state,
            "ready": state == "ready",
            "details": dict(getattr(inspection, "details", {}) or {}),
        }

    def reconcile_host_routing_at_startup(self) -> bool:
        """Start installed host routing after conditionally clearing stale routes.

        It holds the routing claim, and operations wait for it, so a connection
        started meanwhile never has its routes cleared underneath it. The status
        revision changes at the end because a dashboard that loaded during the
        activation read routing as stopped.
        """
        settings = load_settings(self.config_path)
        provider = self.host_tun_provider_factory(settings)
        self._wait_for_routing_service(provider)
        try:
            self._claim_operation("routing", True)
        except TunnelBoardError:
            # The operator is already changing routing; that action decides.
            return False
        try:
            with self._startup_routing_condition:
                self._startup_routing_active = True
                operation_running = self._operations_running > 0
            try:
                return self._start_installed_routing(
                    settings, provider, operation_running
                )
            finally:
                with self._startup_routing_condition:
                    self._startup_routing_active = False
                    self._startup_routing_condition.notify_all()
        finally:
            self._release_operation("routing", True)
            self._publish_status_change()

    @staticmethod
    def _wait_for_routing_service(provider) -> None:
        """Give an installed service that is not answering yet a moment to start.

        At login the application can run before the service listens. A service that
        answered reports its version; one that is missing is not waited for.
        """
        deadline = time.monotonic() + STARTUP_SERVICE_WAIT_SECONDS
        while time.monotonic() < deadline:
            inspection = provider.inspect()
            details = getattr(inspection, "details", None) or {}
            if inspection.state != "failed" or "service_version" in details:
                return
            time.sleep(STARTUP_SERVICE_POLL_SECONDS)

    def _start_installed_routing(
        self, settings: Settings, provider, operation_running: bool
    ) -> bool:
        inspection = provider.inspect()
        state = inspection.state
        if state not in {"ready", "stopped"}:
            return False
        if not settings.install_path.is_file() or settings.install_path.is_symlink():
            return False
        details = getattr(inspection, "details", None) or {}
        if (
            state == "stopped"
            and details.get("sing_box_state") == "stopped"
            and not details.get("operation_in_progress")
        ):
            # No sing-box runs, so there are no routes to clear and no reason to
            # wait for a container runtime that may still be starting.
            provider.activate()
            return True
        try:
            any_running = operation_running or bool(self._running_names(settings))
        except (RuntimeUnavailableError, ContainerInspectionError):
            # Login startup can race a desktop-managed runtime such as OrbStack.
            # There is nothing safe to reconcile until its daemon becomes ready,
            # and the ordinary runtime status will expose the calm stopped state.
            return False
        if state == "ready" and any_running:
            return False
        if not any_running:
            provider.deactivate()
        provider.activate()
        return True

    def prerequisites(self) -> dict[str, object]:
        return self.prerequisite_checker(self.config_path).to_dict()

    def check_prerequisites(
        self,
        *,
        runtime: str = "auto",
    ) -> dict[str, object]:
        # An explicit check means the operator expects the dashboard to notice a
        # runtime change now, not when the observation path's cache expires.
        invalidate = getattr(self.containers, "invalidate_runtime_cache", None)
        if callable(invalidate):
            invalidate()
        return self.prerequisite_checker(
            self.config_path,
            runtime_preference=runtime,
        ).to_dict()

    def _pending_sign_in(self, observation, client):
        payload = observation.challenge
        if not payload:
            return None
        try:
            challenge = Challenge.from_dict(payload)
        except ContractError:
            return None
        return challenge_view(
            challenge, client, self.tunnels.sign_in_url(client)
        ).to_dict()

    def vpn_snapshot(self) -> dict[str, object]:
        settings = load_settings(self.config_path)
        runtime, observations, current_states = self._observe_connections(settings)
        pending_clients = set(self.route_apply.pending_clients(self.config_path))
        document = self.repository.read()
        # The dashboard still lists connections when the routing history is
        # unavailable or disagrees with the file; only revision-bound details
        # degrade, and the flag says so.
        try:
            current_revision = self.repository.initialize_history()
            routing_history_available = True
        except RoutingHistoryError:
            current_revision = None
            routing_history_available = False
        items = []
        for client in settings.clients:
            state = current_states[client.name]
            has_services = bool(client.services)
            metadata = setup_metadata(document, client.name)
            destination = metadata.get("destination") if metadata else None
            if destination is None and client.services:
                service = client.services[0]
                destination = parse_destination(service.host, service.port).to_dict()
            last_test = self.resource_verifications.latest(client.name)
            setup_state, test_is_current = derive_resource_setup_state(
                route_count=len(client.routes),
                has_services=has_services,
                routes_pending=client.name in pending_clients,
                destination=destination,
                last_test=last_test,
                current_revision_id=current_revision.id if current_revision else None,
            )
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
                    "credentials_configured": client.credential_ref is not None,
                    "credential_store": self.credential_store.readiness().value,
                    "automatic_credential_lookup_pending": bool(
                        observations[client.name].challenge
                        and self.auth.lookup_pending(
                            client.name,
                            observations[client.name].challenge.get("id", ""),
                        )
                    ),
                    "automatic_credential_lookup_error": self._credential_lookup_error(
                        client, observations[client.name]
                    ),
                    "credential_save": self.credential_save(client.name),
                    **state.to_dict(),
                    **observations[client.name].driver_details(),
                    "challenge": self._pending_sign_in(
                        observations[client.name], client
                    ),
                    "routes": [route.to_dict() for route in client_routes(client)],
                    # Lets guided setup prefill the saved server instead of
                    # sending "unchanged" for a field the operator never saw.
                    "internal_dns": client.internal_dns,
                    "routes_pending_apply": client.name in pending_clients,
                    "route_sync": self._route_sync_summary(client, settings.clients),
                    "favorite": client.favorite,
                    "group": client.group,
                    "services": [
                        self._service_summary(
                            client,
                            service,
                            current_revision.id if current_revision else "unknown",
                        )
                        for service in client.services
                    ],
                    "legacy_checks": {
                        "test_hosts": list(client.test_hosts),
                        "databases": [
                            {
                                "name": database.name,
                                "type": database.kind,
                                "host": database.host,
                                "port": database.port,
                            }
                            for database in client.databases
                        ],
                    },
                    "resource_setup": {
                        "state": setup_state,
                        "destination": destination,
                        "last_test": last_test,
                        "last_test_current": test_is_current,
                    },
                }
            )
        return {
            "runtime": runtime.to_dict(),
            "items": items,
            "organization_revision": self.organization.snapshot()["revision"],
            "routing_history_available": routing_history_available,
        }

    def organization_snapshot(self) -> dict[str, object]:
        return self.organization.snapshot()

    def set_connection_favorite(
        self, client: str, favorite: bool, revision: str | None = None
    ) -> dict[str, object]:
        result = self.organization.set_favorite(client, favorite, revision)
        self._organization_changed()
        return result

    def assign_connection_group(
        self, client: str, group: str | None, revision: str | None = None
    ) -> dict[str, object]:
        result = self.organization.assign_group(client, group, revision)
        self._organization_changed()
        return result

    def rename_connection_group(
        self, group: str, replacement: str, revision: str
    ) -> dict[str, object]:
        result = self.organization.rename_group(group, replacement, revision)
        self._organization_changed()
        return result

    def remove_connection_group(
        self, group: str, revision: str
    ) -> dict[str, object]:
        result = self.organization.remove_group(group, revision)
        self._organization_changed()
        return result

    def group_lifecycle(self, group: str, action: str) -> dict[str, object]:
        if action not in {"start", "stop", "restart"}:
            raise TunnelBoardError(f"unknown group lifecycle action: {action}")
        settings = load_settings(self.config_path)
        members = tuple(
            client for client in settings.clients
            if client.group is not None and client.group.casefold() == group.strip().casefold()
        )
        if not members:
            raise TunnelBoardError("unknown or empty group")
        self.require_container_runtime(settings)
        starts = action in {"start", "restart"}
        if starts:
            self.require_host_routing(settings)

        def work(update):
            if starts:
                self.require_host_routing(settings)
            return self.group_operations.run(settings, members, action, update)

        return {
            "operation": self._submit_operation(
                f"group_{action}", work, tray_activity=True
            ).to_dict()
        }

    def _start_group_member(self, settings, client, update) -> None:
        self._set_connection_expected(client.name, True)
        self._start_existing_connection(settings, client, update)

    def _stop_group_member(self, settings, client) -> None:
        self.containers.stop(settings, client)
        self._set_connection_expected(client.name, False)

    def _restart_group_member(self, settings, client, update) -> None:
        self._set_connection_expected(client.name, True)
        self.image_builder(settings, client, update)
        self.containers.restart(settings, client)
        self.auth.await_authentication(settings, client, update)
        self._wait_ready_or_stop(settings, client, update)

    def selected_client(self, client_name: str):
        settings = load_settings(self.config_path)
        selected = next(
            (client for client in settings.clients if client.name == client_name), None
        )
        if selected is None:
            raise TunnelBoardError(f"unknown client: {client_name}")
        return settings, selected

    def require_container_runtime(self, settings) -> None:
        availability = self.containers.runtime_availability(settings)
        if not availability.ready:
            raise ContainerRuntimeUnavailableError(availability)

    def require_host_routing(self, settings) -> None:
        """Refuse to start a connection while installed host routing is not active.

        The tunnel would come up and read as connected, but none of its destinations
        would open on this computer. Without an installed service the connection still
        serves its local SOCKS5 endpoint, so that case is not refused. Routing that is
        starting with the application is not judged; the operation waits for it and
        asks again.
        """
        with self._startup_routing_condition:
            if self._startup_routing_active:
                return
        provider = self.host_tun_provider_factory(settings)
        if provider is None or provider.inspect().state not in INACTIVE_ROUTING_STATES:
            return
        raise TunnelBoardError(
            "host routing is not active; start it before starting a connection",
            operator_message=Message("error.host_routing_inactive", {}),
        )

    def compose_logs(self, client: str, tail: int = DEFAULT_LOG_TAIL):
        if not 1 <= tail <= MAX_LOG_TAIL:
            raise TunnelBoardError(f"tail must be between 1 and {MAX_LOG_TAIL}")
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        return {
            "client": selected.name,
            "tail": tail,
            "output": self.containers.logs(settings, selected, tail),
        }

    def run_diagnostic(self, client: str, tool: str, target: str):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        return self.diagnostics.run(settings, selected, tool, target).to_dict()

    def diagnose_destination(
        self, client: str, destination: str, port: int | None = None
    ) -> dict[str, object]:
        settings, selected = self.selected_client(client)
        with self._destination_diagnostic_lock:
            if client in self._destination_diagnostic_cancellations:
                raise TunnelBoardError(
                    "a destination diagnostic is already running for this connection"
                )
            cancelled = threading.Event()
            self._destination_diagnostic_cancellations[client] = cancelled
        try:
            return self.destination_diagnostics.diagnose(
                settings, selected, destination, port, cancelled=cancelled
            ).to_dict()
        finally:
            with self._destination_diagnostic_lock:
                self._destination_diagnostic_cancellations.pop(client, None)

    def lookup_name(self, value: str) -> dict[str, object]:
        """Ask every connected VPN whether it knows an address. Changes nothing."""
        return self.name_lookup.lookup(load_settings(self.config_path), value)

    def preview_first_resource(
        self, client: str, request: FirstResourceSetupInput
    ) -> dict[str, object]:
        self.selected_client(client)
        return self.first_resource_setup.preview(client, request)

    def save_first_resource(
        self, client: str, request: FirstResourceSetupInput
    ) -> dict[str, object]:
        self.selected_client(client)
        result = self.first_resource_setup.save(client, request)
        if request.service is not None:
            self.service_probe_scheduler.refresh()
        return result

    def test_first_resource(
        self, client: str, destination: str, port: int
    ) -> dict[str, object]:
        before = self.repository.initialize_history()
        if before is None:
            raise TunnelBoardError("routing history is unavailable")
        diagnosis = self.diagnose_destination(client, destination, port)
        after = self.repository.initialize_history()
        current = after is not None and before.id == after.id
        verification = None
        if current:
            verification = self.resource_verifications.record(
                client,
                before.id,
                diagnosis.get("destination", {}),
                str(diagnosis.get("outcome", "inconclusive")),
            )
        return {
            "diagnosis": diagnosis,
            "verification": verification,
            "current_revision": current,
        }

    def cancel_destination_diagnostic(self, client: str) -> dict[str, bool]:
        self.selected_client(client)
        with self._destination_diagnostic_lock:
            cancellation = self._destination_diagnostic_cancellations.get(client)
            if cancellation is not None:
                cancellation.set()
        return {"cancelled": cancellation is not None}

    def _running_names(
        self, settings: Settings, clients: Sequence[Client] | None = None
    ) -> tuple[str, ...]:
        """Running connections among `clients`, with one runtime inspection."""
        selected = tuple(settings.clients if clients is None else clients)
        batched = getattr(self.containers, "running_names", None)
        if callable(batched):
            return tuple(batched(settings, selected))
        return tuple(
            client.name
            for client in selected
            if self.containers.is_running(settings, client)
        )

    def _displayed_running_names(
        self, settings: Settings, clients: Sequence[Client]
    ) -> tuple[str, ...]:
        """Running connections to show in a review; applying checks them again."""
        observed = getattr(self.containers, "observed_running_names", None)
        if callable(observed):
            return tuple(observed(settings, clients))
        return self._running_names(settings, clients)

    def _current_route_revision(self) -> str:
        try:
            latest = self.routing_history.latest()
        except Exception:
            return "unknown"
        return latest.id if latest is not None else "unknown"

    def _service_summary(
        self, client: Client, service, route_revision: str | None = None
    ) -> dict[str, object]:
        """One favorite service for the UI.

        A snapshot passes the route revision it already read, so summarising N
        probed services costs no extra routing-history queries.
        """
        complete = service_route_is_covered(service.host, client.domains, client.subnets)
        probe = self.service_probe_state.get(client.name, service.id)
        probe_value = probe.to_dict() if probe is not None else None
        if probe_value is not None:
            if route_revision is None:
                route_revision = self._current_route_revision()
            probe_value["stale"] = probe.route_revision != route_revision
        return service_to_dict(service, routing_complete=complete, probe=probe_value)

    def _service(self, client_name: str, service_id: str):
        settings, client = self.selected_client(client_name)
        service = next((item for item in client.services if item.id == service_id), None)
        if service is None:
            raise TunnelBoardError(f"unknown service: {service_id}")
        return settings, client, service

    def preview_favorite_service(self, client: str, input_value: FavoriteServiceInput):
        return self.favorite_services.preview(client, input_value.to_dict()).to_dict()

    def add_favorite_service(self, client: str, input_value: FavoriteServiceInput):
        service = self.favorite_services.add(client, input_value.to_dict())
        self.service_probe_scheduler.refresh()
        _settings, owner = self.selected_client(client)
        return self._service_summary(owner, service)

    def edit_favorite_service(
        self, client: str, service_id: str, input_value: FavoriteServiceInput
    ):
        _settings, _owner, previous = self._service(client, service_id)
        service = self.favorite_services.edit(client, service_id, input_value.to_dict())
        if (previous.host, previous.port) != (service.host, service.port):
            self.service_probe_state.delete_service(client, service_id)
        self.service_probe_scheduler.refresh()
        _settings, owner = self.selected_client(client)
        return self._service_summary(owner, service)

    def reorder_favorite_services(self, client: str, service_ids: tuple[str, ...]):
        services = self.favorite_services.reorder(client, service_ids)
        _settings, owner = self.selected_client(client)
        return {"items": [self._service_summary(owner, item) for item in services]}

    def remove_favorite_service(self, client: str, service_id: str):
        removed = self.favorite_services.remove(client, service_id)
        self.service_probe_state.delete_service(client, service_id)
        self.service_probe_scheduler.refresh()
        return {"id": removed.id, "removed": True}

    def preview_legacy_service_conversion(self, client: str):
        return self.favorite_services.legacy_conversion_preview(client)

    def convert_legacy_services(self, client: str):
        created = self.favorite_services.convert_legacy(client)
        self.service_probe_scheduler.refresh()
        _settings, owner = self.selected_client(client)
        return {"items": [self._service_summary(owner, item) for item in created]}

    def favorite_service_action(
        self, client: str, service_id: str, action: str | None = None
    ):
        _settings, owner, service = self._service(client, service_id)
        selected_action = action or service.action
        if selected_action == "open":
            if not service_route_is_covered(service.host, owner.domains, owner.subnets):
                raise TunnelBoardError(
                    "the service route must be configured before opening it"
                )
            return {"action": "open", "value": service_url(service)}
        if selected_action == "copy":
            return {"action": "copy", "value": service_copy_value(service)}
        raise TunnelBoardError("service action is invalid")

    def test_favorite_service(self, client: str, service_id: str):
        settings, owner, service = self._service(client, service_id)
        key = (client, service_id)
        with self._service_probe_lock:
            if key in self._service_probe_cancellations:
                raise TunnelBoardError("a service probe is already running")
            cancelled = threading.Event()
            self._service_probe_cancellations[key] = cancelled

        def work(update):
            try:
                update("probing_service", "operation.service.probing")
                return self.service_probes.probe(
                    settings, owner, service, cancelled=cancelled
                ).to_dict()
            finally:
                with self._service_probe_lock:
                    self._service_probe_cancellations.pop(key, None)

        try:
            operation = self._submit_operation("test_service", work)
        except Exception:
            with self._service_probe_lock:
                self._service_probe_cancellations.pop(key, None)
            raise
        return {"operation": operation.to_dict()}

    def cancel_favorite_service_test(self, client: str, service_id: str):
        self._service(client, service_id)
        with self._service_probe_lock:
            cancellation = self._service_probe_cancellations.get((client, service_id))
            if cancellation is not None:
                cancellation.set()
        return {"cancelled": cancellation is not None}

    def _configured_recurring_service_probes(self):
        settings = load_settings(self.config_path)
        return tuple(
            (client.name, service.id, service.probe_interval_seconds)
            for client in settings.clients
            for service in client.services
            if service.probe_interval_seconds is not None
        )

    def _run_scheduled_service_probe(
        self, client: str, service_id: str, cancelled: threading.Event
    ):
        settings, owner, service = self._service(client, service_id)
        return self.service_probes.probe(settings, owner, service, cancelled=cancelled)

    def open_shell(self, client: str):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        return self.diagnostics.open_shell(settings, selected)

    def operator_text(
        self, error: BaseException, *, accept_language: str | None = None
    ) -> str | None:
        """The operator's localized text for an error, where it carries one.

        For channels that cannot return a structured error code, such as the
        terminal stream, which can only write text into the terminal.
        """
        operator_message = getattr(error, "operator_message", None)
        if operator_message is None:
            return None
        try:
            preference = self.preferences.read().locale
        except Exception:
            preference = "system"
        return localize(
            operator_message,
            effective_locale(preference, accept_language=accept_language),
        )

    def remove_leftover_diagnostic_containers(self) -> None:
        """Remove diagnostics containers a previous run left behind.

        Best effort: a runtime that is not running, or a configuration that cannot
        be read, leaves nothing to remove.
        """
        remove = getattr(self.containers, "remove_diagnostic_containers", None)
        if remove is None:
            return
        try:
            remove(load_settings(self.config_path))
        except Exception:
            pass

    def create_vpn(self, input_value: CreateVpnInput) -> dict[str, object]:
        self.require_container_runtime(load_settings(self.config_path))
        kind = resolve_driver_kind(input_value.driver)
        descriptor = driver_for(kind)
        options = validated_driver_options(input_value.driver_config)
        profile = input_value.profile
        uploads = input_value.support_files
        self._validate_uploads(profile, uploads)
        if not descriptor.needs_profile:
            if profile is not None:
                raise TunnelBoardError(
                    f"{descriptor.label} is configured by fields rather than an "
                    "imported profile"
                )
            imported = ClientImport(
                input_value.name,
                username=input_value.username,
                password=input_value.password,
                driver=kind,
                authentication=input_value.authentication or None,
                driver_options=options,
            )
        else:
            if profile is None:
                raise TunnelBoardError(f"{descriptor.label} requires an imported profile")
            imported = ClientImport(
                input_value.name,
                profile.name,
                profile.content,
                input_value.username,
                input_value.password,
                tuple((item.name, item.content) for item in uploads),
                driver=kind,
                authentication=input_value.authentication or None,
                driver_options=options,
            )
        return {
            "operation": self._submit_operation(
                "create_vpn", self._creation(imported), tray_activity=True
            ).to_dict()
        }

    def export_connections(
        self, connections: tuple[str, ...], include_credentials: bool
    ) -> dict[str, object]:
        return self.connection_archives.export(connections, include_credentials)

    def inspect_connection_archive(self, archive: UploadedFile) -> dict[str, object]:
        return self.connection_archives.inspect(archive.content)

    def import_connections(self, input_value: ImportConnectionsInput) -> dict[str, object]:
        archive = self.connection_archives.parse(input_value.archive.content)
        selected_names = input_value.connections
        if not selected_names or len(set(selected_names)) != len(selected_names):
            raise TunnelBoardError("at least one unique connection must be selected")
        by_name = {item.name: item for item in archive.connections}
        if any(name not in by_name for name in selected_names):
            raise TunnelBoardError("an imported connection selection is invalid")
        imported = tuple(
            self.connection_archives.imported_connection(
                by_name[name], input_value.secret_key, input_value.restore_credentials
            )
            for name in selected_names
        )
        candidate = json.loads(json.dumps(self.repository.read()))
        candidate["clients"] = [
            entry
            for entry in candidate.get("clients", [])
            if not (
                isinstance(entry, dict) and entry.get("name") in selected_names
            )
        ]
        canonical_groups = {
            client.group.casefold(): client.group
            for client in parse_clients(candidate["clients"])
            if client.group is not None
        }
        for item in imported:
            entry = json.loads(json.dumps(dict(item.configuration or {})))
            entry["name"] = item.name
            entry["index"] = next_client_index(candidate)
            entry.pop("credential_ref", None)
            imported_group = entry.get("group")
            if imported_group is not None:
                normalized_group = normalize_group_name(imported_group)
                entry["group"] = canonical_groups.setdefault(
                    normalized_group.casefold(), normalized_group
                )
            candidate["clients"].append(entry)
        parse_clients(candidate["clients"])
        # Validate every profile bundle before removing any existing connection.
        # The real transaction stages again because preflight material is disposable
        # and must never survive as an alternative source of truth.
        for item in imported:
            staging = self.clients.files.stage(item)
            self.clients.files.discard(staging)
        settings = load_settings(self.config_path)
        existing = {client.name: client for client in settings.clients}
        conflicts = tuple(name for name in selected_names if name in existing)
        if conflicts:
            self.require_container_runtime(settings)

        def work(update):
            warnings: list[str] = []
            results: list[dict[str, object]] = []
            first_error: Exception | None = None
            for item in imported:
                try:
                    current_settings = load_settings(self.config_path)
                    current = next(
                        (
                            client
                            for client in current_settings.clients
                            if client.name == item.name
                        ),
                        None,
                    )
                    if current is not None:
                        update("removing_container", "operation.container.removing")
                        # The state volume is kept until the replacement is committed.
                        self.containers.remove(current_settings, current)
                    update(
                        "importing_connection",
                        "operation.connection.importing",
                        {"name": item.name},
                    )
                    with self.repository.action("configuration_imported"):
                        created, created_warnings = (
                            self.clients.replace_with_import(item)
                            if current is not None
                            else self.clients.create(item)
                        )
                    warnings.extend(created_warnings)
                    if current is not None:
                        self.states.delete(item.name)
                        try:
                            self.containers.remove(
                                load_settings(self.config_path), created, purge_state=True
                            )
                        except Exception:
                            warnings.append(
                                f"the previous driver state of {item.name} could not be removed"
                            )
                    self._set_connection_expected(item.name, False)
                    self._organization_changed()
                    results.append({"name": item.name, "status": "imported"})
                except Exception as error:
                    first_error = first_error or error
                    results.append(
                        {"name": item.name, "status": "failed", "error": str(error)}
                    )
            failed = [result["name"] for result in results if result["status"] == "failed"]
            if first_error is not None and len(failed) == len(results):
                raise first_error
            return {
                "connections": [
                    result["name"] for result in results if result["status"] == "imported"
                ],
                "overwritten": [name for name in conflicts if name not in failed],
                "failed": failed,
                "results": results,
                "credentials_restored": input_value.restore_credentials,
                "warnings": warnings,
            }

        claimed: list[str] = []
        try:
            for name in selected_names:
                self._claim_operation(f"connection:{name}", True)
                claimed.append(name)
        except Exception:
            for name in claimed:
                self._release_operation(f"connection:{name}", True)
            raise

        def claimed_work(update):
            try:
                return work(update)
            finally:
                for name in claimed:
                    self._release_operation(f"connection:{name}", True)

        try:
            operation = self._submit_operation(
                "import_connections", claimed_work, tray_activity=True
            )
        except Exception:
            for name in claimed:
                self._release_operation(f"connection:{name}", True)
            raise
        return {"operation": operation.to_dict()}

    @staticmethod
    def _validate_uploads(profile, uploads) -> None:
        if len(uploads) > MAX_SUPPORT_FILES:
            raise TunnelBoardError(
                f"an imported bundle can contain at most {MAX_SUPPORT_FILES} support files"
            )
        if profile is None and uploads:
            raise TunnelBoardError(
                "support files can be replaced only with a new primary profile"
            )
        if profile is None:
            return
        if len(profile.content) > MAX_PROFILE_BYTES:
            raise TunnelBoardError("the primary profile is too large")
        if len(profile.content) + sum(len(item.content) for item in uploads) > MAX_BUNDLE_BYTES:
            raise TunnelBoardError("the complete imported bundle must not exceed 10 MiB")

    def _creation(self, imported: ClientImport):
        def work(update):
            update(
                "validating",
                "operation.connection.validating",
                {"driver": imported.descriptor.label},
            )
            if imported.username:
                update(
                    "waiting_for_credential_store",
                    "operation.credential_vault.waiting",
                )
            with self.repository.action("connection_created"):
                client, warnings = self.clients.create(imported)
            self._organization_changed()
            self._set_connection_expected(client.name, True)
            settings = load_settings(self.config_path)
            self.image_builder(settings, client, update)
            update("starting_container", "operation.container.starting")
            self.containers.start(settings, client)
            self.auth.await_authentication(settings, client, update)
            update("testing_connection", "operation.connection.testing")
            self._wait_ready_or_stop(settings, client, update)
            return {
                "client": client.name,
                "driver": client.driver,
                "socks_port": client.socks_port,
                "warnings": warnings,
            }

        return work

    def _wait_ready_or_stop(self, settings, client, update, *, timeout: float = 90):
        try:
            ready = self.containers.wait_ready(settings, client, timeout=timeout)
            digest = None
            if (
                client.driver == "fortinet"
                and client.driver_options.get("trusted_cert") is None
            ):
                driver_status = self.containers.tunnels.status(settings, client)
                digest = _first_use_fortinet_digest(
                    client, driver_status.observation
                )
            if digest is not None:
                update(
                    "trusting_gateway_certificate",
                    "operation.certificate.saving",
                )
                options = dict(client.driver_options)
                options["trusted_cert"] = digest
                self.clients.update_gateway(
                    client.name, client.authentication.value, options
                )
            return ready
        except Exception:
            try:
                self.containers.stop(settings, client)
            except Exception:
                pass
            raise

    def _start_existing_connection(
        self, settings, client, update, *, force_recreate: bool = False
    ) -> None:
        self.image_builder(settings, client, update)
        if force_recreate:
            update("recreating_container", "operation.container.recreating")
            self.containers.restart(settings, client)
        else:
            update("starting_container", "operation.container.starting")
            self.containers.start(settings, client)
        self.auth.await_authentication(settings, client, update)
        update("testing_connection", "operation.connection.testing")
        self._wait_ready_or_stop(settings, client, update)

    def _recreate_existing_connection(self, settings, client, update) -> None:
        self.image_builder(settings, client, update)
        update("recreating_container", "operation.container.recreating")
        self.containers.restart(settings, client)

        def resume_authentication() -> None:
            try:
                self.auth.await_authentication(
                    settings, client, lambda *_args, **_kwargs: None
                )
            except Exception:
                pass

        threading.Thread(
            target=resume_authentication,
            name=f"tunnelboard-route-auth-{client.name}",
            daemon=True,
        ).start()

    def lifecycle(self, client_name: str, action: str) -> dict[str, object]:
        if action not in {"start", "stop", "restart", "test", "remove_container"}:
            raise TunnelBoardError(f"unknown lifecycle action: {action}")
        settings, selected = self.selected_client(client_name)
        self.require_container_runtime(settings)
        starts = action in {"start", "restart"}
        if starts:
            self.require_host_routing(settings)

        def work(update):
            # The connection may have changed between the request and this worker.
            settings, selected = self.selected_client(client_name)
            if starts:
                self.require_host_routing(settings)
            if action == "start":
                self._set_connection_expected(selected.name, True)
                self._start_existing_connection(settings, selected, update)
            elif action == "stop":
                update("stopping_container", "operation.container.stopping")
                self.containers.stop(settings, selected)
                self._set_connection_expected(selected.name, False)
            elif action == "restart":
                self._set_connection_expected(selected.name, True)
                self.image_builder(settings, selected, update)
                update("restarting_container", "operation.container.restarting")
                self.containers.restart(settings, selected)
                self.auth.await_authentication(settings, selected, update)
                update("testing_connection", "operation.connection.testing")
                self._wait_ready_or_stop(settings, selected, update)
            elif action == "test":
                started_for_test = not self.containers.is_running(settings, selected)
                if started_for_test:
                    self.require_host_routing(settings)
                    self._set_connection_expected(selected.name, True)
                    self.image_builder(settings, selected, update)
                    update("starting_container", "operation.container.starting")
                    self.containers.start(settings, selected)
                    self.auth.await_authentication(settings, selected, update)
                update("testing_connection", "operation.connection.checking")
                if started_for_test:
                    self._wait_ready_or_stop(settings, selected, update, timeout=90)
                else:
                    self.containers.wait_ready(settings, selected, timeout=15)
            else:
                update("removing_container", "operation.container.removing")
                self.containers.remove(settings, selected)
                self._set_connection_expected(selected.name, False)
            return {"client": client_name, "action": action}

        return {
            "operation": self._submit_claimed_operation(
                f"connection:{selected.name}",
                False,
                action,
                work,
                tray_activity=action in {"start", "stop", "restart"},
            ).to_dict()
        }

    def submit_auth(
        self,
        client: str,
        challenge: str,
        fields: Mapping[str, str],
        *,
        remember: bool = False,
    ):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        credential = None
        if remember:
            # Only a username and password are worth keeping; a one-time code or a
            # passphrase is single use by definition.
            if set(fields) != {"username", "password"} or not all(fields.values()):
                raise TunnelBoardError(
                    "only a username and password can be saved for the next connection"
                )
            credential = VpnCredential(fields["username"], fields["password"])
        self.auth.submit(settings, selected, challenge, dict(fields))
        result: dict[str, object] = {"accepted": True, "client": selected.name}
        with self._pending_credentials_lock:
            if credential is not None:
                # Held, not stored: only an established connection proves the
                # gateway accepted it. The status monitor settles it either way.
                self._pending_credentials[selected.name] = _PendingCredential(
                    credential,
                    challenge,
                    time.monotonic() + PENDING_CREDENTIAL_TTL_SECONDS,
                )
                self._record_credential_save(selected.name, "pending")
                result["remember_pending"] = True
            elif "password" in fields:
                # A different password sent once supersedes an earlier request to
                # save one. A follow-up one-time code does not: the password it
                # follows is still the one to keep if the connection comes up.
                if self._pending_credentials.pop(selected.name, None) is not None:
                    self._record_credential_save(selected.name, "discarded")
        credential = None
        return result

    def confirm_gateway_certificate(self, client: str, challenge: str, digest: str):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        if selected.driver != "fortinet":
            raise TunnelBoardError(
                "gateway certificate confirmation is available only for Fortinet"
            )
        status = self.tunnels.status(settings, selected)
        observation = status.observation
        pending = observation.challenge if observation is not None else None
        expected = pending.gateway_certificate_sha256 if pending is not None else None
        if (
            pending is None
            or pending.id != challenge
            or expected is None
            or expected != digest
        ):
            raise TunnelBoardError(
                "the gateway certificate confirmation expired or no longer matches"
            )
        options = dict(selected.driver_options)
        options["trusted_cert"] = expected
        self.clients.update_gateway(
            selected.name, selected.authentication.value, options
        )
        self.auth.submit(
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

    def cancel_auth(self, client: str, challenge: str):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        self.auth.cancel(settings, selected, challenge)
        # Cancelling an interactive sign-in intentionally ends this connection
        # attempt. Keep later failed/cancelled observations from making the tray
        # treat it as an unexpected disconnect until the operator starts it again.
        self._set_connection_expected(selected.name, False)
        return {"cancelled": True, "client": selected.name}

    def remove_vpn(self, client: str, confirm_name: str):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        if confirm_name != client:
            raise TunnelBoardError("confirm_name must exactly match the client name")

        def work(update):
            settings, selected = self.selected_client(client)
            update("removing_container", "operation.container.removing")
            self.containers.remove(settings, selected, purge_state=True)
            update(
                "removing_registration",
                "operation.registration.removing",
            )
            if selected.credential_ref is not None:
                update(
                    "waiting_for_credential_store",
                    "operation.credential_vault.waiting",
                )
            with self.repository.action("connection_removed"):
                removed, warnings = self.clients.remove(client)
            self._organization_changed()
            self._set_connection_expected(client, False)
            self.states.delete(client)
            self.route_sync.forget(client)
            self.service_probe_state.delete_connection(client)
            self.service_probe_scheduler.refresh()
            return {"client": removed.name, "warnings": warnings}

        return {
            "operation": self._submit_claimed_operation(
                f"connection:{selected.name}", True, "remove_vpn", work
            ).to_dict()
        }

    def update_vpn_configuration(self, client: str, input_value: UpdateVpnInput):
        self._claim_operation(f"connection:{client}", True)
        try:
            return self._update_vpn_configuration(client, input_value)
        finally:
            self._release_operation(f"connection:{client}", True)

    def _update_vpn_configuration(self, client: str, input_value: UpdateVpnInput):
        settings, selected = self.selected_client(client)
        self.require_container_runtime(settings)
        if self.containers.is_running(settings, selected):
            raise TunnelBoardError("stop the connection before editing its configuration")
        options = validated_driver_options(input_value.driver_config)
        self._validate_uploads(input_value.profile, input_value.support_files)
        with self.repository.action("connection_updated"):
            updated, warnings = self.clients.update(
                client,
                ClientUpdate(
                name=input_value.name or selected.name,
                authentication=input_value.authentication,
                driver_options=options,
                credentials=input_value.credentials,
                username=input_value.username,
                password=input_value.password,
                profile_filename=(
                    input_value.profile.name if input_value.profile is not None else None
                ),
                profile=(
                    input_value.profile.content
                    if input_value.profile is not None
                    else None
                ),
                support_files=tuple(
                    (item.name, item.content) for item in input_value.support_files
                ),
                ),
                before_commit=lambda _current: self.containers.remove(settings, selected),
            )
        self.states.delete(client)
        if updated.name != client:
            self.states.delete(updated.name)
            self.service_probe_state.rename_connection(client, updated.name)
        self.service_probe_scheduler.refresh()
        self._organization_changed()
        return {
            "previous_client": client,
            "client": updated.name,
            "authentication": updated.authentication.value,
            "driver_config": dict(updated.driver_options),
            "profile_name": updated.config,
            "warnings": warnings,
        }

    def list_routes(self, client: str):
        _settings, selected = self.selected_client(client)
        return {"items": [route.to_dict() for route in client_routes(selected)]}

    def add_route(self, client: str, route: RouteInput):
        added = self.routes.add(
            client,
            route.kind,
            route.value,
            route.end,
            route.alias,
            transfer=route.transfer,
        )
        return {
            "routes": [item.to_dict() for item in added],
            "pending_apply": self._route_changes_pending(),
        }

    def edit_route(self, client: str, route: RouteEditInput):
        updated = self.routes.replace(
            client,
            route.original_kind,
            route.original_value,
            route.kind,
            route.value,
            route.end,
            route.alias,
            transfer=route.transfer,
        )
        return {
            "routes": [item.to_dict() for item in updated],
            "pending_apply": self._route_changes_pending(),
        }

    def remove_route(self, client: str, kind: str, value: str):
        _settings, selected = self.selected_client(client)
        removed = self.routes.remove(client, kind, value)
        was_vpn = any(
            route.origin == ROUTE_ORIGIN_VPN
            and route.type == removed.kind
            and route.value == removed.value
            for route in selected.routes
        )
        if was_vpn:
            # A deleted VPN route is not suggested again until the operator allows it.
            self.route_sync.ignore_network(client, removed.value)
        return {
            "route": removed.to_dict(),
            "ignored": was_vpn,
            "pending_apply": self._route_changes_pending(),
        }

    def route_apply_status(self):
        return self.route_apply.status(self.config_path).to_dict()

    def _plan_transport_exclusions(self, settings, running: tuple[str, ...]):
        """Route activation's exclusion plan, or None when the experiment is off."""
        if not exclusion_enabled(settings):
            return None
        return plan_transport_exclusions(
            settings,
            running,
            resolver=bounded_resolver(),
            active_exclusions=active_transport_exclusions(settings),
        )

    def transport_exclusion_report(self, *, resolve: bool = False) -> dict[str, object]:
        """Per-connection coverage of the experimental transport endpoint exclusion.

        Read-only. Names are resolved only when explicitly requested; running
        connections are judged by the addresses their containers were started with.
        """
        settings = load_settings(self.config_path)
        try:
            running = self._running_names(settings)
        except TunnelBoardError:
            running = ()
        return plan_transport_exclusions(
            settings,
            running,
            resolver=bounded_resolver() if resolve else None,
            active_exclusions=active_transport_exclusions(settings),
        ).to_dict()

    def routing_service_logs(self, tail: int = DEFAULT_SERVICE_LOG_TAIL):
        if not 1 <= tail <= MAX_SERVICE_LOG_TAIL:
            raise TunnelBoardError(f"tail must be between 1 and {MAX_SERVICE_LOG_TAIL}")
        return native_service_logs(
            load_settings(self.config_path), tail, paths=self.paths
        ).to_dict()

    def setup_routing_service(self):
        def work(update):
            update("preparing_service", "operation.service.preparing")
            settings = load_settings(self.config_path)
            provider = self.host_tun_provider_factory(settings)
            certificate = "unchanged"
            state = provider.inspect().state
            if state in {"missing", "failed", "outdated"}:
                update("installing_service", "operation.service.installing")
                provider.install()
                certificate = self._trust_unavailable_page_after_service_install(
                    settings, update, first_install=state == "missing"
                )
            try:
                revision = self.repository.initialize_history()
                if revision is None:
                    raise TunnelBoardError("routing history is unavailable")
                result = self.route_activation.apply(
                    self.config_path,
                    update,
                    precondition=lambda active: self.route_review.validate_apply(
                        revision.id, None, active_connections=active
                    ),
                    activation_recorder=lambda state, outcome: self.routing_history.mark_activation(
                        revision.id, state, outcome
                    ),
                    configuration_lock=self.repository.locked,
                )
                result["routing_revision_id"] = revision.id
                result["unavailable_page_certificate"] = certificate
                return result
            except Exception as error:
                raise TunnelBoardError(
                    f"the routing service is ready, but routing activation failed: {error}"
                ) from error

        return {
            "operation": self._submit_claimed_operation(
                "routing", True, "setup_routing_service", work
            ).to_dict()
        }

    def _trust_unavailable_page_after_service_install(
        self, settings, update, *, first_install: bool = False
    ) -> str:
        """Trust the page certificate right after the operator installs the service.

        The operator has just approved a native administrator prompt for the
        service, so the system's trust confirmation follows in the same action
        instead of when monitoring next sees the service. A declined or failed
        trust never fails the service setup. A decline is remembered across updates;
        installing a service that was not there asks again.
        """
        trust = self.unavailable_trust
        if trust is None or not trust.supported:
            return "unsupported"
        try:
            # The service was just (re)started; probing before it listens would
            # read as "not trusted" and skip or misreport the prompt.
            if not trust.wait_until_available(settings):
                return "unavailable"
            if first_install:
                trust.remember_decline(settings, False)
            return trust.ensure(
                settings,
                lambda: update(
                    "trusting_certificate", "operation.unavailable_page.trusting"
                ),
            )
        except UnavailablePageTrustDeclined:
            return "declined"
        except (TunnelBoardError, OSError, subprocess.SubprocessError, ValueError):
            return "failed"
        finally:
            if self.unavailable_page is not None:
                self.unavailable_page.reset()

    def stop_routing_service(self):
        def work(update):
            update("stopping_service", "operation.service.stopping")
            settings = load_settings(self.config_path)
            self.host_tun_provider_factory(settings).deactivate()
            return {"state": sing_box_service_state(settings)}

        return {
            "operation": self._submit_claimed_operation(
                "routing", True, "stop_routing_service", work
            ).to_dict()
        }

    def enable_rootful_podman(self):
        """Switch the operator's Podman to rootful mode, once they confirmed.

        In a Podman machine every container stops with it. On a Linux host an
        administrator authorises a rootful service for this account and nothing
        else stops. Either way TunnelBoard stops its own connections first, so their
        drivers can clean up, and starts them again afterwards; the two modes keep
        separate images, so those are imported again.
        """
        settings = load_settings(self.config_path)
        keys = ("routing", *(f"connection:{client.name}" for client in settings.clients))

        def work(update):
            settings = load_settings(self.config_path)
            runtime = self.runtime_resolver(settings.container_runtime)
            switch = rootful_switch(runtime, self.system)
            if switch is None:
                return {"changed": False, "restarted_connections": 0, "failed_connections": []}
            if switch == "machine":
                machine = self.podman_machine_factory(runtime.executable)
                name = machine.name()
                enable = lambda: machine.enable_rootful(name)
            else:
                enable = self.system_podman_enabler
            running = set(self._running_names(settings))
            active = tuple(client for client in settings.clients if client.name in running)
            names = tuple(client.name for client in active)
            self.states.expect_reconnections(names)
            try:
                if active:
                    update(
                        "stopping_connections",
                        "operation.podman.stopping_connections",
                        {"count": len(active)},
                    )
                    self.containers.stop_named_many(settings, active)
                    self.containers.wait_stopped(settings, active)
                    self.states.confirm_expected_reconnections(names)
                update("switching_podman", "operation.podman.switching")
                enable()
                self.containers.invalidate_runtime_cache()
                if self.runtime_resolver(settings.container_runtime).rootless:
                    raise TunnelBoardError(
                        "Podman is still rootless after the change",
                        operator_message=Message("error.podman_rootful_failed", {}),
                    )
            except Exception:
                self.containers.invalidate_runtime_cache()
                self._restart_after_runtime_change(settings, active, update)
                raise
            failed = self._restart_after_runtime_change(settings, active, update)
            return {
                "changed": True,
                "restarted_connections": len(active) - len(failed),
                "failed_connections": failed,
            }

        return {
            "operation": self._submit_operation_claiming(
                keys, "enable_rootful_podman", work
            ).to_dict()
        }

    def _restart_after_runtime_change(self, settings, clients, update) -> list[str]:
        """Start the connections that were active; the names of those that did not."""
        if clients:
            update(
                "restarting_connections",
                "operation.routes.restarting_connections",
                {"count": len(clients)},
            )
        failed = []
        for client in clients:
            try:
                self._recreate_existing_connection(settings, client, update)
            except Exception as error:
                self.states.cancel_expected_reconnection(client.name)
                report_exception(
                    error, context=f"[rootful Podman] {client.name} did not start again"
                )
                failed.append(client.name)
        return failed

    def _submit_operation_claiming(self, keys: Sequence[str], kind, work):
        """Submit an operation that needs every one of these subjects alone."""
        claimed: list[str] = []

        def release() -> None:
            while claimed:
                self._release_operation(claimed.pop(), True)

        def claimed_work(update):
            try:
                return work(update)
            finally:
                release()

        try:
            for key in keys:
                self._claim_operation(key, True)
                claimed.append(key)
            return self._submit_operation(kind, claimed_work, tray_activity=True)
        except Exception:
            release()
            raise

    def uninstall_routing_service(self):
        def work(update):
            update(
                "removing_service",
                "operation.service.removing",
            )
            settings = load_settings(self.config_path)
            certificate = self._untrust_unavailable_page_before_uninstall(settings)
            self.host_tun_provider_factory(settings).uninstall()
            return {
                "state": sing_box_service_state(settings),
                "unavailable_page_certificate": certificate,
            }

        return {
            "operation": self._submit_operation(
                "uninstall_routing_service", work
            ).to_dict()
        }

    def _untrust_unavailable_page_before_uninstall(self, settings) -> str:
        """Remove the page authority's trust while the service can still name it.

        Uninstalling deletes the authority's key; a root left trusted after that
        is an orphan the operator would have to find in Keychain Access. A
        declined or failed removal does not block the uninstall.
        """
        trust = self.unavailable_trust
        if trust is None or not trust.supported:
            return "unsupported"
        try:
            trust.remove(settings)
        except (TunnelBoardError, OSError, subprocess.SubprocessError, ValueError):
            return "left_trusted"
        finally:
            if self.unavailable_page is not None:
                self.unavailable_page.reset()
        return "removed"

    def prepare_uninstall(self):
        """Remove machine/runtime resources while preserving user-owned AppData."""
        def work(update):
            update("disabling_autostart", "operation.uninstall.disabling_autostart")
            current = self.preferences.read()
            self.preferences.update(
                show_in_tray=current.show_in_tray,
                start_at_login=False,
                locale=current.locale,
            )
            update("removing_runtime", "operation.uninstall.removing_runtime")
            from .uninstall_cleanup import cleanup_managed_runtime

            cleanup = cleanup_managed_runtime(
                self.paths,
                config_path=self.config_path,
                runtime_resolver=self.runtime_resolver,
            )
            settings = load_settings(self.config_path)
            from .routing_service import installation_marker_path

            service_removed = installation_marker_path(settings).is_file()
            if service_removed:
                update("removing_service", "operation.uninstall.removing_service")
                if self.unavailable_trust is not None:
                    try:
                        # The trust lives in the user's keychain, which the
                        # service uninstaller cannot reach.
                        self.unavailable_trust.remove(settings)
                    except (
                        TunnelBoardError,
                        OSError,
                        subprocess.SubprocessError,
                        ValueError,
                    ):
                        # A keychain prompt left open past its timeout, or a
                        # malformed certificate, must not abort the uninstall.
                        pass
                self.host_tun_provider_factory(settings).uninstall()
            return {
                **cleanup.to_dict(),
                "routing_service_removed": service_removed,
                "user_data_preserved": True,
            }

        return {
            "operation": self._submit_operation("prepare_uninstall", work).to_dict()
        }

    def route_change_review(self):
        return self.route_review.review()

    def routing_history_page(self, *, limit: int = 20, offset: int = 0):
        return self.route_review.history_page(limit=limit, offset=offset)

    def routing_revision_diff(self, revision_id: str):
        return self.route_review.revision_diff(revision_id)

    def restore_routing_revision_preview(self, revision_id: str):
        return self.route_review.restore_preview(revision_id)

    def restore_routing_revision(
        self, revision_id: str, expected_current_revision_id: str
    ):
        return self.route_review.restore(revision_id, expected_current_revision_id)

    def apply_routes(
        self,
        *,
        force: bool = False,
        expected_revision_id: str | None = None,
        acknowledged_connections: tuple[str, ...] | None = None,
    ):
        settings = load_settings(self.config_path)
        if settings.clients:
            self.require_container_runtime(settings)

        if expected_revision_id is None or acknowledged_connections is None:
            # Compatibility for direct application callers. Both public transports
            # always send the review precondition explicitly.
            saved = self.repository.initialize_history()
            if saved is None:
                raise TunnelBoardError("routing history is unavailable")
            expected_revision_id = saved.id

        reviewed_revision = expected_revision_id
        reviewed_interruptions = acknowledged_connections

        def work(update):
            # The configuration lock covers only the checks and the installation;
            # holding it through connection restarts and verification blocked the
            # dashboard snapshot and every edit for minutes.
            result = self.route_activation.apply(
                self.config_path,
                update,
                precondition=lambda active: self.route_review.validate_apply(
                    reviewed_revision,
                    reviewed_interruptions,
                    active_connections=active,
                ),
                activation_recorder=lambda state, outcome: self.routing_history.mark_activation(
                    reviewed_revision, state, outcome
                ),
                configuration_lock=self.repository.locked,
            )
            result["routing_revision_id"] = reviewed_revision
            return result

        # Every apply regenerates, installs and verifies in full, so a forced
        # reapply does the same work; `force` only names the operation the
        # interface shows ("reapply all" rather than "apply changes").
        kind = "reapply_all_routes" if force else "apply_routes"
        return {
            "operation": self._submit_claimed_operation(
                "routing",
                True,
                kind,
                work,
                tray_activity=True,
            ).to_dict()
        }

    def operation(self, operation_id: str):
        return self.executor.store.get(operation_id).to_dict()
