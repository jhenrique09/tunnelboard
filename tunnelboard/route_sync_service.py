# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Review, save, detection, and automatic synchronization of VPN-offered routes.

Every route change goes through the revision-aware configuration repository, so
routing history and restore cover it. Nothing here activates routing.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Sequence

from .core import ROUTE_ORIGIN_VPN, Client, parse_clients
from .errors import TunnelBoardError, operator_message_of
from .localization import Message
from .route_sync import (
    ACTION_ORIGIN_KEPT,
    ACTION_ORIGIN_MANAGED,
    ACTION_ORIGINS_CLEARED,
    ACTION_SYNCHRONIZED,
    ACTION_SYNCHRONIZED_AUTOMATICALLY,
    EVENT_AUTO_SYNCHRONIZED,
    EVENT_CHANGES_DETECTED,
    EVENT_ORIGIN_CHANGED,
    EVENT_REVIEWED,
    EVENT_UNAVAILABLE_IMAGE,
    MAX_TARGET_LENGTH,
    ROW_COVERED_BY_MANUAL,
    ROW_NEW,
    ROW_NEW_CONFLICT,
    ROW_WITHDRAWN,
    STATUS_UNAVAILABLE,
    SYNC_MODES,
    Classification,
    Network,
    OfferSnapshot,
    RouteSyncRejectedError,
    RouteSyncStaleError,
    RouteSyncStore,
    SyncRecord,
    Target,
    _routes_of,
    aggregate_status,
    apply_sync_to_routes,
    classify,
    clear_origins,
    parse_target,
    set_route_origin,
    validate_observation_summary,
    validate_routes_document,
)
from .storage import ConfigRepository


NOTIFICATION_MIN_INTERVAL_SECONDS = 3600
"""At most one route-update notification per connection per hour."""

AUTOMATIC_REMOVAL_DELAY_SECONDS = 300
"""How long a ready fingerprint must last before automatic removal of withdrawn routes."""

FIRST_SYNC_WAIT_SECONDS = 30
"""How long the wizard waits for a settling offer before offering "Check later"."""

FETCH_RETRY_INITIAL_SECONDS = 15
FETCH_RETRY_MAX_SECONDS = 300
"""Backoff before fetching the list of a fingerprint whose last fetch failed."""

HOST_NETWORKS_CACHE_SECONDS = 10
"""How long the host's own networks are reused; reading them runs `ifconfig`."""


@dataclass(frozen=True)
class RouteSyncNotification:
    """A desktop notification decision. Counts only, never network values."""

    connection: str
    kind: str  # info, warning, first_sync, automatic
    new: int = 0
    withdrawn: int = 0
    added: int = 0
    removed: int = 0


def _iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")


def _invalid(detail: str) -> TunnelBoardError:
    """A malformed request value, localized like the transports' own validation."""
    return TunnelBoardError(detail, operator_message=Message("error.validation", {}))


def _network(value: object, label: str) -> Target:
    if not isinstance(value, str) or not value or len(value) > MAX_TARGET_LENGTH:
        raise _invalid(f"{label} must be a network or a wildcard domain")
    try:
        return parse_target(value)
    except ValueError as error:
        # The parser's message repeats the value, and this can reach the desktop log.
        raise _invalid(f"{label} must be a network or a wildcard domain") from error


def _networks(values: Iterable[object], label: str) -> tuple[Target, ...]:
    items = tuple(values)
    if len(items) > 1024:
        raise _invalid(f"{label} has too many networks")
    parsed = tuple(_network(item, label) for item in items)
    if len(set(parsed)) != len(parsed):
        raise _invalid(f"{label} contains duplicates")
    return parsed


class RouteSyncService:
    def __init__(
        self,
        repository: ConfigRepository,
        store: RouteSyncStore,
        *,
        fetch_routes: Callable[[str], object] | None = None,
        host_networks: Callable[[], Iterable[Network]] = lambda: (),
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.repository = repository
        self.store = store
        self.fetch_routes = fetch_routes
        self.host_networks = host_networks
        self.clock = clock
        self._live: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        # Per connection: the fingerprint whose fetch failed, when to retry it, and
        # the current delay. Kept in memory: a restart may retry at once.
        self._fetch_failures: dict[str, tuple[str, float, float]] = {}
        self._host_cache: tuple[float, tuple[Network, ...]] | None = None

    # ------------------------------------------------------------ helpers

    def _clients(self, document: dict[str, object] | None = None) -> tuple[Client, ...]:
        document = document if document is not None else self.repository.read()
        return parse_clients(document.get("clients", []))

    def _client(self, name: str, clients: Sequence[Client]) -> Client:
        selected = next((client for client in clients if client.name == name), None)
        if selected is None:
            raise TunnelBoardError(f"unknown client: {name}")
        return selected

    def _host(self) -> tuple[Network, ...]:
        now = time.monotonic()
        cached = self._host_cache
        if cached is not None and 0 <= now - cached[0] < HOST_NETWORKS_CACHE_SECONDS:
            return cached[1]
        try:
            networks = tuple(self.host_networks())
        except Exception:
            networks = ()
        self._host_cache = (now, networks)
        return networks

    def _classify(
        self,
        record: SyncRecord,
        offer: OfferSnapshot,
        client: Client,
        clients: Sequence[Client],
        host: Sequence[Network] | None = None,
    ) -> Classification:
        return classify(
            offer,
            client,
            clients,
            ignored=record.ignored_networks(),
            declined=record.declined_networks(offer.sha256),
            host_networks=self._host() if host is None else host,
        )

    def _current_revision_id(self) -> str | None:
        revision = self.repository.initialize_history()
        return revision.id if revision is not None else None

    @staticmethod
    def _has_network_routes(client: Client) -> bool:
        return any(route.type in {"network", "ip"} for route in client.routes)

    # ------------------------------------------------------------ read models

    def summary(self, name: str, client: Client | None = None, clients=None) -> dict[str, object]:
        """The aggregate status and counts for status revisions; no network values."""
        clients = clients if clients is not None else self._clients()
        client = client or self._client(name, clients)
        record = self.store.get(name)
        live = self._live.get(name, {})
        offer = record.offer_snapshot()
        classification = (
            self._classify(record, offer, client, clients) if offer is not None else None
        )
        state = live.get("state")
        status = aggregate_status(
            offer,
            classification,
            has_baseline=record.baseline_sha256 is not None,
            has_network_routes=self._has_network_routes(client),
            current_state=state,
        )
        counts = classification.counts() if classification else {}
        return {
            "status": status,
            "severity": classification.severity if classification else "info",
            "mode": record.mode,
            "live": bool(live.get("sha256")) and live.get("sha256") == (offer.sha256 if offer else None),
            "image_supported": not record.unavailable_image,
            "checked_at": record.offer_observed_at,
            "reviewed_at": record.reviewed_at,
            "changing": record.changing,
            "full_tunnel": bool(offer and offer.full_tunnel),
            "empty_offer": bool(classification and classification.empty_offer),
            "truncated": bool(offer and offer.truncated),
            "offer_count": offer.count if offer else 0,
            "domain_count": len(offer.domains) if offer else 0,
            "new_count": len(classification.actionable_new) if classification else 0,
            "withdrawn_count": counts.get(ROW_WITHDRAWN, 0),
            "counts": counts,
            "connected_to_ready_seconds": record.connected_to_ready_seconds,
            "largest_offer": record.largest_offer,
        }

    def review(self, name: str) -> dict[str, object]:
        with self.repository.locked():
            document = self.repository.read()
            clients = self._clients(document)
            client = self._client(name, clients)
            revision_id = self._current_revision_id()
        record = self.store.get(name)
        offer = record.offer_snapshot()
        summary = self.summary(name, client, clients)
        if offer is None:
            return {
                "connection": name,
                "available": False,
                "summary": summary,
                "rows": [],
                "manual_routes": self._manual_routes(client),
                "expected_fingerprint": None,
                "expected_revision": revision_id,
                "offer": None,
                "ignored": list(record.ignored),
                "events": self.store.events(name, limit=10),
            }
        classification = self._classify(record, offer, client, clients)
        new_selected = sum(
            row.selected for row in classification.rows if row.type == ROW_NEW
        )
        withdrawn = len(classification.of(ROW_WITHDRAWN))
        return {
            "connection": name,
            "available": True,
            "summary": summary,
            "rows": [row.to_dict() for row in classification.rows],
            "manual_routes": self._manual_routes(client),
            "manual_count": classification.manual_count,
            "vpn_count": classification.vpn_count,
            "proposed": {"add": new_selected, "remove": withdrawn},
            "expected_fingerprint": offer.sha256,
            "expected_revision": revision_id,
            "offer": {
                "observed_at": record.offer_observed_at,
                "live": summary["live"],
                "full_tunnel": offer.full_tunnel,
                "truncated": offer.truncated,
                "count": offer.count,
                "covered": [str(item) for item in offer.covered],
                "pool_count": len(offer.pool),
                "infrastructure_count": len(offer.infrastructure),
            },
            "ignored": list(record.ignored),
            "events": self.store.events(name, limit=10),
        }

    @staticmethod
    def _manual_routes(client: Client) -> list[dict[str, object]]:
        # The same rendering as every route list (an IP route as its /32 or /128),
        # so the review can match these routes to its rows.
        from .routes import client_routes

        return [
            route.to_dict()
            for route in client_routes(client)
            if route.origin != ROUTE_ORIGIN_VPN
        ]

    # ------------------------------------------------------------ saves

    def save(
        self,
        name: str,
        *,
        expected_fingerprint: str,
        expected_revision: str,
        add: Iterable[object] = (),
        remove: Iterable[object] = (),
        ignore: Iterable[object] = (),
        automatic: bool = False,
    ) -> dict[str, object]:
        """Resynchronize VPN routes; manual routes are unchanged, enforced here."""
        add_networks = _networks(add, "add")
        remove_networks = _networks(remove, "remove")
        ignore_networks = _networks(ignore, "ignore")
        with self.repository.locked():
            if self._current_revision_id() != expected_revision:
                raise RouteSyncStaleError()
            record = self.store.get(name)
            offer = record.offer_snapshot()
            if offer is None or offer.state != "ready" or offer.sha256 != expected_fingerprint:
                raise RouteSyncStaleError()
            document = self.repository.read()
            clients = self._clients(document)
            client = self._client(name, clients)
            classification = self._classify(record, offer, client, clients)
            new_rows = {row.network: row for row in classification.of(ROW_NEW)}
            withdrawn_rows = {row.network for row in classification.of(ROW_WITHDRAWN)}
            ignorable = {
                row.network
                for row in classification.rows
                if row.type in {ROW_NEW, ROW_NEW_CONFLICT, ROW_COVERED_BY_MANUAL}
            }
            for network in add_networks:
                if str(network) not in new_rows:
                    raise RouteSyncRejectedError(
                        "only new networks offered by the VPN can be added"
                    )
            for network in remove_networks:
                if str(network) not in withdrawn_rows:
                    raise RouteSyncRejectedError(
                        "only routes from the VPN it no longer offers can be removed"
                    )
            for network in ignore_networks:
                if str(network) not in ignorable or network in add_networks:
                    raise RouteSyncRejectedError(
                        "only networks offered by the VPN can be ignored"
                    )
            changed = bool(add_networks or remove_networks)
            if changed:
                routes = _routes_of(document, name)
                routes[:] = apply_sync_to_routes(
                    routes, add=add_networks, remove=remove_networks
                )
                parse_clients(document.get("clients", []))
                self.repository.replace(
                    document,
                    action=ACTION_SYNCHRONIZED_AUTOMATICALLY if automatic else ACTION_SYNCHRONIZED,
                )
            added = {str(item) for item in add_networks}
            ignored = {str(item) for item in ignore_networks}
            declined = [
                row.network
                for row in classification.rows
                if row.type in {ROW_NEW, ROW_NEW_CONFLICT}
                and row.network not in added
                and row.network not in ignored
            ]

            def advance(stored: SyncRecord) -> None:
                stored.baseline_sha256 = offer.sha256
                stored.baseline_networks = [str(item) for item in offer.targets]
                stored.reviewed_at = _iso(self.clock())
                stored.declined_sha256 = offer.sha256
                stored.declined = declined
                stored.ignored = sorted(set(stored.ignored) | ignored)
                stored.remember_notified(offer.sha256)
                stored.changing = False
                # Reviewed fingerprints no longer count as alternation, so a genuine
                # change after this review is notified at once.
                stored.recent_fingerprints = []
                if automatic:
                    stored.auto_synchronized_sha256 = offer.sha256

            self.store.update(name, advance)
        counts = {
            "added": len(add_networks),
            "removed": len(remove_networks),
            "ignored": len(ignore_networks),
            "declined": len(declined),
        }
        self.store.record_event(
            name,
            EVENT_AUTO_SYNCHRONIZED if automatic else EVENT_REVIEWED,
            "info",
            counts,
        )
        return {
            **counts,
            "activation_needed": changed,
            "review": self.review(name),
        }

    def mark_reviewed(self, name: str, *, expected_fingerprint: str) -> dict[str, object]:
        with self.repository.locked():
            record = self.store.get(name)
            offer = record.offer_snapshot()
            if offer is None or offer.sha256 != expected_fingerprint:
                raise RouteSyncStaleError()
            clients = self._clients()
            client = self._client(name, clients)
            classification = self._classify(record, offer, client, clients)
            if classification.of(ROW_WITHDRAWN):
                raise RouteSyncRejectedError(
                    "resolve the routes the VPN no longer offers before marking as reviewed"
                )
            declined = [row.network for row in classification.actionable_new]

            def advance(stored: SyncRecord) -> None:
                stored.baseline_sha256 = offer.sha256
                stored.baseline_networks = [str(item) for item in offer.targets]
                stored.reviewed_at = _iso(self.clock())
                stored.declined_sha256 = offer.sha256
                stored.declined = sorted(
                    set(declined) | set(stored.declined_networks_text(offer.sha256))
                )
                stored.remember_notified(offer.sha256)
                stored.changing = False
                stored.recent_fingerprints = []

            self.store.update(name, advance)
        self.store.record_event(name, EVENT_REVIEWED, "info", {"declined": len(declined)})
        return self.review(name)

    def origin_set(
        self, name: str, value: str, origin: str, *, expected_revision: str
    ) -> dict[str, object]:
        """"Keep this route" (origin manual) or "Let the VPN manage it" (origin vpn)."""
        if origin not in {"manual", ROUTE_ORIGIN_VPN}:
            raise _invalid("origin must be manual or vpn")
        network = _network(value, "route")
        with self.repository.locked():
            if self._current_revision_id() != expected_revision:
                raise RouteSyncStaleError()
            document = self.repository.read()
            clients = self._clients(document)
            client = self._client(name, clients)
            if origin == ROUTE_ORIGIN_VPN:
                record = self.store.get(name)
                offer = record.offer_snapshot()
                if offer is None or network not in offer.targets:
                    raise RouteSyncRejectedError(
                        "the VPN does not offer exactly this route"
                    )
                exact = next(
                    (
                        route
                        for route in client.routes
                        if route.type in {"network", "domain"}
                        and route.value == str(network)
                    ),
                    None,
                )
                if exact is None:
                    raise RouteSyncRejectedError(
                        "only a route of this connection can be managed by the VPN"
                    )
            routes = _routes_of(document, name)
            routes[:] = set_route_origin(
                routes, network, ROUTE_ORIGIN_VPN if origin == ROUTE_ORIGIN_VPN else None
            )
            parse_clients(document.get("clients", []))
            self.repository.replace(
                document,
                action=ACTION_ORIGIN_MANAGED if origin == ROUTE_ORIGIN_VPN else ACTION_ORIGIN_KEPT,
            )
        self.store.record_event(name, EVENT_ORIGIN_CHANGED, "info", {"routes": 1})
        return self.review(name)

    def clear_all(self, *, expected_revision: str | None = None) -> dict[str, object]:
        """Make every route manual in one revision; needs no activation."""
        with self.repository.locked():
            if expected_revision is not None and self._current_revision_id() != expected_revision:
                raise RouteSyncStaleError()
            document = self.repository.read()
            before = {
                client.name: sum(route.origin == ROUTE_ORIGIN_VPN for route in client.routes)
                for client in self._clients(document)
            }
            changed = clear_origins(document)
            if changed:
                parse_clients(document.get("clients", []))
                self.repository.replace(document, action=ACTION_ORIGINS_CLEARED)
        for name, count in before.items():
            if count:
                self.store.record_event(name, EVENT_ORIGIN_CHANGED, "info", {"routes": count})
        return {"cleared": changed}

    def ignore_network(self, name: str, value: str) -> None:
        network = str(_network(value, "route"))
        self.store.update(
            name, lambda record: setattr(record, "ignored", sorted(set(record.ignored) | {network}))
        )

    def restore_ignored(self, name: str, values: Iterable[object] | None = None) -> dict[str, object]:
        restored = None if values is None else {str(item) for item in _networks(values, "networks")}

        def change(record: SyncRecord) -> None:
            record.ignored = [] if restored is None else [
                item for item in record.ignored if item not in restored
            ]

        self.store.update(name, change)
        return self.review(name)

    def set_mode(self, name: str, mode: str) -> dict[str, object]:
        if mode not in SYNC_MODES:
            raise _invalid("route update mode must be off, notify, or sync_automatically")
        self._client(name, self._clients())
        self.store.update(name, lambda record: setattr(record, "mode", mode))
        return self.summary(name)

    def forget(self, name: str) -> None:
        self.store.delete(name)
        self._live.pop(name, None)
        self._fetch_failures.pop(name, None)

    # ------------------------------------------------------------ observation

    def fetch_offer(self, name: str) -> OfferSnapshot:
        if self.fetch_routes is None:
            raise TunnelBoardError("offered routes cannot be read in this context")
        return validate_routes_document(self.fetch_routes(name))

    def store_offer(self, name: str, offer: OfferSnapshot, now: float) -> None:
        def change(record: SyncRecord) -> None:
            previous = (record.offer or {}).get("sha256")
            record.offer = offer.to_storage()
            record.offer_observed_at = _iso(now)
            if previous != offer.sha256 or record.offer_ready_since is None:
                record.offer_ready_since = now
            if previous != offer.sha256:
                recent = [
                    entry
                    for entry in record.recent_fingerprints
                    if now - float(entry[1]) < NOTIFICATION_MIN_INTERVAL_SECONDS
                ]
                recent.append([offer.sha256, now])
                record.recent_fingerprints = recent[-16:]
            record.largest_offer = max(record.largest_offer, offer.count)
            if record.connected_at is not None and not record.ready_measured:
                record.connected_to_ready_seconds = round(max(0.0, now - record.connected_at), 1)
                record.ready_measured = True

        self.store.update(name, change)

    def check(self, name: str, summary: object) -> None:
        """The explicit "Check now" for a running, verified container."""
        if summary is None:
            # Nothing was observed, so nothing is concluded about the image. The
            # background observation flags an image without support on its own.
            self._live[name] = {"state": STATUS_UNAVAILABLE}
            return
        validated = validate_observation_summary(summary)
        if validated is None:
            self._live[name] = {"state": STATUS_UNAVAILABLE}
            self.store.update(name, lambda stored: setattr(stored, "unavailable_image", True))
            return
        self._live[name] = {"state": validated["state"], "sha256": validated["sha256"]}
        if validated["state"] != "ready":
            return
        try:
            offer = self.fetch_offer(name)
        except TunnelBoardError as error:
            if operator_message_of(error) is not None:
                raise
            # A timeout or an invalid document: say so in the operator's language.
            raise TunnelBoardError(
                "the VPN networks could not be read from this connection",
                operator_message=Message("error.route_sync_fetch_failed", {}),
            ) from error
        if offer.state == "ready" and offer.sha256 == validated["sha256"]:
            self._fetch_failures.pop(name, None)
            self.store_offer(name, offer, self.clock())

    def observe(
        self,
        client: Client,
        clients: Sequence[Client],
        *,
        connection_status: str,
        driver_answered: bool,
        summary: object,
        expected_reconnection: bool = False,
    ) -> RouteSyncNotification | None:
        """Process one background observation and decide whether to notify.

        Adds no polling: the only extra `exec` is one `routes` call per new ready
        fingerprint.
        """
        name = client.name
        now = self.clock()
        with self._lock:
            record = self.store.get(name)
            if connection_status != "connected":
                self._live[name] = {}
                if (
                    record.connected_at is not None
                    or record.ready_measured
                    or record.offer_ready_since is not None
                ):
                    def reset(stored: SyncRecord) -> None:
                        stored.connected_at = None
                        stored.ready_measured = False
                        # The automatic-removal hold is continuous readiness.
                        stored.offer_ready_since = None
                    self.store.update(name, reset)
                return None
            if record.connected_at is None:
                self.store.update(name, lambda stored: setattr(stored, "connected_at", now))
                record = self.store.get(name)
            if not driver_answered:
                return None
            validated = validate_observation_summary(summary)
            if summary is None or validated is None:
                self._live[name] = {"state": STATUS_UNAVAILABLE}
                if not record.unavailable_image:
                    self.store.update(
                        name, lambda stored: setattr(stored, "unavailable_image", True)
                    )
                    self.store.record_event(name, EVENT_UNAVAILABLE_IMAGE, "info", {})
                return None
            if record.unavailable_image:
                self.store.update(name, lambda stored: setattr(stored, "unavailable_image", False))
            self._live[name] = {"state": validated["state"], "sha256": validated["sha256"]}
            if validated["state"] != "ready" or validated["sha256"] is None:
                if record.offer_ready_since is not None:
                    self.store.update(
                        name, lambda stored: setattr(stored, "offer_ready_since", None)
                    )
                return None
            stored_offer = record.offer_snapshot()
            new_fingerprint = stored_offer is None or stored_offer.sha256 != validated["sha256"]
            if new_fingerprint:
                if not self._may_fetch(name, validated["sha256"], now):
                    return None
                try:
                    offer = self.fetch_offer(name)
                except TunnelBoardError:
                    self._fetch_failed(name, validated["sha256"], now)
                    return None
                if offer.state != "ready" or offer.sha256 != validated["sha256"]:
                    self._fetch_failed(name, validated["sha256"], now)
                    return None
                self._fetch_failures.pop(name, None)
                self.store_offer(name, offer, now)
            elif record.offer_ready_since is None:
                self.store.update(name, lambda stored: setattr(stored, "offer_ready_since", now))
            record = self.store.get(name)
            offer = record.offer_snapshot()
            if offer is None:
                return None
            classification = self._classify(record, offer, client, clients)
            if new_fingerprint and (classification.actionable_new or classification.of(ROW_WITHDRAWN)):
                self.store.record_event(
                    name,
                    EVENT_CHANGES_DETECTED,
                    classification.severity,
                    {
                        "new": len(classification.actionable_new),
                        "withdrawn": len(classification.of(ROW_WITHDRAWN)),
                    },
                )
            if record.mode == "sync_automatically" and not expected_reconnection:
                automatic = self._synchronize_automatically(record, offer, classification, now)
                if automatic is not None:
                    return automatic
                if classification.of(ROW_WITHDRAWN) and not offer.full_tunnel:
                    # The removal is waiting for its hold; the automatic save sends
                    # the one notification, so no separate warning goes first.
                    return None
            return self._decide(record, offer, classification, client, now, expected_reconnection)

    def _may_fetch(self, name: str, sha256: str, now: float) -> bool:
        failure = self._fetch_failures.get(name)
        return failure is None or failure[0] != sha256 or now >= failure[1]

    def _fetch_failed(self, name: str, sha256: str, now: float) -> None:
        previous = self._fetch_failures.get(name)
        delay = FETCH_RETRY_INITIAL_SECONDS
        if previous is not None and previous[0] == sha256:
            delay = min(previous[2] * 2, FETCH_RETRY_MAX_SECONDS)
        self._fetch_failures[name] = (sha256, now + delay, delay)

    def _decide(
        self,
        record: SyncRecord,
        offer: OfferSnapshot,
        classification: Classification,
        client: Client,
        now: float,
        expected_reconnection: bool,
    ) -> RouteSyncNotification | None:
        name = client.name
        if record.baseline_sha256 == offer.sha256:
            if record.changing:
                self.store.update(name, lambda stored: setattr(stored, "changing", False))
            return None
        if record.mode == "off" or expected_reconnection:
            return None
        new = len(classification.actionable_new)
        withdrawn = len(classification.of(ROW_WITHDRAWN))
        if not new and not withdrawn:
            return None
        if (
            self._alternating(record, now)
            and record.last_notification_at is not None
            and now - record.last_notification_at < NOTIFICATION_MIN_INTERVAL_SECONDS
        ):
            if not record.changing:
                self.store.update(name, lambda stored: setattr(stored, "changing", True))
            return None
        if record.was_notified(offer.sha256):
            return None
        first = record.baseline_sha256 is None and not self._has_network_routes(client)
        kind = "warning" if withdrawn else ("first_sync" if first else "info")

        def notified(stored: SyncRecord) -> None:
            stored.remember_notified(offer.sha256)
            stored.notified_at = now
            stored.last_notification_at = now

        self.store.update(name, notified)
        return RouteSyncNotification(name, kind, new=new, withdrawn=withdrawn)

    @staticmethod
    def _alternating(record: SyncRecord, now: float) -> bool:
        """An offer that returns to a recent fingerprint, or keeps changing, alternates."""
        recent = [
            str(entry[0])
            for entry in record.recent_fingerprints
            if now - float(entry[1]) < NOTIFICATION_MIN_INTERVAL_SECONDS
        ]
        return len(recent) != len(set(recent)) or len(set(recent)) >= 3

    def _synchronize_automatically(
        self,
        record: SyncRecord,
        offer: OfferSnapshot,
        classification: Classification,
        now: float,
    ) -> RouteSyncNotification | None:
        add = [
            row.network
            for row in classification.of(ROW_NEW)
            if row.selected and row.host_overlap is None and not row.declined
        ]
        remove: list[str] = []
        if (
            record.offer_ready_since is not None
            and now - record.offer_ready_since >= AUTOMATIC_REMOVAL_DELAY_SECONDS
        ):
            remove = [row.network for row in classification.of(ROW_WITHDRAWN)]
        if not add and not remove:
            return None
        revision = self._current_revision_id()
        try:
            result = self.save(
                record.client,
                expected_fingerprint=offer.sha256 or "",
                expected_revision=revision or "",
                add=add,
                remove=remove,
                automatic=True,
            )
        except TunnelBoardError:
            return None

        def notified(stored: SyncRecord) -> None:
            stored.notified_at = now
            stored.last_notification_at = now

        self.store.update(record.client, notified)
        return RouteSyncNotification(
            record.client,
            "automatic",
            added=int(result["added"]),
            removed=int(result["removed"]),
        )
