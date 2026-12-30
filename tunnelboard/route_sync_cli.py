# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""`tunnelboard.py routes`: list routes and review the networks a VPN offers.

Standard library only, like the rest of the CLI. Every change goes through the
same revision-aware service the application uses, and nothing here activates
routing.
"""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from .core import Settings, parse_clients, selected_clients
from .errors import TunnelBoardError
from .localization import Message, localize, message, system_locale


def _text(code: str, **arguments) -> str:
    return localize(message(code, **arguments), system_locale())


def _service(settings: Settings):
    from .app_paths import DEFAULT_PATHS, ApplicationPaths, RuntimeEnvironment
    from .route_sync import RouteSyncStore
    from .route_sync_service import RouteSyncService
    from .routing_history import RoutingHistoryStore
    from .storage import ConfigRepository
    from .tunnel import TunnelAdapter

    source = Path(settings.source).resolve()
    paths = ApplicationPaths(
        RuntimeEnvironment.CHECKOUT, DEFAULT_PATHS.resources_root, source.parent
    )
    repository = ConfigRepository(source, RoutingHistoryStore(paths.database))
    adapter = TunnelAdapter()

    def fetch(name: str):
        client = selected_clients(settings, [name])[0]
        return adapter.routes(settings, client)

    service = RouteSyncService(repository, RouteSyncStore(paths.database), fetch_routes=fetch)
    return service, adapter


def command_routes_list(settings: Settings, name: str) -> None:
    client = selected_clients(settings, [name])[0]
    for route in client.routes:
        mark = f"  [{_text('cli.routes_vpn_mark')}]" if route.origin == "vpn" else ""
        alias = f"  {route.alias}" if route.alias else ""
        print(f"{route.type}  {route.value}{alias}{mark}")


def command_routes_offered(settings: Settings, name: str, check: bool) -> None:
    service, adapter = _service(settings)
    client = selected_clients(settings, [name])[0]
    if check:
        status = adapter.status(settings, client)
        if status.observation is None:
            # Like the application: a stopped or unverified container is not
            # checked, and says nothing about its image.
            raise TunnelBoardError(
                "the connection is not running or could not be verified",
                operator_message=Message("error.route_sync_not_running", {}),
            )
        summary = getattr(status.observation, "offered_routes", None)
        service.check(name, summary.to_dict() if summary is not None else None)
    review = service.review(name)
    summary = review["summary"]
    print(_text("cli.routes_offered_status", status=summary["status"], count=summary["offer_count"]))
    print(
        _text(
            "cli.routes_offered_limits",
            seconds=summary["connected_to_ready_seconds"] if summary["connected_to_ready_seconds"] is not None else "-",
            largest=summary["largest_offer"],
        )
    )
    for row in review["rows"]:
        print(f"{row['type']}  {row['network']}")


def command_routes_sync(
    settings: Settings, name: str, add: Sequence[str] | None, remove: Sequence[str] | None
) -> None:
    service, _adapter = _service(settings)
    review = service.review(name)
    if not review["available"]:
        print(_text("cli.routes_offer_unavailable", name=name))
        return
    rows = review["rows"]
    if add is None and remove is None:
        add = [row["network"] for row in rows if row["type"] == "new" and row["selected"]]
        remove = [row["network"] for row in rows if row["type"] == "withdrawn"]
    result = service.save(
        name,
        expected_fingerprint=str(review["expected_fingerprint"]),
        expected_revision=str(review["expected_revision"]),
        add=add or (),
        remove=remove or (),
    )
    print(
        _text(
            "cli.routes_sync_saved",
            added=result["added"],
            removed=result["removed"],
            manual=int(review.get("manual_count", 0)),
        )
    )


def command_routes_origin(settings: Settings, name: str | None, value: str | None, origin: str, all_routes: bool) -> None:
    service, _adapter = _service(settings)
    revision = service.repository.initialize_history()
    expected = revision.id if revision is not None else ""
    if all_routes:
        if name or value:
            # --all is global, like "Make all routes manual": naming a connection
            # would suggest it affects only that one.
            raise SystemExit(_text("cli.routes_keep_all_is_global"))
        result = service.clear_all(expected_revision=expected)
        print(_text("cli.routes_origins_cleared", count=int(result["cleared"])))
        return
    if not name or not value:
        raise SystemExit(_text("cli.routes_origin_usage"))
    service.origin_set(name, value, origin, expected_revision=expected)
    print(_text("cli.routes_origin_changed", name=name))


def add_parsers(subparsers, cli_text) -> None:
    routes_parser = subparsers.add_parser("routes", help=cli_text("cli.routes_help"))
    commands = routes_parser.add_subparsers(dest="routes_command", required=True)
    list_parser = commands.add_parser("list", help=cli_text("cli.routes_list_help"))
    list_parser.add_argument("client")
    offered = commands.add_parser("offered", help=cli_text("cli.routes_offered_help"))
    offered.add_argument("client")
    offered.add_argument("--check", action="store_true")
    sync = commands.add_parser("sync", help=cli_text("cli.routes_sync_help"))
    sync.add_argument("client")
    sync.add_argument("--add", action="append", metavar="ROUTE")
    sync.add_argument("--remove", action="append", metavar="ROUTE")
    keep = commands.add_parser("keep", help=cli_text("cli.routes_keep_help"))
    keep.add_argument("client", nargs="?")
    keep.add_argument("cidr", nargs="?", metavar="ROUTE")
    keep.add_argument("--all", action="store_true", dest="all_routes")
    manage = commands.add_parser("manage", help=cli_text("cli.routes_manage_help"))
    manage.add_argument("client")
    manage.add_argument("cidr", metavar="ROUTE")


def run(settings: Settings, options) -> None:
    command = options.routes_command
    if command == "list":
        command_routes_list(settings, options.client)
    elif command == "offered":
        command_routes_offered(settings, options.client, options.check)
    elif command == "sync":
        command_routes_sync(settings, options.client, options.add, options.remove)
    elif command == "keep":
        command_routes_origin(settings, options.client, options.cidr, "manual", options.all_routes)
    else:
        command_routes_origin(settings, options.client, options.cidr, "vpn", False)
