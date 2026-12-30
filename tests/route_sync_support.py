# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared fixtures for route synchronization tests."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from tunnelboard.route_sync import (
    RouteSyncStore,
    collapse_contained,
    offer_fingerprint,
)
from tunnelboard.route_sync_service import RouteSyncService
from tunnelboard.routing_history import RoutingHistoryStore
from tunnelboard.storage import ConfigRepository


def configuration(clients):
    return {
        "sing_box": {
            "tun_address": "172.19.0.1/30",
            "tun_mtu": 1500,
            "public_dns": "https://1.1.1.1/dns-query",
            "clash_api": "127.0.0.1:9090",
            "block_quic": True,
        },
        "container_runtime": "auto",
        "clients": clients,
    }


def client(name, index, routes=()):
    return {
        "name": name,
        "index": index,
        "driver": "openvpn",
        "config": f"{name}.ovpn",
        "routes": [dict(route) for route in routes],
        "internal_dns": None,
        "test_hosts": [],
        "databases": [],
    }


def routes_document(
    networks,
    *,
    state="ready",
    full_tunnel=False,
    pool=(),
    infrastructure=(),
    truncated=False,
    domains=(),
):
    if state != "ready":
        # Only a ready document carries values, as the contract requires.
        networks, pool, infrastructure, full_tunnel, truncated = (), (), (), False, False
        domains = ()
    parsed = [ipaddress.ip_network(item) for item in networks]
    pool_parsed = [ipaddress.ip_network(item) for item in pool]
    top, covered = collapse_contained(parsed)
    return {
        "contract_version": "1",
        "state": state,
        "sha256": offer_fingerprint(parsed, pool_parsed, full_tunnel, domains) if state == "ready" else None,
        "full_tunnel": full_tunnel,
        "truncated": truncated,
        "count": len(top),
        "networks": [str(item) for item in top],
        "covered": [str(item) for item in covered],
        "pool": [str(item) for item in pool_parsed],
        "infrastructure": list(infrastructure),
        **({"domains": sorted(domains)} if domains else {}),
    }


def summary_of(document):
    return {
        "state": document["state"],
        "count": document["count"],
        "full_tunnel": document["full_tunnel"],
        "truncated": document["truncated"],
        "sha256": document["sha256"],
    }


class FakeClock:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Offers:
    """A fake `routes --json` answer per connection, counting every fetch."""

    def __init__(self):
        self.documents = {}
        self.fetches = []

    def set(self, name, document):
        self.documents[name] = document

    def __call__(self, name):
        self.fetches.append(name)
        return json.loads(json.dumps(self.documents[name]))


def make_service(root, clients, *, clock=None, offers=None, host_networks=()):
    path = Path(root) / "clients.json"
    path.write_text(json.dumps(configuration(clients)), encoding="utf-8")
    database = Path(root) / "data/tunnelboard.sqlite3"
    history = RoutingHistoryStore(database)
    repository = ConfigRepository(path, history)
    repository.initialize_history()
    offers = offers or Offers()
    service = RouteSyncService(
        repository,
        RouteSyncStore(database),
        fetch_routes=offers,
        host_networks=lambda: [ipaddress.ip_network(item) for item in host_networks],
        clock=clock or FakeClock(),
    )
    return path, history, repository, service, offers


def stored_routes(path, name):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    return next(item for item in document["clients"] if item["name"] == name)["routes"]
