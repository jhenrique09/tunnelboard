# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Opt-in live validation of VPN route sync against real local connections.

Skipped unless ``TUNNELBOARD_LIVE_ROUTE_SYNC_CONNECTIONS`` names the connections
the owner authorized, comma separated. Nothing here names a connection.

The run writes the real configuration and database through the application
layer, activates routes at most twice (one apply and one restore), and restores
the recorded routing revision. It never prints a credential or a network value:
the report holds counts, durations, and pass or fail only.

It refuses to run while the desktop application owns the data directory. The
configuration lock is process-local, so two processes cannot serialize their
writes, and an installed build older than this branch rejects the ``origin``
field the run saves.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
import unittest
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path

LIVE_VARIABLE = "TUNNELBOARD_LIVE_ROUTE_SYNC_CONNECTIONS"
# Optional private directory: before each start the run writes ``ready-<n>`` and
# waits for ``go-<n>`` (n counts from 1), so an operator approving a keychain
# prompt knows which start it belongs to. Names never appear in the files.
HANDSHAKE_VARIABLE = "TUNNELBOARD_LIVE_ROUTE_SYNC_HANDSHAKE_DIR"
HANDSHAKE_TIMEOUT_SECONDS = 300.0
READY_TIMEOUT_SECONDS = 180.0
CHALLENGE_GRACE_SECONDS = 20.0
POLL_SECONDS = 2.0
MAX_ACTIVATIONS = 2
IMAGE_KINDS = ("base", "openvpn", "diagnostics")
BACKUP_IMAGE_PREFIX = "tunnelboard-live-backup"
ROOT = Path(__file__).resolve().parents[1]


def _requested_connections() -> tuple[str, ...]:
    raw = os.environ.get(LIVE_VARIABLE, "")
    return tuple(item.strip() for item in raw.split(",") if item.strip())


class InteractiveAuthentication(Exception):
    """A challenge needs the operator; the run never answers it."""


class ReadyTimeout(Exception):
    """No ready offer within the bounded time."""


def _desktop_instance_alive(runtime_root: Path) -> bool:
    from tunnelboard.single_instance import SingleInstance

    lock = SingleInstance(runtime_root)
    if not lock.lock_path.exists():
        return False
    return lock._existing_process_is_alive()  # read-only liveness check


def _manual_routes(document: dict) -> dict[str, str]:
    """Every connection's manual routes, serialized exactly as stored."""
    from tunnelboard.route_sync import is_vpn_entry

    result: dict[str, str] = {}
    for client in document.get("clients", []):
        if not isinstance(client, dict):
            continue
        routes = [
            entry for entry in client.get("routes", []) if not is_vpn_entry(entry)
        ]
        result[str(client.get("name"))] = json.dumps(routes, sort_keys=False)
    return result


def _semantic_routes(document: dict) -> dict[str, list]:
    result: dict[str, list] = {}
    for client in document.get("clients", []):
        if isinstance(client, dict):
            result[str(client.get("name"))] = sorted(
                json.dumps(entry, sort_keys=True) for entry in client.get("routes", [])
            )
    return result


def _profile_redirects_gateway(paths, client) -> bool | None:
    """Whether the profile itself asks for the default route; None if unreadable."""
    try:
        profile = (paths.data_root / client.config).resolve()
        text = profile.read_text(encoding="utf-8", errors="replace")
    except (OSError, TypeError, ValueError):
        return None
    lines = [line.strip().split() for line in text.splitlines()]
    return any(parts and parts[0] == "redirect-gateway" for parts in lines)


@unittest.skipUnless(_requested_connections(), f"{LIVE_VARIABLE} is not set")
class RouteSyncLiveTest(unittest.TestCase):
    maxDiff = 0
    longMessage = False  # Never echo route values in a failure.

    def setUp(self) -> None:
        from tunnelboard.app_paths import ApplicationPaths

        self.connections = _requested_connections()
        self.paths = ApplicationPaths.checkout_with_platform_data(checkout_root=ROOT)
        if not self.paths.config.is_file():
            self.skipTest("the platform configuration does not exist")
        if _desktop_instance_alive(self.paths.runtime):
            self.skipTest(
                "the desktop application is running; quit it before the live run"
            )
        self.activations = 0
        self.saved_vpn: dict[str, list[str]] = {}
        self.report: dict[str, object] = {"connections": {}}

    # Small helpers -------------------------------------------------------

    def _revision(self) -> str:
        saved = self.app.repository.initialize_history()
        self.assertIsNotNone(saved)
        return saved.id

    def _document(self) -> dict:
        return json.loads(self.paths.config.read_text(encoding="utf-8"))

    def _generated_digest(self) -> str:
        from tunnelboard.core import build_sing_box_config, load_settings

        config = build_sing_box_config(load_settings(self.app.config_path))
        return hashlib.sha256(
            json.dumps(config, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def _states(self) -> dict[str, bool]:
        from tunnelboard.core import load_settings

        settings = load_settings(self.app.config_path)
        return {
            client.name: bool(self.app.containers.is_running(settings, client))
            for client in settings.clients
        }

    def _wait_operation(self, submitted: dict, client: str | None, deadline: float) -> dict:
        operation = submitted.get("operation", submitted)
        identifier = str(operation["id"])
        challenge_seen: float | None = None
        while True:
            record = self.app.operation(identifier)
            if record["status"] in {"succeeded", "failed"}:
                return record
            challenge = record.get("challenge")
            if challenge and client is not None:
                challenge_seen = challenge_seen or time.monotonic()
                if time.monotonic() - challenge_seen > CHALLENGE_GRACE_SECONDS:
                    # The stored password did not satisfy it: OTP, SAML, or similar.
                    self.app.cancel_auth(client, str(challenge.get("id", "")))
                    raise InteractiveAuthentication()
            else:
                challenge_seen = None
            if time.monotonic() > deadline:
                raise ReadyTimeout()
            time.sleep(POLL_SECONDS)

    def _wait_ready_offer(self, client: str, deadline: float) -> dict:
        while True:
            self.app.poll_connections()
            summary = self.app.route_sync_status(client)
            if summary.get("status") not in {None, "unavailable", "settling"} and summary.get("live"):
                return summary
            if time.monotonic() > deadline:
                raise ReadyTimeout()
            time.sleep(POLL_SECONDS)

    def _activate(self) -> dict:
        self.assertLess(self.activations, MAX_ACTIVATIONS, "activation limit reached")
        self.activations += 1
        revision = self._revision()
        active = tuple(name for name, running in self._states().items() if running)
        submitted = self.app.apply_routes(
            expected_revision_id=revision, acknowledged_connections=active
        )
        record = self._wait_operation(
            submitted, None, time.monotonic() + READY_TIMEOUT_SECONDS
        )
        return record

    def _handshake(self) -> None:
        directory = os.environ.get(HANDSHAKE_VARIABLE)
        if not directory:
            return
        self.starts = getattr(self, "starts", 0) + 1
        root = Path(directory)
        (root / f"ready-{self.starts}").touch(mode=0o600)
        limit = time.monotonic() + HANDSHAKE_TIMEOUT_SECONDS
        while not (root / f"go-{self.starts}").exists():
            if time.monotonic() > limit:
                break
            time.sleep(0.5)

    # Images -----------------------------------------------------------------

    def _docker(self, *arguments: str) -> subprocess.CompletedProcess:
        from tunnelboard.core import load_settings, settings_runtime

        runtime = settings_runtime(load_settings(self.app.config_path))
        return subprocess.run(
            [runtime.executable, *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )

    def _image_id(self, reference: str) -> str | None:
        result = self._docker("image", "inspect", "--format", "{{.Id}}", reference)
        return result.stdout.strip() or None if result.returncode == 0 else None

    def _backup_images(self) -> dict[str, str]:
        """Keep every driver image the run may rebuild under a private local tag."""
        from tunnelboard.drivers import local_image_reference

        recorded: dict[str, str] = {}
        for kind in IMAGE_KINDS:
            reference = local_image_reference(kind)
            identifier = self._image_id(reference)
            if identifier is None:
                continue
            backup = f"{BACKUP_IMAGE_PREFIX}/{kind}:1"
            self.assertEqual(self._docker("tag", identifier, backup).returncode, 0)
            self.assertEqual(self._image_id(backup), identifier)
            recorded[reference] = identifier
        return recorded

    def _restore_images(self, recorded: dict[str, str]) -> None:
        for reference, identifier in recorded.items():
            kind = reference.split("/", 1)[1].split(":", 1)[0]
            self.assertEqual(self._docker("tag", identifier, reference).returncode, 0)
            self.assertEqual(self._image_id(reference), identifier)
            self._docker("image", "rm", f"{BACKUP_IMAGE_PREFIX}/{kind}:1")
        self.report["images_restored"] = len(recorded)

    def _container_image(self, name: str) -> str | None:
        result = self._docker(
            "container", "inspect", "--format", "{{.Image}}", f"tunnelboard-{name}"
        )
        return result.stdout.strip() or None if result.returncode == 0 else None

    # Backup -----------------------------------------------------------------

    def _backup(self) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        directory = self.paths.data / f"route-sync-live-backup-{stamp}"
        directory.mkdir(mode=0o700, parents=True)
        directory.chmod(0o700)
        config_copy = directory / "clients.json"
        shutil.copyfile(self.paths.config, config_copy)
        config_copy.chmod(0o600)
        database_copy = directory / "tunnelboard.sqlite3"
        with sqlite3.connect(self.paths.database) as source, sqlite3.connect(database_copy) as target:
            source.backup(target)
        database_copy.chmod(0o600)
        records = self.paths.data / "driver-images.json"
        if records.is_file():
            records_copy = directory / "driver-images.json"
            shutil.copyfile(records, records_copy)
            records_copy.chmod(0o600)
            self.assertEqual(records_copy.read_bytes(), records.read_bytes())
        # Verify the backup is readable before anything changes.
        self.assertTrue(
            json.loads(config_copy.read_text(encoding="utf-8")) == self._document(),
            "the configuration backup differs",
        )
        with sqlite3.connect(database_copy) as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        for path, mode in ((directory, 0o700), (config_copy, 0o600), (database_copy, 0o600)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        return directory

    # The run ------------------------------------------------------------------

    def test_live_route_sync(self) -> None:
        from tunnelboard.application import TunnelBoardApplication
        from tunnelboard.core import load_settings

        from tunnelboard.core import settings_runtime
        from tunnelboard.runtime import RuntimeUnavailableError

        # Before anything opens the real database: TunnelBoard never starts the
        # container runtime, and neither does this run.
        try:
            settings_runtime(load_settings(self.paths.config))
        except RuntimeUnavailableError:
            self.skipTest("skipped: container runtime stopped")
        self.app = TunnelBoardApplication(paths=self.paths)
        settings = load_settings(self.app.config_path)
        known = {client.name for client in settings.clients}
        missing = [name for name in self.connections if name not in known]
        self.assertEqual(missing, [], "a requested connection does not exist")

        backup = self._backup()
        original_revision = self._revision()
        original_states = self._states()
        original_document = self._document()
        provider_state = self.app.host_tun_provider_info().get("state")
        routing_active = provider_state == "ready"
        self.report["routing_provider_state_at_start"] = provider_state
        self.report["backup_verified"] = True
        self.report["routing_active_at_start"] = routing_active
        self.report["running_at_start"] = sum(original_states.values())
        original_images = self._backup_images()
        self.report["images_backed_up"] = len(original_images)
        try:
            try:
                build = subprocess.run(
                    [sys.executable, str(ROOT / "tunnelboard.py"), "drivers", "build", "openvpn"],
                    cwd=ROOT,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                self.assertEqual(build.returncode, 0, "the openvpn driver image did not build")
                self.new_openvpn_image = self._image_id("tunnelboard/openvpn:1")
                saved_networks: dict[str, list[str]] = {}
                for name in self.connections:
                    saved_networks[name] = self._exercise_connection(name, settings)
                self._activation_round(saved_networks, routing_active)
            finally:
                self._restore(original_revision, original_document, original_states, routing_active)
        finally:
            self._restore_images(original_images)
            records = backup / "driver-images.json"
            if records.is_file():
                target = self.paths.data / "driver-images.json"
                shutil.copyfile(records, target)
                target.chmod(0o600)
                self.assertEqual(target.read_bytes(), records.read_bytes())
                self.report["image_records_restored"] = True
            self.report["backup_directory_kept"] = backup.is_dir()
            # Also kept beside the backup: output filters may drop test stdout.
            report = backup / "report.json"
            report.write_text(json.dumps(self.report, indent=2, sort_keys=True), encoding="utf-8")
            report.chmod(0o600)
            print(json.dumps(self.report, indent=2, sort_keys=True))

    def _exercise_connection(self, name: str, settings) -> list[str]:
        result: dict[str, object] = {}
        self.report["connections"][name] = result
        client = next(item for item in settings.clients if item.name == name)
        started = time.monotonic()
        deadline = started + READY_TIMEOUT_SECONDS
        try:
            if self._states().get(name) and self._container_image(name) != self.new_openvpn_image:
                # Running on the previous agent, which has no routes command.
                record = self._wait_operation(self.app.lifecycle(name, "stop"), name, deadline)
                if record["status"] != "succeeded":
                    result["outcome"] = "stop failed"
                    return []
                result["recreated_on_new_image"] = True
            if not self._states().get(name):
                self._handshake()
                started = time.monotonic()
                deadline = started + READY_TIMEOUT_SECONDS
                record = self._wait_operation(
                    self.app.lifecycle(name, "start"), name, deadline
                )
                if record["status"] != "succeeded":
                    result["outcome"] = "start failed"
                    return []
            summary = self._wait_ready_offer(name, deadline)
        except InteractiveAuthentication:
            result["outcome"] = "skipped: interactive authentication"
            return []
        except ReadyTimeout:
            result["outcome"] = "timed out"
            return []
        result["seconds_to_ready_offer"] = round(time.monotonic() - started, 1)
        result["connected_to_ready_seconds"] = summary.get("connected_to_ready_seconds")

        first = self.app.route_sync_check(name)
        second = self.app.route_sync_check(name)
        self.assertEqual(first["expected_fingerprint"], second["expected_fingerprint"])
        result["fingerprint_stable"] = True

        from tunnelboard.route_sync import validate_routes_document

        document = self.app._fetch_offered_routes(name)
        offer = validate_routes_document(document, verify_fingerprint=True)
        result["routes_document_valid"] = True
        result["offer_size"] = offer.count
        result["full_tunnel"] = offer.full_tunnel
        result["truncated"] = offer.truncated
        for network in offer.networks:
            for infrastructure in offer.infrastructure:
                self.assertFalse(
                    network.version == infrastructure.version
                    and (network.subnet_of(infrastructure) or infrastructure.subnet_of(network)),
                    "an endpoint or interface route was offered",
                )
        result["no_infrastructure_offered"] = True
        redirects = _profile_redirects_gateway(self.paths, client)
        if redirects:
            self.assertTrue(offer.full_tunnel, "the profile redirects the gateway")
        result["profile_redirects_gateway"] = redirects

        review = second
        counts: dict[str, int] = {}
        for row in review["rows"]:
            counts[row["type"]] = counts.get(row["type"], 0) + 1
        result["rows"] = counts

        manual_before = _manual_routes(self._document())
        pending_before = set(self.app.route_apply.pending_clients(self.app.config_path))
        new = tuple(row["network"] for row in review["rows"] if row["type"] == "new")
        if new:
            self.app.route_sync_save(
                name,
                expected_fingerprint=review["expected_fingerprint"],
                expected_revision=review["expected_revision"],
                add=new,
            )
        self.assertTrue(_manual_routes(self._document()) == manual_before, "manual routes changed on save")
        result["saved"] = len(new)
        result["manual_unchanged_after_save"] = True

        if new:
            target = new[0]
            digest = self._generated_digest()
            pending = set(self.app.route_apply.pending_clients(self.app.config_path))
            for origin in ("manual", "vpn"):
                self.app.route_origin_set(name, target, origin, self._revision())
                self.assertEqual(self._generated_digest(), digest)
                self.assertEqual(
                    set(self.app.route_apply.pending_clients(self.app.config_path)), pending
                )
            self.app.route_origin_clear_all(self._revision())
            self.assertEqual(self._generated_digest(), digest)
            self.assertEqual(
                set(self.app.route_apply.pending_clients(self.app.config_path)), pending
            )
            # "Make all routes manual" is global: hand every route this run saved,
            # for any connection, back to the VPN.
            self.saved_vpn[name] = list(new)
            for owner, networks in self.saved_vpn.items():
                for network in networks:
                    self.app.route_origin_set(owner, network, "vpn", self._revision())
            self.assertEqual(self._generated_digest(), digest)
            result["origin_transitions_without_pending"] = True
        else:
            self.assertEqual(
                set(self.app.route_apply.pending_clients(self.app.config_path)), pending_before
            )
        self.assertTrue(
            {key: value for key, value in _manual_routes(self._document()).items() if key != name}
            == {key: value for key, value in manual_before.items() if key != name},
            "manual routes of another connection changed",
        )
        result["outcome"] = "ready"
        return list(new)

    def _activation_round(self, saved: dict[str, list[str]], routing_active: bool) -> None:
        provider = self.app.host_tun_provider_info()
        if provider.get("state") not in {"ready", "stopped"}:
            self.report["activation"] = "skipped: routing service needs administrator approval"
            return
        if not any(saved.values()):
            self.report["activation"] = "not needed: nothing saved"
            return
        record = self._activate()
        self.report["activation"] = record["status"]
        self.assertEqual(record["status"], "succeeded")
        self.assertEqual(self.app.route_apply.pending_clients(self.app.config_path), ())
        installed = load_installed_networks(self.app.config_path)
        for name, networks in saved.items():
            for network in networks:
                self.assertTrue(str(ip_network(network)) in installed, "a saved route is not installed")
        self.report["installed_reflects_new_routes"] = True
        for name in self.connections:
            entry = self.report["connections"][name]
            if entry.get("outcome") != "ready":
                continue
            try:
                self._wait_ready_offer(name, time.monotonic() + READY_TIMEOUT_SECONDS)
                entry["healthy_after_activation"] = True
            except ReadyTimeout:
                entry["healthy_after_activation"] = "timed out"
            entry["diagnostics"] = self._diagnostics(name, saved.get(name, []))

    def _diagnostics(self, name: str, networks: list[str]) -> dict[str, int]:
        from ipaddress import ip_address

        from tunnelboard.core import load_settings

        settings = load_settings(self.app.config_path)
        client = next(item for item in settings.clients if item.name == name)
        targets = [(service.host, service.port) for service in client.services]
        targets.extend((host, None) for host in client.test_hosts)
        offered = [ip_network(item) for item in networks]
        results = {"pass": 0, "fail": 0}
        for host, port in targets:
            try:
                address = ip_address(host)
            except ValueError:
                continue  # Names are not resolved here; only literal addresses.
            if not any(address in network for network in offered):
                continue
            outcome = self.app.diagnose_destination(name, host, port).get("outcome")
            results["pass" if outcome == "reachable" else "fail"] += 1
        return results

    def _restore(self, revision: str, document: dict, states: dict[str, bool], routing_active: bool) -> None:
        current = self._revision()
        if current != revision:
            self.app.restore_routing_revision(revision, current)
        self.assertTrue(_semantic_routes(self._document()) == _semantic_routes(document), "routes differ from the backup")
        self.report["routes_equal_backup"] = True
        if self.activations:
            record = self._activate()
            self.report["restore_activation"] = record["status"]
            self.assertEqual(record["status"], "succeeded")
        for name, running in states.items():
            if name in self.connections and running and not self._states().get(name):
                try:
                    record = self._wait_operation(
                        self.app.lifecycle(name, "start"), name,
                        time.monotonic() + READY_TIMEOUT_SECONDS,
                    )
                    self.assertEqual(record["status"], "succeeded")
                except InteractiveAuthentication:
                    self.report["connections"][name]["restore"] = "skipped: interactive authentication"
            if name in self.connections and not running and self._states().get(name):
                record = self._wait_operation(
                    self.app.lifecycle(name, "stop"), None,
                    time.monotonic() + READY_TIMEOUT_SECONDS,
                )
                self.assertEqual(record["status"], "succeeded")
        self.assertEqual(self._states(), states)
        self.report["connection_states_restored"] = True
        provider = self.app.host_tun_provider_info()
        self.assertEqual(provider.get("state") == "ready", routing_active)
        self.report["routing_state_restored"] = True


def load_installed_networks(config_path: Path) -> set[str]:
    """Every CIDR in the installed sing-box route rules, normalized."""
    from tunnelboard.core import load_settings

    settings = load_settings(config_path)
    document = json.loads(settings.install_path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for rule in document.get("route", {}).get("rules", []):
        for value in rule.get("ip_cidr", []) if isinstance(rule, dict) else []:
            try:
                found.add(str(ip_network(value, strict=False)))
            except ValueError:
                continue
    return found


if __name__ == "__main__":
    unittest.main()
