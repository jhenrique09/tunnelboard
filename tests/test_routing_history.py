# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from tunnelboard.credentials import MemoryCredentialStore
from tunnelboard.errors import RouteReviewStaleError, TunnelBoardError
from tunnelboard.route_review import RouteChangeReviewService, diff_snapshots
from tunnelboard.routing_history import (
    RoutingHistoryError,
    RoutingHistoryStore,
    canonical_snapshot,
    routing_sha256,
)
from tunnelboard.routes import RouteService
from tunnelboard.storage import ConfigRepository


def configuration(clients):
    return {
        "sing_box": {
            "version": "1.14.10",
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
        "authentication": "password",
        "credential_ref": f"vpn_{name}_opaque_reference_1234567890",
        "driver_config": {"gateway": "vpn.example.com", "secret": "excluded"},
        "routes": list(routes),
        "internal_dns": "10.0.0.53" if routes else None,
        "test_hosts": ["test.example.com"],
        "databases": [],
    }


class RoutingHistoryTestCase(unittest.TestCase):
    def make_repository(self, root, clients):
        path = Path(root) / "clients.json"
        path.write_text(json.dumps(configuration(clients)), encoding="utf-8")
        history = RoutingHistoryStore(Path(root) / "data/tunnelboard.sqlite3")
        repository = ConfigRepository(path, history)
        repository.initialize_history()
        return path, history, repository

    def test_a_current_revision_is_read_while_an_activation_holds_the_lock(self):
        with tempfile.TemporaryDirectory() as root:
            _path, _history, repository = self.make_repository(root, [])
            expected = repository.initialize_history()
            answered = []
            with repository.locked():
                reader = threading.Thread(
                    target=lambda: answered.append(repository.initialize_history())
                )
                reader.start()
                reader.join(2)
                self.assertFalse(reader.is_alive())
            self.assertEqual(answered[0].id, expected.id)

    def test_snapshot_is_deterministic_and_excludes_non_routing_fields(self):
        document = configuration([
            client("alpha", 1, ({"type": "domain", "value": "internal.example.com"},))
        ])
        first = canonical_snapshot(document)
        changed = json.loads(json.dumps(document))
        changed["clients"][0]["credential_ref"] = "vpn_replaced_opaque_reference_123456789"
        changed["clients"][0]["driver_config"]["secret"] = "different"
        changed["clients"][0]["config"] = "different.ovpn"
        changed["clients"][0]["test_hosts"] = ["other.example.net"]
        second = canonical_snapshot(changed)
        self.assertEqual(first, second)
        self.assertEqual(routing_sha256(first), routing_sha256(second))
        encoded = json.dumps(first)
        for excluded in ("credential", "driver", "secret", "ovpn", "test.example"):
            self.assertNotIn(excluded, encoded)

    def test_baseline_and_route_mutation_are_committed(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            baseline = history.latest()
            self.assertEqual(baseline.action, "baseline_created")
            RouteService(repository).add("alpha", "domain", "internal.example.com")
            latest = history.latest()
            self.assertEqual(latest.action, "route_added")
            self.assertEqual(latest.previous_revision_id, baseline.id)
            self.assertEqual(latest.journal_state, "committed")

    def test_exact_revision_can_be_marked_activated(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, _repository = self.make_repository(root, [client("alpha", 1)])
            baseline = history.latest()
            history.mark_activation(baseline.id, "activated", {"stage": "baseline_verified"})
            activated = history.last_activated()
            self.assertEqual(activated.id, baseline.id)
            self.assertEqual(activated.activation_state, "activated")
            self.assertEqual(activated.outcome, {"stage": "baseline_verified"})

    def test_a_clock_that_steps_back_never_reorders_revisions(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as root:
            with patch("tunnelboard.routing_history.utc_now", return_value="2099-01-01T00:00:00+00:00"):
                _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            baseline = history.latest()
            with patch("tunnelboard.routing_history.utc_now", return_value="2026-01-01T00:00:00+00:00"):
                RouteService(repository).add("alpha", "domain", "internal.example.com")
                latest = history.latest()
                self.assertEqual(latest.action, "route_added")
                # No poll keeps inserting revisions while real time catches up.
                self.assertEqual(repository.initialize_history().id, latest.id)
                self.assertEqual(repository.initialize_history().id, latest.id)
                history.mark_activation(baseline.id, "activated")
            with patch("tunnelboard.routing_history.utc_now", return_value="2025-01-01T00:00:00+00:00"):
                history.mark_activation(latest.id, "activated")
            self.assertEqual(history.last_activated().id, latest.id)

    def test_a_failed_reapply_keeps_the_installed_revision_activated(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, _repository = self.make_repository(root, [client("alpha", 1)])
            baseline = history.latest()
            history.mark_activation(baseline.id, "activated", {"stage": "verified"})
            history.mark_activation(baseline.id, "failed", {"stage": "apply"})
            revision = history.get(baseline.id)
            self.assertEqual(revision.activation_state, "activated")
            self.assertEqual(history.last_activated().id, baseline.id)
            self.assertEqual(revision.outcome["stage"], "verified")
            self.assertEqual(revision.outcome["last_failed_attempt"]["outcome"], {"stage": "apply"})

    def test_failed_replace_discards_prepared_revision(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            baseline = history.latest()
            candidate = repository.read()
            candidate["clients"][0]["routes"] = [{"type": "domain", "value": "internal.example.com"}]
            original_replace = repository._replace_locked
            repository._replace_locked = lambda _document: (_ for _ in ()).throw(OSError("disk full"))
            try:
                with self.assertRaises(OSError):
                    repository.replace(candidate, action="route_added")
            finally:
                repository._replace_locked = original_replace
            self.assertEqual(history.latest().id, baseline.id)
            with closing(sqlite3.connect(history.path)) as connection:
                self.assertEqual(connection.execute(
                    "SELECT COUNT(*) FROM routing_revisions WHERE journal_state = 'prepared'"
                ).fetchone()[0], 0)

    def test_application_transaction_rollback_removes_intermediate_revisions(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            baseline = history.latest()
            original = repository.read()
            candidate = json.loads(json.dumps(original))
            candidate["clients"][0]["routes"] = [
                {"type": "domain", "value": "temporary.example.com"}
            ]
            with self.assertRaisesRegex(RuntimeError, "generation failed"):
                with repository.action("route_edited"):
                    repository.replace(candidate)
                    repository.replace(original)
                    raise RuntimeError("generation failed")
            self.assertEqual(history.latest().id, baseline.id)
            self.assertEqual(repository.read(), original)

    def test_exact_hash_reconciliation_commits_after_replacement_crash(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make_repository(root, [client("alpha", 1)])
            candidate = repository.read()
            candidate["clients"][0]["routes"] = [{"type": "domain", "value": "internal.example.com"}]
            original_commit = history.commit
            history.commit = lambda _revision: (_ for _ in ()).throw(OSError("busy"))
            try:
                with self.assertRaisesRegex(RoutingHistoryError, "configuration_saved_history_pending"):
                    repository.replace(candidate, action="route_added")
            finally:
                history.commit = original_commit
            history.reconcile(repository.source_sha256())
            self.assertEqual(history.latest().action, "route_added")
            self.assertEqual(json.loads(path.read_text())["clients"][0]["routes"][0]["value"], "internal.example.com")

    def test_ambiguous_hash_blocks_reconciliation(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make_repository(root, [client("alpha", 1)])
            snapshot = canonical_snapshot(repository.read())
            history.prepare(
                action="route_added",
                action_reference=None,
                snapshot=snapshot,
                source_sha256="a" * 64,
                previous_source_sha256="b" * 64,
            )
            path.write_text(json.dumps(configuration([client("beta", 2)])), encoding="utf-8")
            with self.assertRaisesRegex(RoutingHistoryError, "disagree"):
                repository.initialize_history()

    def test_external_route_edit_creates_pending_revision(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make_repository(root, [client("alpha", 1)])
            external = repository.read()
            external["clients"][0]["routes"] = [{"type": "domain", "value": "external.example.net"}]
            path.write_text(json.dumps(external), encoding="utf-8")
            revision = repository.initialize_history()
            self.assertEqual(revision.action, "external_configuration_detected")
            self.assertEqual(revision.activation_state, "pending")

    def test_transfer_diff_is_one_transfer(self):
        route = {"kind": "domain", "value": "internal.example.com"}
        previous = ({"name": "alpha", "index": 1, "routes": [route], "internal_dns": None, "services": []},)
        current = ({"name": "beta", "index": 2, "routes": [route], "internal_dns": None, "services": []},)
        changes = diff_snapshots(previous, current)
        self.assertEqual(len(changes["transfers"]), 1)
        self.assertEqual(changes["added"], [])
        self.assertEqual(changes["removed"], [])

    def test_stale_review_and_interruption_change_are_refused(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            service = self.make_review(repository, history, active=("alpha",))
            reviewed = repository.initialize_history()
            with self.assertRaises(RouteReviewStaleError):
                service.validate_apply("missing", ("alpha",), active_connections=("alpha",))
            with self.assertRaises(RouteReviewStaleError):
                service.validate_apply(reviewed.id, (), active_connections=("alpha",))

    def test_restore_preserves_credentials_driver_and_profile_and_stays_pending(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make_repository(
                root,
                [client("alpha", 1, ({"type": "domain", "value": "old.example.com"},))],
            )
            historical = history.latest()
            current = repository.read()
            current["clients"][0]["routes"] = [{"type": "domain", "value": "new.example.net"}]
            current["clients"][0]["credential_ref"] = "vpn_current_opaque_reference_1234567890"
            current["clients"][0]["driver_config"] = {"gateway": "current.example.org"}
            current["clients"][0]["config"] = "current.ovpn"
            repository.replace(current, action="route_edited")
            service = self.make_review(repository, history)
            current_revision = history.latest()
            result = service.restore(historical.id, current_revision.id)
            restored = json.loads(path.read_text())["clients"][0]
            self.assertEqual(restored["routes"][0]["value"], "old.example.com")
            self.assertEqual(restored["credential_ref"], "vpn_current_opaque_reference_1234567890")
            self.assertEqual(restored["driver_config"], {"gateway": "current.example.org"})
            self.assertEqual(restored["config"], "current.ovpn")
            self.assertEqual(history.latest().action, "revision_restored")
            self.assertEqual(history.latest().activation_state, "pending")
            self.assertEqual(result["saved_revision_id"], history.latest().id)

    def test_removed_historical_identity_refuses_restore_without_mutation(self):
        with tempfile.TemporaryDirectory() as root:
            path, history, repository = self.make_repository(
                root, [client("alpha", 1, ({"type": "domain", "value": "old.example.com"},))]
            )
            historical = history.latest()
            repository.replace(configuration([client("beta", 2)]), action="connection_removed")
            before = path.read_bytes()
            service = self.make_review(repository, history)
            current = history.latest()
            for action in (
                lambda: service.restore_preview(historical.id),
                lambda: service.restore(historical.id, current.id),
            ):
                with self.assertRaisesRegex(TunnelBoardError, "identity") as caught:
                    action()
                self.assertEqual(
                    caught.exception.operator_message.code,
                    "error.route_restore_connection_unavailable",
                )
                self.assertEqual(dict(caught.exception.operator_message.arguments), {})
                self.assertEqual(history.latest().id, current.id)
            self.assertEqual(path.read_bytes(), before)
            preview = service.restore_preview(current.id)
            self.assertEqual(preview["cleared_connections"], [])
            repository.replace(
                configuration([client("beta", 2), {**client("gamma", 3), "test_hosts": []}]),
                action="connection_created",
            )
            # A connection newer than the revision is cleared by a restore (D4).
            self.assertEqual(service.restore_preview(current.id)["cleared_connections"], ["gamma"])
            self.assertEqual(preview["revision"]["id"], current.id)
            self.assertEqual(preview["current_revision_id"], current.id)
            self.assertEqual(preview["changes"]["added"], [])
            self.assertEqual(preview["changes"]["removed"], [])

    def test_renamed_and_reused_historical_identities_are_refused(self):
        for replacement in (client("renamed", 1), client("alpha", 2)):
            with self.subTest(replacement=(replacement["name"], replacement["index"])):
                with tempfile.TemporaryDirectory() as root:
                    _path, history, repository = self.make_repository(
                        root,
                        [client("alpha", 1, ({"type": "domain", "value": "old.example.com"},))],
                    )
                    historical = history.latest()
                    repository.replace(configuration([replacement]), action="connection_updated")
                    service = self.make_review(repository, history)
                    with self.assertRaisesRegex(TunnelBoardError, "identity"):
                        service.restore(historical.id, history.latest().id)

    def test_history_retention_is_bounded(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            routes = RouteService(repository)
            for index in range(55):
                value = f"host-{index}.example.com"
                routes.add("alpha", "domain", value)
                routes.remove("alpha", "domain", value)
            _items, total = history.list(limit=50)
            self.assertLessEqual(total, 50)

    def test_concurrent_mutations_are_serialized(self):
        with tempfile.TemporaryDirectory() as root:
            _path, history, repository = self.make_repository(root, [client("alpha", 1)])
            barrier = threading.Barrier(3)
            errors = []
            def add(value):
                try:
                    barrier.wait()
                    RouteService(repository).add("alpha", "domain", value)
                except Exception as error:
                    errors.append(error)
            threads = [
                threading.Thread(target=add, args=("one.example.com",)),
                threading.Thread(target=add, args=("two.example.com",)),
            ]
            for thread in threads: thread.start()
            barrier.wait()
            for thread in threads: thread.join()
            self.assertEqual(errors, [])
            self.assertEqual(len(canonical_snapshot(repository.read())[0]["routes"]), 2)
            self.assertEqual(history.latest().journal_state, "committed")

    @staticmethod
    def make_review(repository, history, active=()):
        return RouteChangeReviewService(
            repository,
            history,
            active_connections=lambda _clients: active,
            credential_store=MemoryCredentialStore(),
            provider_info=lambda: {"ready": True},
            route_status=lambda: {"pending": True},
        )




class ReplaceFileTestCase(unittest.TestCase):
    def test_a_briefly_held_target_is_replaced_on_windows_and_never_elsewhere(self):
        from unittest.mock import patch

        from tunnelboard.storage import replace_file

        real_replace = __import__("os").replace
        attempts = []

        def held_twice(source, destination):
            attempts.append(destination)
            if len(attempts) <= 2:
                raise PermissionError(32, "The process cannot access the file")
            real_replace(source, destination)

        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / "new.json"
            target = Path(root) / "clients.json"
            source.write_text("{}", encoding="utf-8")
            with patch("tunnelboard.storage.os.replace", side_effect=held_twice), patch(
                "tunnelboard.storage.time.sleep"
            ):
                replace_file(source, target, windows=True)
            self.assertEqual(len(attempts), 3)
            self.assertEqual(target.read_text(encoding="utf-8"), "{}")

            attempts.clear()
            source.write_text("{}", encoding="utf-8")
            with patch("tunnelboard.storage.os.replace", side_effect=held_twice):
                with self.assertRaises(PermissionError):
                    replace_file(source, target, windows=False)
            self.assertEqual(len(attempts), 1)


if __name__ == "__main__":
    unittest.main()
