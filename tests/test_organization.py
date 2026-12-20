# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path

from tunnelboard.core import build_sing_box_config, load_settings, parse_clients
from tunnelboard.errors import OrganizationConflictError, TunnelBoardError
from tunnelboard.group_operations import ConnectionGroupCoordinator
from tunnelboard.organization import ConnectionOrganizationService
from tunnelboard.storage import ConfigRepository
from tunnelboard.connection_archives import ConnectionArchiveService
from tunnelboard.localization import Message
from tunnelboard.credentials import MemoryCredentialStore
from tunnelboard.clients import ClientFileStore, ClientImport, ClientService


def client(name: str, index: int, **metadata):
    return {
        "name": name,
        "index": index,
        "driver": "fortinet",
        "authentication": "password",
        "driver_config": {"gateway": "vpn.example.com"},
        "routes": [{"type": "domain", "value": f"{name}.example.com"}],
        "internal_dns": None,
        "test_hosts": [],
        "databases": [],
        **metadata,
    }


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


class ConnectionOrganizationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "clients.json"
        self.path.write_text(
            json.dumps(configuration([client("customer-a", 1), client("customer-b", 2)])),
            encoding="utf-8",
        )
        self.service = ConnectionOrganizationService(ConfigRepository(self.path))

    def tearDown(self):
        self.temporary.cleanup()

    def test_metadata_defaults_and_unicode_group_normalization(self):
        parsed = parse_clients([client("customer-a", 1, group="  De\u0301velopment  ")])
        self.assertFalse(parsed[0].favorite)
        self.assertEqual(parsed[0].group, "Dévelopment")

    def test_rejects_invalid_metadata_and_case_collisions(self):
        with self.assertRaisesRegex(TunnelBoardError, "favorite"):
            parse_clients([client("customer-a", 1, favorite="yes")])
        with self.assertRaisesRegex(TunnelBoardError, "path separators"):
            parse_clients([client("customer-a", 1, group="Development/West")])
        with self.assertRaisesRegex(TunnelBoardError, "differ only by case"):
            parse_clients([
                client("customer-a", 1, group="Development"),
                client("customer-b", 2, group="development"),
            ])

    def test_atomic_assignment_rename_removal_and_stale_revision(self):
        first = self.service.snapshot()
        assigned = self.service.assign_group("customer-a", " Development ", first["revision"])
        self.assertEqual(assigned["connection"]["group"], "Development")
        favorited = self.service.set_favorite("customer-a", True, assigned["revision"])
        self.assertTrue(favorited["connection"]["favorite"])
        with self.assertRaises(OrganizationConflictError):
            self.service.rename_group("Development", "Support", first["revision"])
        renamed = self.service.rename_group("Development", "Support", favorited["revision"])
        self.assertEqual(renamed["groups"], [{"name": "Support", "count": 1}])
        removed = self.service.remove_group("support", renamed["revision"])
        self.assertEqual(removed["groups"], [])

    def test_organization_metadata_does_not_change_routing_configuration(self):
        before = build_sing_box_config(load_settings(self.path), system="Linux")
        revision = self.service.snapshot()["revision"]
        revision = self.service.set_favorite("customer-a", True, revision)["revision"]
        self.service.assign_group("customer-a", "Development", revision)
        after = build_sing_box_config(load_settings(self.path), system="Linux")
        self.assertEqual(after, before)

    def test_archive_round_trip_preserves_organization_metadata(self):
        revision = self.service.snapshot()["revision"]
        revision = self.service.set_favorite("customer-a", True, revision)["revision"]
        self.service.assign_group("customer-a", "Development", revision)
        archive = ConnectionArchiveService(
            ConfigRepository(self.path),
            Path(self.temporary.name) / "clients",
            MemoryCredentialStore(),
        )
        exported = archive.export(("customer-a",), False)
        parsed = archive.parse(exported["content"].encode("utf-8"))
        restored = parsed.connections[0].configuration
        self.assertTrue(restored["favorite"])
        self.assertEqual(restored["group"], "Development")

    def test_export_skips_hidden_files_and_reports_missing_credentials(self):
        document = json.loads(self.path.read_text(encoding="utf-8"))
        document["clients"][0]["credential_ref"] = "vpn_" + "a" * 32
        self.path.write_text(json.dumps(document), encoding="utf-8")
        bundle = Path(self.temporary.name) / "clients/customer-a"
        bundle.mkdir(parents=True)
        (bundle / ".DS_Store").write_bytes(b"finder")
        (bundle / "ca.crt").write_bytes(b"certificate")
        archive = ConnectionArchiveService(
            ConfigRepository(self.path), Path(self.temporary.name) / "clients", MemoryCredentialStore()
        )
        exported = archive.export(("customer-a",), True)
        self.assertEqual(exported["omitted_credentials"], ["customer-a"])
        parsed = archive.parse(exported["content"].encode("utf-8"))
        self.assertEqual([name for name, _content in parsed.connections[0].files], ["ca.crt"])

    def test_import_reuses_an_existing_group_spelling(self):
        revision = self.service.snapshot()["revision"]
        self.service.assign_group("customer-a", "Development", revision)
        client_service = ClientService(
            ConfigRepository(self.path),
            ClientFileStore(Path(self.temporary.name)),
            MemoryCredentialStore(),
            generator=lambda *_args, **_kwargs: [],
        )
        imported, _warnings = client_service.create(ClientImport(
            name="customer-c",
            driver="fortinet",
            authentication="password",
            driver_options={"gateway": "vpn.example.com"},
            configuration=client("customer-c", 99, group="development"),
        ))
        self.assertEqual(imported.group, "Development")


class ConnectionGroupCoordinatorTest(unittest.TestCase):
    def test_stable_order_and_partial_results(self):
        calls = []

        def start(_settings, member, _update):
            calls.append(member.name)
            if member.name == "customer-b":
                raise TunnelBoardError("failed")

        coordinator = ConnectionGroupCoordinator(
            start=start,
            stop=lambda *_args: None,
            restart=lambda *_args: None,
            cleanup=lambda *_args: None,
        )
        members = [type("Member", (), {"name": name})() for name in ("customer-a", "customer-b", "customer-c")]
        updates = []
        result = coordinator.run(None, members, "start", lambda *args: updates.append(args))
        self.assertEqual(calls, ["customer-a", "customer-b", "customer-c"])
        self.assertEqual(result["counts"]["succeeded"], 2)
        self.assertEqual(result["counts"]["failed"], 1)
        self.assertTrue(result["partial_failure"])
        self.assertEqual([item["connection"] for item in result["outcomes"]], calls)

    def test_cancelled_challenge_moves_to_next_member(self):
        calls = []

        def restart(_settings, member, _update):
            calls.append(member.name)
            if member.name == "customer-a":
                raise TunnelBoardError(
                    "the sign-in was not completed",
                    operator_message=Message("driver.error.auth_timeout", {}),
                )
            if member.name == "customer-c":
                # Classified by its code, not by words in its text.
                raise TunnelBoardError("could not cancel the expired container")

        coordinator = ConnectionGroupCoordinator(
            start=lambda *_args: None,
            stop=lambda *_args: None,
            restart=restart,
            cleanup=lambda *_args: None,
        )
        members = [type("Member", (), {"name": name})() for name in ("customer-a", "customer-b", "customer-c")]
        result = coordinator.run(None, members, "restart", lambda *_args: None)
        self.assertEqual(calls, ["customer-a", "customer-b", "customer-c"])
        self.assertEqual(result["counts"]["authentication_cancelled"], 1)
        self.assertEqual(result["counts"]["succeeded"], 1)
        self.assertEqual(result["counts"]["failed"], 1)

    def test_members_already_in_the_requested_state_are_skipped(self):
        calls = []
        coordinator = ConnectionGroupCoordinator(
            start=lambda _settings, member, _update: calls.append(("start", member.name)),
            stop=lambda _settings, member: calls.append(("stop", member.name)),
            restart=lambda *_args: None,
            cleanup=lambda *_args: None,
            running=lambda _settings, _members: ("customer-a",),
        )
        members = [type("Member", (), {"name": name})() for name in ("customer-a", "customer-b")]
        started = coordinator.run(None, members, "start", lambda *_args: None)
        stopped = coordinator.run(None, members, "stop", lambda *_args: None)
        self.assertEqual(calls, [("start", "customer-b"), ("stop", "customer-a")])
        self.assertEqual(started["counts"]["skipped"], 1)
        self.assertEqual(stopped["counts"]["skipped"], 1)

    def test_results_are_bounded_without_losing_aggregate_counts(self):
        coordinator = ConnectionGroupCoordinator(
            start=lambda *_args: None,
            stop=lambda *_args: None,
            restart=lambda *_args: None,
            cleanup=lambda *_args: None,
        )
        members = [
            type("Member", (), {"name": f"customer-{index}"})()
            for index in range(300)
        ]
        result = coordinator.run(None, members, "stop", lambda *_args: None)
        self.assertEqual(len(result["outcomes"]), 256)
        self.assertEqual(result["total"], 300)
        self.assertEqual(result["truncated"], 44)
        self.assertEqual(result["counts"]["succeeded"], 300)
