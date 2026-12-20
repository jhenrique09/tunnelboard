# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""The indexed overlap checks must agree with the plain pairwise definition."""

import ipaddress
import random
import tempfile
import time
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

from tunnelboard import core
from tunnelboard.core import (
    client_routing_domains,
    domain_patterns_overlap,
    validate_alias_overlap,
    validate_cidr_overlap,
    validate_domain_overlap,
)
from tunnelboard.errors import TunnelBoardError


def pairwise_domain(clients):
    entries = [(c.name, d) for c in clients for d in client_routing_domains(c)]
    for offset, (left_name, left) in enumerate(entries):
        for right_name, right in entries[offset + 1 :]:
            if left_name != right_name and domain_patterns_overlap(left, right):
                return f"ambiguous domain overlap: {left_name} {left} conflicts with {right_name} {right}"
    return None


def pairwise_alias(clients):
    routed = [(c.name, d) for c in clients for d in client_routing_domains(c)]
    aliases = [(c.name, a.name) for c in clients for a in c.aliases]
    for alias_owner, alias_name in aliases:
        for domain_owner, domain in routed:
            if domain_patterns_overlap(alias_name, domain):
                return f"local alias overlap: {alias_owner} {alias_name} conflicts with {domain_owner} {domain}"
    for offset, (left_owner, left) in enumerate(aliases):
        for right_owner, right in aliases[offset + 1 :]:
            if left == right or left.endswith(f".{right}") or right.endswith(f".{left}"):
                return f"local alias overlap: {left_owner} {left} conflicts with {right_owner} {right}"
    return None


def pairwise_cidr(clients):
    entries = [(c.name, s) for c in clients for s in c.subnets]
    for offset, (left_name, left) in enumerate(entries):
        for right_name, right in entries[offset + 1 :]:
            if left_name == right_name or left.version != right.version:
                continue
            if left.overlaps(right):
                return f"ambiguous CIDR overlap: {left_name} {left} overlaps {right_name} {right}"
    return None


def message(check, clients):
    try:
        check(clients)
    except TunnelBoardError as error:
        return str(error)
    return None


def client(name, domains=(), aliases=(), subnets=()):
    return SimpleNamespace(
        name=name,
        domains=tuple(domains),
        test_hosts=(),
        databases=(),
        services=(),
        aliases=tuple(SimpleNamespace(name=alias) for alias in aliases),
        subnets=tuple(ipaddress.ip_network(subnet) for subnet in subnets),
    )


class OverlapValidationTestCase(unittest.TestCase):
    def random_clients(self, generator):
        labels = ["a", "b", "app", "example", "corp"]
        tlds = ["example.com", "example.net", "example.org"]

        def domain():
            parts = [generator.choice(labels) for _ in range(generator.randint(0, 2))]
            name = ".".join([*parts, generator.choice(tlds)])
            return f"*.{name}" if generator.random() < 0.3 else name

        def subnet():
            if generator.random() < 0.2:
                return f"2001:db8:{generator.randint(0, 3):x}::/{generator.choice([48, 56, 64])}"
            prefix = generator.choice([8, 16, 24, 25, 30, 32])
            address = ipaddress.ip_address(f"10.{generator.randint(0, 3)}.{generator.randint(0, 3)}.{generator.randint(0, 255)}")
            return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))

        return [
            client(
                f"customer-{index}",
                domains={domain() for _ in range(generator.randint(0, 3))},
                aliases={domain().removeprefix("*.") for _ in range(generator.randint(0, 1))},
                subnets={subnet() for _ in range(generator.randint(0, 3))},
            )
            for index in range(generator.randint(1, 4))
        ]

    def test_indexed_checks_report_exactly_what_a_pairwise_scan_reports(self):
        generator = random.Random(20261220)
        for _ in range(3000):
            clients = self.random_clients(generator)
            self.assertEqual(message(validate_domain_overlap, clients), pairwise_domain(clients))
            self.assertEqual(message(validate_alias_overlap, clients), pairwise_alias(clients))
            self.assertEqual(message(validate_cidr_overlap, clients), pairwise_cidr(clients))

    def test_large_disjoint_configurations_validate_quickly(self):
        clients = [
            client(
                f"customer-{index}",
                domains=[f"host{item}.customer{index}.example.com" for item in range(50)],
                subnets=[f"10.{index}.{item}.0/24" for item in range(50)],
            )
            for index in range(40)
        ]
        started = time.perf_counter()
        validate_domain_overlap(clients)
        validate_alias_overlap(clients)
        validate_cidr_overlap(clients)
        self.assertLess(time.perf_counter() - started, 0.5)


class SettingsCacheTestCase(unittest.TestCase):
    def test_an_unchanged_file_is_parsed_once_and_a_changed_one_again(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "clients.json"
            document = json.loads(
                (Path(__file__).resolve().parents[1] / "clients.example.json").read_text(
                    encoding="utf-8"
                )
            )
            document["clients"] = []
            path.write_text(json.dumps(document), encoding="utf-8")
            calls = []
            original = core.parse_clients

            def counting(value):
                calls.append(True)
                return original(value)

            core.parse_clients = counting
            try:
                first = core.load_settings(path)
                second = core.load_settings(path)
                document["container_runtime"] = "podman"
                path.write_text(json.dumps(document), encoding="utf-8")
                third = core.load_settings(path)
            finally:
                core.parse_clients = original
            self.assertIs(first, second)
            self.assertEqual(third.container_runtime, "podman")
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
