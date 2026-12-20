# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Offered-route observation against a real Linux routing table.

Each scenario runs a helper in a fresh unprivileged user and network namespace
(`unshare --user --map-root-user --net`). The helper creates `dummy` links named
like each client's interface — never a TUN device — installs and removes routes
with `ip` on a scripted timeline, and runs the agent's reader, settling logic,
`routes --json` document, and the Pangolin infrastructure hook against the
namespace's own `/proc`. Time is a fake clock; nothing sleeps.

Each scenario's output is recorded under `tests/fixtures/route_sync_netns/`, and
the host-side end-to-end tests replay those recordings. The test regenerates the
output and compares it with the committed file; set
`TUNNELBOARD_UPDATE_NETNS_FIXTURES=1` to rewrite them. Never edit them by hand.

Where namespaces are unavailable the module skips with the reason, unless
`TUNNELBOARD_REQUIRE_NETNS_TESTS=1`, which turns the skip into a failure. On macOS,
`scripts/run-netns-tests.py` runs this module in a throwaway container instead.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for _source in (
    "drivers/plugins/pangolin/src",
    "drivers/agent/src",
    "drivers/contract/src",
):
    _path = str(ROOT / _source)
    if _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

from tunnelboard_tunnel_contract import (  # noqa: E402
    MAX_OFFERED_NETWORKS,
    OfferedRoutesDocument,
    OfferedRoutesSummary,
)


FIXTURES = ROOT / "tests" / "fixtures" / "route_sync_netns"
UPDATE_VARIABLE = "TUNNELBOARD_UPDATE_NETNS_FIXTURES"
REQUIRE_VARIABLE = "TUNNELBOARD_REQUIRE_NETNS_TESTS"
# Set only by scripts/run-netns-tests.py inside its throwaway `--network none`
# container, whose seccomp profile refuses `unshare --user`. The container's own
# network namespace is then the isolation, and each helper removes its links.
DIRECT_VARIABLE = "TUNNELBOARD_NETNS_DIRECT"
HELPER_FLAG = "--netns-helper"
HELPER_TIMEOUT = 60
LINKS = ("tun0", "ppp0", "pangolin", "eth0")
KEEP = object()


# -------------------------------------------------------------------- scenarios


@dataclass(frozen=True)
class Step:
    """One moment on the fake clock: `ip` batch lines, then one agent cycle."""

    at: int
    commands: tuple[str, ...] = ()
    healthy: bool = True
    running: bool = True
    # Pangolin only: the status-socket document the plugin last read.
    status: Any = KEEP


@dataclass(frozen=True)
class Scenario:
    name: str
    driver: str
    interface: str
    setup: tuple[str, ...]
    steps: tuple[Step, ...]
    dns_proxy: str | None = None
    expect: dict[str, Any] = field(default_factory=dict)


ENDPOINT_SETUP = (
    "link add eth0 type dummy",
    "link set eth0 up",
    "addr add 172.18.0.2/16 dev eth0",
    "route add default via 172.18.0.1 dev eth0",
    "route add 203.0.113.10/32 via 172.18.0.1 dev eth0",
    "route add 198.51.100.0/24 via 172.18.0.1 dev eth0",
)


@dataclass(frozen=True)
class Profile:
    driver: str
    interface: str
    setup: tuple[str, ...]
    offered: tuple[str, ...]
    dns_proxy: str | None = None
    status: Any = None


PROFILES = {
    "openvpn": Profile(
        "openvpn",
        "tun0",
        (
            "link add tun0 type dummy",
            "link set tun0 up",
            "addr add 10.8.0.6/24 dev tun0",
        ),
        (
            "route add 10.20.0.0/16 via 10.8.0.1 dev tun0",
            "route add 10.21.0.0/16 via 10.8.0.1 dev tun0 metric 5",
            "route add 192.0.2.0/24 via 10.8.0.1 dev tun0",
        ),
    ),
    "azure": Profile(
        "azure",
        "tun0",
        (
            "link add tun0 type dummy",
            "link set tun0 up",
            "addr add 172.16.201.2/24 dev tun0",
        ),
        (
            "route add 10.50.0.0/16 via 172.16.201.1 dev tun0",
            "route add 10.51.0.0/16 via 172.16.201.1 dev tun0",
            "route add 10.52.4.0/24 via 172.16.201.1 dev tun0",
        ),
    ),
    "fortinet": Profile(
        "fortinet",
        "ppp0",
        (
            "link add ppp0 type dummy",
            "link set ppp0 up",
            "addr add 10.212.134.200 peer 192.0.2.1 dev ppp0",
        ),
        (
            "route add 10.30.0.0/16 dev ppp0",
            "route add 10.31.0.0/16 dev ppp0",
            "route add 192.0.2.128/25 dev ppp0",
        ),
    ),
    "pangolin": Profile(
        "pangolin",
        "pangolin",
        (
            "link add pangolin type dummy",
            "link set pangolin up",
            "addr add 100.90.128.5/24 dev pangolin",
            "route add 100.96.128.0/24 dev pangolin src 100.90.128.5",
        ),
        (
            "route add 10.40.0.0/16 dev pangolin src 100.90.128.5",
            "route add 10.41.0.0/16 dev pangolin src 100.90.128.5",
            "route add 192.168.50.0/24 dev pangolin src 100.90.128.5",
        ),
        dns_proxy="100.96.128.1",
        status={
            "connected": True,
            "registered": True,
            "peers": {
                "5": {
                    "siteId": 5,
                    "name": "site-a",
                    "connected": True,
                    "endpoint": "198.51.100.20:21820",
                }
            },
        },
    ),
}


def _progressive(profile: Profile) -> Scenario:
    first, second, third = profile.offered
    return Scenario(
        f"{profile.driver}-progressive",
        profile.driver,
        profile.interface,
        profile.setup,
        (
            Step(0, healthy=False, status=profile.status),
            Step(1, (first,)),
            Step(3, (second,)),
            Step(6, (third,)),
            Step(12),
            Step(16),
            Step(30),
        ),
        dns_proxy=profile.dns_proxy,
        expect={"ready_fingerprints": 1, "final_count": 3},
    )


def _reconnect(profile: Profile) -> Scenario:
    interface = profile.interface
    return Scenario(
        f"{profile.driver}-reconnect",
        profile.driver,
        profile.interface,
        profile.setup + profile.offered,
        (
            Step(0, status=profile.status),
            Step(10),
            # Bringing the link down removes every route on it, exactly as a
            # client tearing its tunnel down does; addresses survive.
            Step(11, (f"link set {interface} down",), healthy=False),
            Step(13, (f"link set {interface} up",), healthy=False),
            Step(14, profile.setup[3:] + profile.offered[:1]),
            Step(15, profile.offered[1:]),
            Step(20),
            Step(25),
        ),
        dns_proxy=profile.dns_proxy,
        expect={"ready_fingerprints": 1, "final_count": 3},
    )


def _truncated(profile: Profile) -> Scenario:
    interface = profile.interface
    extra = MAX_OFFERED_NETWORKS + 88
    routes = tuple(
        f"route add 10.{60 + n // 256}.{n % 256}.0/24 dev {interface}"
        for n in range(extra)
    )
    return Scenario(
        f"{profile.driver}-truncated",
        profile.driver,
        profile.interface,
        profile.setup,
        (
            Step(0, routes + profile.offered, status=profile.status),
            Step(10),
        ),
        dns_proxy=profile.dns_proxy,
        expect={"truncated": True, "final_count": extra + 3},
    )


def _endpoint(profile: Profile) -> Scenario:
    return Scenario(
        f"{profile.driver}-endpoint-routes",
        profile.driver,
        profile.interface,
        ENDPOINT_SETUP + profile.setup + profile.offered,
        (Step(0, status=profile.status), Step(10)),
        dns_proxy=profile.dns_proxy,
        expect={
            "final_count": 3,
            "absent": ["198.51.100.0/24", "203.0.113.10/32", "172.18.0.0/16"],
            "full_tunnel": False,
        },
    )


PANGOLIN_SERVER_STATUS = {
    "connected": True,
    "registered": True,
    "peers": {
        "5": {
            "siteId": 5,
            "connected": True,
            "endpoint": "198.51.100.20:21820",
            "peerAddress": "100.89.128.1",
        },
        "6": {
            "siteId": 6,
            "connected": True,
            "endpoint": "198.51.100.21:21820",
            "peerAddress": "100.89.129.1",
        },
    },
    "exitNode": {"connected": True, "endpoint": "100.89.200.1"},
}
PANGOLIN = PROFILES["pangolin"]
PANGOLIN_SRC = "dev pangolin src 100.90.128.5"


SPECIFIC = (
    Scenario(
        "openvpn-split",
        "openvpn",
        "tun0",
        PROFILES["openvpn"].setup,
        (
            Step(
                0,
                (
                    "route add 10.20.0.0/16 via 10.8.0.1 dev tun0",
                    "route add 10.20.5.0/24 via 10.8.0.1 dev tun0 metric 7",
                    "route add 192.0.2.0/24 via 10.8.0.1 dev tun0",
                    "route add 192.0.2.0/24 via 10.8.0.1 dev tun0 metric 9",
                    "route add 198.51.100.7/32 via 10.8.0.1 dev tun0",
                ),
            ),
            Step(10),
        ),
        expect={
            "final_networks": ["10.20.0.0/16", "192.0.2.0/24", "198.51.100.7/32"],
            "final_covered": ["10.20.5.0/24"],
            "final_pool": ["10.8.0.0/24"],
        },
    ),
    Scenario(
        "openvpn-def1",
        "openvpn",
        "tun0",
        PROFILES["openvpn"].setup,
        (
            Step(
                0,
                (
                    "route add 0.0.0.0/1 via 10.8.0.1 dev tun0",
                    "route add 128.0.0.0/1 via 10.8.0.1 dev tun0",
                ),
            ),
            Step(10),
        ),
        expect={"full_tunnel": True, "final_count": 0},
    ),
    Scenario(
        "openvpn-ipv6",
        "openvpn",
        "tun0",
        PROFILES["openvpn"].setup
        + ("addr add 2001:db8:8::6/64 dev tun0 nodad",),
        (
            Step(
                0,
                (
                    "route add 10.20.0.0/16 via 10.8.0.1 dev tun0",
                    "route add 2001:db8:20::/48 dev tun0",
                    "route add 2001:db8:21::/48 dev tun0",
                    "route add 2001:db8:21:4::/64 dev tun0",
                ),
            ),
            Step(10),
        ),
        expect={
            "final_networks": ["10.20.0.0/16", "2001:db8:20::/48", "2001:db8:21::/48"],
            "final_covered": ["2001:db8:21:4::/64"],
            "final_pool": ["10.8.0.0/24", "2001:db8:8::/64"],
        },
    ),
    Scenario(
        "openvpn-redirect-ipv6",
        "openvpn",
        "tun0",
        PROFILES["openvpn"].setup
        + ("addr add 2001:db8:8::6/64 dev tun0 nodad",),
        (
            Step(
                0,
                (
                    "route add 10.20.0.0/16 via 10.8.0.1 dev tun0",
                    # `redirect-gateway ipv6`: not the /1 halves, but these four.
                    "route add ::/3 dev tun0",
                    "route add 2000::/4 dev tun0",
                    "route add 3000::/4 dev tun0",
                    "route add fc00::/7 dev tun0",
                ),
            ),
            Step(10),
        ),
        expect={
            "full_tunnel": True,
            "final_networks": ["10.20.0.0/16"],
            "final_pool": ["10.8.0.0/24", "2001:db8:8::/64"],
            "absent": ["::/3", "2000::/4", "3000::/4", "fc00::/7"],
        },
    ),
    Scenario(
        "openvpn-net30",
        "openvpn",
        "tun0",
        (
            "link add tun0 type dummy",
            "link set tun0 up",
            "addr add 10.8.0.6 peer 10.8.0.5 dev tun0",
        ),
        (
            Step(
                0,
                (
                    "route add 10.8.0.1/32 via 10.8.0.5 dev tun0",
                    "route add 10.8.0.0/24 via 10.8.0.5 dev tun0",
                    "route add 10.20.0.0/16 via 10.8.0.5 dev tun0",
                ),
            ),
            Step(10),
        ),
        expect={
            "final_networks": ["10.20.0.0/16"],
            "final_pool": ["10.8.0.0/24"],
            "absent": ["10.8.0.1/32", "10.8.0.5/32", "10.8.0.6/32"],
        },
    ),
    Scenario(
        "openvpn-pool",
        "openvpn",
        "tun0",
        PROFILES["openvpn"].setup,
        (Step(0, ("route add 10.20.0.0/16 via 10.8.0.1 dev tun0",)), Step(10)),
        expect={"final_networks": ["10.20.0.0/16"], "final_pool": ["10.8.0.0/24"]},
    ),
    Scenario(
        "fortinet-split",
        "fortinet",
        "ppp0",
        PROFILES["fortinet"].setup,
        (Step(0, PROFILES["fortinet"].offered), Step(10)),
        expect={
            "final_networks": ["10.30.0.0/16", "10.31.0.0/16", "192.0.2.128/25"],
            "absent": ["192.0.2.1/32", "10.212.134.200/32"],
            "final_pool": [],
        },
    ),
    Scenario(
        "azure-split",
        "azure",
        "tun0",
        PROFILES["azure"].setup,
        (Step(0, PROFILES["azure"].offered), Step(10)),
        expect={
            "final_networks": ["10.50.0.0/16", "10.51.0.0/16", "10.52.4.0/24"],
            "final_pool": ["172.16.201.0/24"],
        },
    ),
    Scenario(
        "pangolin-resources",
        "pangolin",
        "pangolin",
        PANGOLIN.setup,
        (
            Step(
                0,
                PANGOLIN.offered
                + (
                    f"route add 100.89.128.1/32 {PANGOLIN_SRC}",
                    f"route add 100.89.129.1/32 {PANGOLIN_SRC}",
                    f"route add 100.89.200.1/32 {PANGOLIN_SRC}",
                ),
                status=PANGOLIN_SERVER_STATUS,
            ),
            Step(10),
        ),
        dns_proxy=PANGOLIN.dns_proxy,
        expect={
            "final_networks": ["10.40.0.0/16", "10.41.0.0/16", "192.168.50.0/24"],
            "final_infrastructure": [
                "100.89.128.1/32",
                "100.89.129.1/32",
                "100.89.200.1/32",
                "100.96.128.0/24",
            ],
            "final_pool": ["100.90.128.0/24"],
            "absent": ["100.96.128.0/24"],
        },
    ),
    Scenario(
        "pangolin-utility-subnet",
        "pangolin",
        "pangolin",
        PANGOLIN.setup,
        (Step(0, PANGOLIN.offered[:1], status=PANGOLIN.status), Step(10)),
        dns_proxy=PANGOLIN.dns_proxy,
        expect={
            "final_networks": ["10.40.0.0/16"],
            "final_infrastructure": ["100.96.128.0/24"],
        },
    ),
    Scenario(
        "pangolin-runtime-change",
        "pangolin",
        "pangolin",
        PANGOLIN.setup + PANGOLIN.offered[:2],
        (
            Step(0, status=PANGOLIN.status),
            Step(10),
            Step(11, (f"route add 10.42.0.0/16 {PANGOLIN_SRC}",)),
            Step(21),
            Step(22, ("route del 10.42.0.0/16 dev pangolin",)),
            Step(32),
        ),
        dns_proxy=PANGOLIN.dns_proxy,
        expect={"ready_fingerprints": 2, "final_networks": ["10.40.0.0/16", "10.41.0.0/16"]},
    ),
    Scenario(
        "pangolin-exit-node-suppression",
        "pangolin",
        "pangolin",
        PANGOLIN.setup
        + PANGOLIN.offered
        + (f"route add 100.89.128.1/32 {PANGOLIN_SRC}",),
        (
            Step(0, status=PANGOLIN_SERVER_STATUS),
            Step(10),
            # disableRoutesAndAliasesOnExitNode: every resource and server route
            # goes while the exit node is active; the utility subnet stays.
            Step(
                11,
                (
                    "route del 10.40.0.0/16 dev pangolin",
                    "route del 10.41.0.0/16 dev pangolin",
                    "route del 192.168.50.0/24 dev pangolin",
                    "route del 100.89.128.1/32 dev pangolin",
                ),
            ),
            Step(21),
        ),
        dns_proxy=PANGOLIN.dns_proxy,
        expect={
            "ready_fingerprints": 2,
            "final_count": 0,
            "final_infrastructure": ["100.96.128.0/24"],
        },
    ),
    Scenario(
        "pangolin-gateway",
        "pangolin",
        "pangolin",
        PANGOLIN.setup + PANGOLIN.offered[:1],
        (
            Step(
                0,
                (
                    f"route add 0.0.0.0/1 {PANGOLIN_SRC}",
                    f"route add 128.0.0.0/1 {PANGOLIN_SRC}",
                ),
                status={**PANGOLIN.status, "gatewayActive": True},
            ),
            Step(10),
        ),
        dns_proxy=PANGOLIN.dns_proxy,
        expect={
            "full_tunnel": True,
            "final_networks": ["10.40.0.0/16"],
            "final_infrastructure": ["100.96.128.0/24"],
        },
    ),
)


def all_scenarios() -> dict[str, Scenario]:
    scenarios: dict[str, Scenario] = {}
    for scenario in SPECIFIC:
        scenarios[scenario.name] = scenario
    for profile in PROFILES.values():
        for build in (_progressive, _reconnect, _truncated, _endpoint):
            scenario = build(profile)
            scenarios[scenario.name] = scenario
    return scenarios


SCENARIOS = all_scenarios()


# ----------------------------------------------------------------------- helper


def _ip_batch(lines: tuple[str, ...]) -> None:
    if not lines:
        return
    result = subprocess.run(
        ["ip", "-batch", "-"],
        input="".join(line + "\n" for line in lines),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=HELPER_TIMEOUT,
    )
    if result.returncode != 0:
        raise RuntimeError(f"ip -batch failed: {result.stderr.strip()[:500]}")


def _remove_links() -> None:
    for link in LINKS:
        subprocess.run(
            ["ip", "link", "del", link],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


# The kernel creates these fallback devices in every new network namespace once
# their tunnel modules are loaded. They carry no route and are not ours to remove.
KERNEL_FALLBACK_DEVICES = frozenset(
    {
        "tunl0",
        "sit0",
        "ip6tnl0",
        "gre0",
        "gretap0",
        "erspan0",
        "ip_vti0",
        "ip6_vti0",
        "ip6gre0",
    }
)


def _only_isolated_links(present: set[str]) -> bool:
    return present <= {"lo", *LINKS, *KERNEL_FALLBACK_DEVICES}


def _direct_mode_is_safe() -> bool:
    """Refuse to touch a network namespace that is not a throwaway container's."""
    in_container = Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
    try:
        present = {entry.name for entry in Path("/sys/class/net").iterdir()}
    except OSError:
        return False
    return in_container and _only_isolated_links(present)


def run_scenario(scenario: Scenario) -> dict[str, Any]:
    """Drive one scenario in the current (isolated) network namespace."""
    from tunnelboard_tunnel_agent.offered_routes import OfferedRouteMonitor
    from tunnelboard_tunnel_agent.plugin import PluginContext
    from tunnelboard_tunnel_contract import AuthMethod, DriverConfig

    clock = {"now": 0.0}
    monitor = OfferedRouteMonitor(clock=lambda: clock["now"])
    plugin = None
    if scenario.driver == "pangolin":
        from tunnelboard_tunnel_pangolin.driver import PangolinPlugin

        plugin = PangolinPlugin(
            PluginContext(
                config=DriverConfig(
                    "pangolin",
                    "customer-a",
                    AuthMethod.DEVICE,
                    options={"endpoint": "https://pangolin.example"},
                ),
                log=lambda _line: None,
            )
        )
        plugin._dns_proxy = scenario.dns_proxy

    _ip_batch(scenario.setup)
    steps: list[dict[str, Any]] = []
    for step in scenario.steps:
        _ip_batch(step.commands)
        if plugin is not None and step.status is not KEEP:
            plugin._last_status = step.status
        clock["now"] = float(step.at)
        infrastructure = (
            plugin.infrastructure_networks()
            if plugin is not None and step.healthy
            else ()
        )
        document = monitor.update(
            interface=scenario.interface,
            healthy=step.healthy,
            running=step.running,
            infrastructure=infrastructure,
        )
        steps.append(
            {
                "at": step.at,
                "observation": monitor.summary().to_dict(),
                "routes": document.to_dict(),
            }
        )
    return {
        "scenario": scenario.name,
        "driver": scenario.driver,
        "interface": scenario.interface,
        "steps": steps,
    }


def helper_main(name: str) -> int:
    scenario = SCENARIOS[name]
    direct = os.environ.get(DIRECT_VARIABLE) == "1"
    if direct:
        if not _direct_mode_is_safe():
            print("direct mode is allowed only in a throwaway container", file=sys.stderr)
            return 3
        _remove_links()
    try:
        record = run_scenario(scenario)
    finally:
        if direct:
            _remove_links()
    print(json.dumps(record))
    return 0


# ---------------------------------------------------------------------- harness


def _unshare_prefix() -> list[str]:
    return ["unshare", "--user", "--map-root-user", "--net"]


def _availability() -> tuple[bool, str, list[str]]:
    """Return (available, reason, command prefix) for running the helper."""
    if os.environ.get(DIRECT_VARIABLE) == "1":
        if shutil.which("ip") is None:
            return False, "iproute2 is not installed", []
        return True, "", []
    if not sys.platform.startswith("linux"):
        return False, "network namespaces need Linux; use scripts/run-netns-tests.py", []
    for tool in ("ip", "unshare"):
        if shutil.which(tool) is None:
            return False, f"`{tool}` is not installed", []
    probe = subprocess.run(
        [*_unshare_prefix(), "ip", "link", "add", "probe0", "type", "dummy"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=HELPER_TIMEOUT,
    )
    if probe.returncode != 0:
        detail = probe.stderr.strip().splitlines()[-1:] or ["no detail"]
        return (
            False,
            "unprivileged user and network namespaces with dummy links are "
            f"unavailable: {detail[0][:200]}",
            [],
        )
    return True, "", _unshare_prefix()


_AVAILABILITY: tuple[bool, str, list[str]] | None = None


def availability() -> tuple[bool, str, list[str]]:
    global _AVAILABILITY
    if _AVAILABILITY is None:
        _AVAILABILITY = _availability()
    return _AVAILABILITY


def _ready_fingerprints(record: dict[str, Any]) -> list[str]:
    seen: list[str] = []
    for step in record["steps"]:
        digest = step["routes"]["sha256"]
        if step["routes"]["state"] == "ready" and digest not in seen:
            seen.append(digest)
    return seen


class RouteSyncNamespaceTest(unittest.TestCase):
    maxDiff = None

    def run_helper(self, name: str) -> dict[str, Any]:
        available, reason, prefix = availability()
        if not available:
            if os.environ.get(REQUIRE_VARIABLE) == "1":
                self.fail(f"{REQUIRE_VARIABLE}=1 but {reason}")
            self.skipTest(reason)
        result = subprocess.run(
            [*prefix, sys.executable, str(Path(__file__).resolve()), HELPER_FLAG, name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=HELPER_TIMEOUT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        return json.loads(result.stdout)

    def check(self, name: str) -> None:
        scenario = SCENARIOS[name]
        record = self.run_helper(name)

        for step in record["steps"]:
            OfferedRoutesSummary.from_dict(step["observation"])
            document = OfferedRoutesDocument.from_dict(step["routes"])
            self.assertEqual(document.summary().to_dict(), step["observation"])
        final = record["steps"][-1]["routes"]
        self.assertEqual(final["state"], "ready")
        expect = scenario.expect
        if "ready_fingerprints" in expect:
            self.assertEqual(len(_ready_fingerprints(record)), expect["ready_fingerprints"])
        if "final_count" in expect:
            self.assertEqual(final["count"], expect["final_count"])
        if "truncated" in expect:
            self.assertIs(final["truncated"], expect["truncated"])
            self.assertEqual(len(final["networks"]), MAX_OFFERED_NETWORKS)
        if "full_tunnel" in expect:
            self.assertIs(final["full_tunnel"], expect["full_tunnel"])
        for key in ("networks", "covered", "pool", "infrastructure"):
            if f"final_{key}" in expect:
                self.assertEqual(final[key], expect[f"final_{key}"])
        for value in expect.get("absent", ()):
            self.assertNotIn(value, final["networks"] + final["covered"])

        path = FIXTURES / f"{name}.json"
        rendered = json.dumps(record, indent=2) + "\n"
        if os.environ.get(UPDATE_VARIABLE) == "1":
            FIXTURES.mkdir(parents=True, exist_ok=True)
            path.write_text(rendered, encoding="utf-8")
            return
        self.assertTrue(
            path.is_file(),
            f"{path.name} is missing; regenerate with {UPDATE_VARIABLE}=1",
        )
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), record)

    def test_every_recording_belongs_to_a_scenario(self):
        if not FIXTURES.is_dir():
            self.skipTest("no recordings yet")
        recorded = {path.stem for path in FIXTURES.glob("*.json")}
        self.assertEqual(recorded - set(SCENARIOS), set())

    def test_direct_mode_ignores_kernel_fallback_devices_only(self):
        self.assertTrue(_only_isolated_links({"lo", "tunl0", "sit0", "ip6tnl0", "gre0"}))
        self.assertTrue(_only_isolated_links({"lo", "erspan0", "ip_vti0", "ip6gre0"}))
        self.assertFalse(_only_isolated_links({"lo", "en0"}))
        self.assertFalse(_only_isolated_links({"lo", "docker0", "tunl0"}))

    def test_every_driver_has_the_shared_scenarios(self):
        for driver in ("openvpn", "fortinet", "azure", "pangolin"):
            for suffix in ("progressive", "reconnect", "truncated", "endpoint-routes"):
                self.assertIn(f"{driver}-{suffix}", SCENARIOS)


def _add_scenario_tests() -> None:
    for name in SCENARIOS:
        def test(self, name=name):
            self.check(name)

        test.__name__ = "test_" + name.replace("-", "_")
        setattr(RouteSyncNamespaceTest, test.__name__, test)


_add_scenario_tests()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == HELPER_FLAG:
        raise SystemExit(helper_main(sys.argv[2]))
    unittest.main()
