# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Switching the Podman machine to rootful mode, and the connections around it."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tunnelboard.application import TunnelBoardApplication
from tunnelboard.errors import TunnelBoardError
from tunnelboard.operations import OperationExecutor, OperationStore
from tunnelboard.podman_machine import PodmanMachine, run_machine_command
from tunnelboard.runtime import RuntimeAdapter


def empty_configuration():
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
        "clients": [],
    }


def machine(name, *, default=False, running=False):
    return {"Name": name, "Default": default, "Running": running}


class MachineRunner:
    def __init__(self, machines=(), failing=()):
        self.machines = list(machines)
        self.failing = set(failing)
        self.calls = []

    def __call__(self, arguments, timeout):
        self.calls.append(list(arguments[2:]))
        if arguments[2] in self.failing:
            return subprocess.CompletedProcess(arguments, 125, "Error: refused", "")
        output = json.dumps(self.machines) if arguments[2] == "list" else ""
        return subprocess.CompletedProcess(arguments, 0, output, "")


class PodmanMachineTestCase(unittest.TestCase):
    def test_the_running_machine_is_chosen_before_the_default_one(self):
        runner = MachineRunner([machine("first", default=True), machine("second", running=True)])
        self.assertEqual(PodmanMachine("podman", runner).name(), "second")
        runner = MachineRunner([machine("first*", default=True), machine("second")])
        self.assertEqual(PodmanMachine("podman", runner).name(), "first")

    def test_a_podman_without_its_own_machine_is_refused(self):
        with self.assertRaises(TunnelBoardError) as raised:
            PodmanMachine("podman", MachineRunner()).name()
        self.assertEqual(
            raised.exception.operator_message.code, "error.podman_machine_unavailable"
        )

    def test_the_machine_is_stopped_changed_and_started(self):
        runner = MachineRunner()
        PodmanMachine("podman", runner).enable_rootful("default")
        self.assertEqual(
            runner.calls,
            [["stop", "default"], ["set", "--rootful=true", "default"], ["start", "default"]],
        )

    def test_a_machine_that_cannot_be_changed_is_started_again(self):
        runner = MachineRunner(failing={"set"})
        with self.assertRaises(TunnelBoardError) as raised:
            PodmanMachine("podman", runner).enable_rootful("default")
        self.assertEqual(runner.calls[-1], ["start", "default"])
        self.assertEqual(raised.exception.operator_message.code, "error.podman_rootful_failed")

    def test_a_helper_left_running_does_not_hold_the_command(self):
        script = (
            "import subprocess, sys; print('started', flush=True); "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'])"
        )
        result = run_machine_command([sys.executable, "-c", script], 4)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "started")


class WslModulesTestCase(unittest.TestCase):
    def load(self, vm_type, name="default", returncode=0):
        listed = json.dumps([{**machine(name, running=True), "VMType": vm_type}])
        calls = []

        def runner(arguments, _timeout):
            calls.append(list(arguments))
            if arguments[0] == "podman":
                return subprocess.CompletedProcess(arguments, 0, listed, "")
            return subprocess.CompletedProcess(arguments, returncode, "not found", "")

        PodmanMachine("podman", runner).load_wsl_modules(("ppp_async",))
        return calls[1:]

    def test_modules_are_loaded_in_the_distribution_of_the_machine(self):
        for name, distribution in (
            ("podman-machine-default", "podman-machine-default"),
            ("work", "podman-work"),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    self.load("wsl", name),
                    [["wsl.exe", "-d", distribution, "-u", "root", "--",
                      "modprobe", "-a", "ppp_async"]],
                )

    def test_a_machine_with_its_own_kernel_is_left_alone(self):
        self.assertEqual(self.load("hyperv"), [])

    def test_a_module_that_cannot_be_loaded_is_reported(self):
        with self.assertRaisesRegex(TunnelBoardError, "ppp_async"):
            self.load("wsl", returncode=1)


class EnableRootfulTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        config = root / "clients.json"
        document = empty_configuration()
        document["clients"] = [
            {
                "name": name, "index": index, "driver": "openvpn", "config": f"{name}.ovpn",
                "routes": [], "internal_dns": None, "test_hosts": [], "databases": [],
            }
            for index, name in enumerate(("customer-a", "customer-b"), start=1)
        ]
        config.write_text(json.dumps(document), encoding="utf-8")
        self.executor = OperationExecutor(
            OperationStore(root / "data/tunnelboard.sqlite3"), max_workers=1
        )
        self.addCleanup(self.executor.shutdown)
        self.events = []
        self.rootless = True
        self.remote = True
        events = self.events

        class Containers:
            def running_names(self, _settings, _clients):
                return ("customer-a",)

            def stop_named_many(self, _settings, clients):
                events.append(("stop", [client.name for client in clients]))

            def wait_stopped(self, _settings, _clients):
                events.append(("stopped",))

            def invalidate_runtime_cache(self):
                pass

        self.application = TunnelBoardApplication(
            config, operation_executor=self.executor, container_service=Containers()
        )
        self.application.runtime_resolver = lambda _preference: RuntimeAdapter(
            "podman", "podman", "podman-remote", rootless=self.rootless, remote=self.remote
        )
        self.application._recreate_existing_connection = (
            lambda _settings, client, _update: events.append(("start", client.name))
        )

    def switch(self, *, failure=None):
        def enable_rootful(name):
            self.events.append(("rootful", name))
            if failure is not None:
                raise failure
            self.rootless = False

        self.application.podman_machine_factory = lambda _executable: SimpleNamespace(
            name=lambda: "default", enable_rootful=enable_rootful
        )
        self.application.system_podman_enabler = lambda: enable_rootful("system")
        identifier = self.application.enable_rootful_podman()["operation"]["id"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            operation = self.executor.store.get(identifier)
            if operation.status in {"succeeded", "failed"} and not self.application._operations_running:
                return operation
            time.sleep(0.01)
        self.fail("the operation did not settle")

    def test_active_connections_are_stopped_first_and_started_again(self):
        operation = self.switch()
        self.assertEqual(operation.status, "succeeded")
        self.assertEqual(
            self.events,
            [("stop", ["customer-a"]), ("stopped",), ("rootful", "default"), ("start", "customer-a")],
        )
        self.assertEqual(operation.result["restarted_connections"], 1)
        self.assertEqual(self.application._operation_claims, {})

    def test_a_failed_switch_still_starts_the_connections_again(self):
        with patch("tunnelboard.operations.report_exception"):
            operation = self.switch(failure=TunnelBoardError("refused"))
        self.assertEqual(operation.status, "failed")
        self.assertEqual(self.events[-1], ("start", "customer-a"))
        self.assertEqual(self.application._operation_claims, {})

    def test_a_linux_host_gets_a_rootful_service_instead_of_a_machine_change(self):
        self.remote = False
        self.application.system = "Linux"
        operation = self.switch()
        self.assertEqual(operation.status, "succeeded")
        self.assertEqual(
            self.events,
            [("stop", ["customer-a"]), ("stopped",), ("rootful", "system"), ("start", "customer-a")],
        )
        self.assertTrue(operation.result["changed"])

    def test_a_refused_authorization_starts_the_connections_where_they_were(self):
        self.remote = False
        self.application.system = "Linux"
        with patch("tunnelboard.operations.report_exception"):
            operation = self.switch(failure=TunnelBoardError("dismissed"))
        self.assertEqual(operation.status, "failed")
        self.assertEqual(self.events[-1], ("start", "customer-a"))

    def test_a_rootless_engine_that_cannot_be_switched_is_left_alone(self):
        self.remote = False
        self.application.system = "Darwin"
        operation = self.switch()
        self.assertFalse(operation.result["changed"])
        self.assertEqual(self.events, [])

    def test_a_rootful_runtime_is_left_alone(self):
        self.rootless = False
        operation = self.switch()
        self.assertEqual(operation.status, "succeeded")
        self.assertFalse(operation.result["changed"])
        self.assertEqual(self.events, [])

    def test_it_is_refused_while_a_connection_is_busy(self):
        self.application._claim_operation("connection:customer-b", False)
        with self.assertRaises(TunnelBoardError) as raised:
            self.application.enable_rootful_podman()
        self.assertEqual(
            raised.exception.operator_message.code, "error.operation_in_progress"
        )
        self.assertEqual(self.application._operation_claims, {"connection:customer-b": ["shared"]})


if __name__ == "__main__":
    unittest.main()
