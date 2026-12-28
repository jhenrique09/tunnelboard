# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Preparing the virtual machine Podman runs in: rootful mode and kernel modules.

Podman on Windows and macOS runs containers inside a machine it manages. The mode is
a setting of that machine, which must be stopped to change it, so every container in
it stops too. Only an explicit operator action may do this.

On Windows that machine is a WSL distribution. The WSL kernel does not let a container
load a module by using it, so a driver that needs one has it loaded beforehand.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from typing import Any, Callable, Sequence

from .errors import TunnelBoardError
from .localization import Message
from .process import NOT_STARTED_EXIT_CODE, TIMEOUT_EXIT_CODE, hidden_window_options


MACHINE_QUERY_TIMEOUT = 30.0
MACHINE_STOP_TIMEOUT = 120.0
MACHINE_START_TIMEOUT = 300.0
MODULE_LOAD_TIMEOUT = 30.0

MachineRunner = Callable[[Sequence[str], float], subprocess.CompletedProcess[str]]


def run_machine_command(
    arguments: Sequence[str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Run one `podman machine` command, keeping its output in a file.

    Starting a machine leaves helper processes behind. One that inherited a pipe
    would keep it open, and reading that pipe to its end would never return.
    """
    command = list(arguments)
    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run(
                command,
                check=False,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                **hidden_window_options(),
            )
            returncode = result.returncode
        except subprocess.TimeoutExpired:
            returncode = TIMEOUT_EXIT_CODE
        except OSError as error:
            return subprocess.CompletedProcess(command, NOT_STARTED_EXIT_CODE, str(error), "")
        output.seek(0)
        text = output.read().decode("utf-8", "replace")
    return subprocess.CompletedProcess(command, returncode, text, "")


def _failed(detail: str) -> TunnelBoardError:
    return TunnelBoardError(
        detail, operator_message=Message("error.podman_rootful_failed", {})
    )


class PodmanMachine:
    """The machine the operator's Podman uses."""

    def __init__(self, executable: str, runner: MachineRunner = run_machine_command) -> None:
        self.executable = executable
        self.runner = runner

    def _run(self, *arguments: str, timeout: float) -> str:
        result = self.runner([self.executable, "machine", *arguments], timeout)
        if result.returncode != 0:
            raise _failed(
                f"podman machine {arguments[0]} failed ({result.returncode}): "
                f"{(result.stdout or '').strip()}"
            )
        return result.stdout or ""

    def name(self) -> str:
        """The running machine, or the default one when that does not single it out."""
        # `podman machine list` marks the default machine of older releases with "*".
        return self._selected()["Name"].rstrip("*")

    def _selected(self) -> dict[str, Any]:
        output = self._run("list", "--format", "json", timeout=MACHINE_QUERY_TIMEOUT)
        try:
            machines = json.loads(output)
        except json.JSONDecodeError as error:
            raise _failed("podman machine list returned invalid data") from error
        named = [
            item
            for item in (machines if isinstance(machines, list) else [])
            if isinstance(item, dict) and isinstance(item.get("Name"), str) and item["Name"]
        ]
        running = [item for item in named if item.get("Running") is True]
        selected = running if len(running) == 1 else [
            item for item in named if item.get("Default") is True
        ]
        if len(selected) != 1:
            # Podman may also reach a machine it does not manage, over SSH.
            raise TunnelBoardError(
                "no single Podman machine on this computer can be selected",
                operator_message=Message("error.podman_machine_unavailable", {}),
            )
        return selected[0]

    def load_wsl_modules(self, modules: Sequence[str]) -> None:
        """Load kernel modules in the machine when it is a WSL distribution.

        Loading one that is already there changes nothing. It stays until WSL stops,
        so this runs before every start rather than once.
        """
        machine = self._selected()
        if machine.get("VMType") != "wsl":
            return
        name = machine["Name"].rstrip("*")
        # Podman registers the distribution of a machine under this prefix.
        distribution = name if name.startswith("podman") else f"podman-{name}"
        result = self.runner(
            ["wsl.exe", "-d", distribution, "-u", "root", "--", "modprobe", "-a", *modules],
            MODULE_LOAD_TIMEOUT,
        )
        if result.returncode != 0:
            raise TunnelBoardError(
                f"could not load {', '.join(modules)} in WSL ({result.returncode}): "
                f"{(result.stdout or '').replace(chr(0), '').strip()}"
            )

    def enable_rootful(self, name: str) -> None:
        """Stop the machine, change its mode and start it again.

        The machine is started again even when the change fails, so a failed switch
        leaves the operator with the runtime they had.
        """
        try:
            self._run("stop", name, timeout=MACHINE_STOP_TIMEOUT)
            self._run("set", "--rootful=true", name, timeout=MACHINE_QUERY_TIMEOUT)
        except TunnelBoardError as error:
            try:
                self._run("start", name, timeout=MACHINE_START_TIMEOUT)
            except TunnelBoardError:
                pass
            raise error
        self._run("start", name, timeout=MACHINE_START_TIMEOUT)
