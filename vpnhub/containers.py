"""Container lifecycle operations behind the selected runtime adapter."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Callable, Sequence

from .core import Client, Settings, compose_path, socket_reachable
from .errors import VpnHubError
from .runtime import RuntimeAdapter, resolve_runtime


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def run_command(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(arguments),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as error:
        return subprocess.CompletedProcess(arguments, 127, "", str(error))


class ContainerService:
    def __init__(
        self,
        runner: Runner = run_command,
        runtime_resolver: Callable[[str], RuntimeAdapter] = resolve_runtime,
    ) -> None:
        self.runner = runner
        self.runtime_resolver = runtime_resolver

    def start(self, settings: Settings, client: Client) -> None:
        runtime = self.runtime_resolver(settings.container_runtime)
        compose = compose_path(settings, client)
        if not compose.is_file():
            raise VpnHubError(f"generated Compose file not found: {compose}")
        command = runtime.compose_command(f"vpnhub-{client.name}", compose)
        command.extend(["up", "--detach", "--remove-orphans"])
        result = self.runner(command)
        if result.returncode != 0:
            raise VpnHubError((result.stderr or result.stdout or "container start failed").strip())

    def wait_ready(
        self,
        settings: Settings,
        client: Client,
        timeout: float = 90,
        interval: float = 1,
    ) -> dict[str, object]:
        runtime = self.runtime_resolver(settings.container_runtime)
        deadline = time.monotonic() + timeout
        last_state: dict[str, object] = {}
        while time.monotonic() < deadline:
            result = self.runner(runtime.inspect_command(f"vpnhub-{client.name}"))
            if result.returncode == 0:
                try:
                    last_state = json.loads(result.stdout)
                except json.JSONDecodeError:
                    last_state = {}
                health = last_state.get("Health")
                health_status = health.get("Status") if isinstance(health, dict) else None
                running = last_state.get("Running") is True
                if running and health_status in {None, "healthy"} and socket_reachable(
                    "127.0.0.1", client.socks_port
                ):
                    return last_state
                if last_state.get("Status") in {"exited", "dead"}:
                    raise VpnHubError(
                        f"container stopped before becoming ready: {last_state.get('Status')}"
                    )
            time.sleep(interval)
        raise VpnHubError(
            f"container did not expose SOCKS on 127.0.0.1:{client.socks_port} "
            f"within {timeout:.0f} seconds"
        )

    def remove(self, settings: Settings, client: Client) -> None:
        runtime = self.runtime_resolver(settings.container_runtime)
        command = runtime.compose_command(
            f"vpnhub-{client.name}", compose_path(settings, client)
        )
        command.extend(["down", "--remove-orphans"])
        result = self.runner(command)
        if result.returncode != 0:
            raise VpnHubError((result.stderr or result.stdout or "container removal failed").strip())
