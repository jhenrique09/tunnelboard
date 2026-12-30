# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""`tunnelboard-driver`: the versioned command surface the host adapter invokes.

Every subcommand is called as an argument array through the container runtime
adapter, never as a shell string. `serve` is the container's main process; the
others are short-lived and reach it over the control socket.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import functools
import json
import signal
import sys

try:
    import resource
except ImportError:  # pragma: no cover - not available off POSIX
    resource = None  # type: ignore[assignment]
from pathlib import Path

from tunnelboard_tunnel_contract import (
    COMMAND_AUTH_CANCEL,
    COMMAND_AUTH_SUBMIT,
    COMMAND_CAPABILITIES,
    COMMAND_HEALTH,
    COMMAND_ROUTES,
    COMMAND_SERVE,
    COMMAND_STATUS,
    COMMAND_STOP,
    CONFIG_MOUNT,
    CONTROL_SOCKET,
    ContractError,
    DriverConfig,
    OfferedRoutesDocument,
)

from .agent import DriverAgent
from .control import ControlError, request
from .dns_hook import reset_resolver, runtime_resolver, tunnel_domains
from .registry import RegistryError, resolve, sole


DEFAULT_CONFIG = f"{CONFIG_MOUNT}/driver.json"
MAX_RESPONSE_FIELDS = 8
MAX_RESPONSE_BYTES = 32 * 1024

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_UNAVAILABLE = 2
# Each relayed SOCKS5 session holds two descriptors. Container runtimes commonly
# start PID 1 with a soft limit of 1024 and a much higher hard limit.
OPEN_FILE_TARGET = 65536


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tunnelboard-driver",
        description="Run and inspect one TunnelBoard tunnel driver inside its container.",
    )
    parser.add_argument("--socket", default=CONTROL_SOCKET, help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)

    serve = commands.add_parser(COMMAND_SERVE, help="run the driver (container main process)")
    serve.add_argument("--config", type=Path, default=Path(DEFAULT_CONFIG))

    capabilities = commands.add_parser(
        COMMAND_CAPABILITIES, help="print what this image's driver can do"
    )
    capabilities.add_argument("--json", action="store_true", default=True)

    status = commands.add_parser(COMMAND_STATUS, help="print the current observation")
    status.add_argument("--json", action="store_true", default=True)

    commands.add_parser(COMMAND_HEALTH, help="container health check")

    routes = commands.add_parser(
        COMMAND_ROUTES, help="print the networks offered through the tunnel"
    )
    routes.add_argument("--json", action="store_true", default=True)

    submit = commands.add_parser(
        COMMAND_AUTH_SUBMIT,
        help="answer the active challenge; the response is read from stdin",
    )
    submit.add_argument("--challenge", required=True)

    cancel = commands.add_parser(COMMAND_AUTH_CANCEL, help="abandon the active challenge")
    cancel.add_argument("--challenge", required=True)

    commands.add_parser(COMMAND_STOP, help="stop the driver and close the endpoint")
    return parser


def _fail(message_code: str, exit_code: int = EXIT_ERROR) -> int:
    print(
        json.dumps({"code": message_code, "arguments": {}}),
        file=sys.stderr,
    )
    return exit_code


def load_config(path: Path) -> DriverConfig:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ContractError(f"driver configuration not found at {path}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ContractError(f"driver configuration is not valid JSON: {error}") from error
    return DriverConfig.from_dict(document)


def read_response_fields() -> dict[str, str]:
    """Read the operator's answer from stdin, never from an argument.

    An argument list is world-readable through `/proc` and lands in every
    diagnostic that records a command line; stdin does neither.
    """
    raw = sys.stdin.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ContractError("the authentication response is too large")
    if not raw.strip():
        raise ContractError("no authentication response was provided on stdin")
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ContractError("the authentication response is not valid JSON") from error
    if not isinstance(document, dict) or not document:
        raise ContractError("the authentication response must be a non-empty object")
    if len(document) > MAX_RESPONSE_FIELDS:
        raise ContractError("the authentication response has too many fields")
    fields: dict[str, str] = {}
    for name, value in document.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise ContractError("the authentication response must map strings to strings")
        fields[name] = value
    return fields


def raise_open_file_limit() -> None:
    """Raise the soft descriptor limit towards the hard one. Best effort."""
    if resource is None:
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = OPEN_FILE_TARGET if hard == resource.RLIM_INFINITY else min(OPEN_FILE_TARGET, hard)
        if soft != resource.RLIM_INFINITY and soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (OSError, ValueError):
        pass


async def serve(config_path: Path) -> int:
    raise_open_file_limit()
    config = load_config(config_path)
    plugin_class = resolve(config.kind)
    # Before the agent installs its policy, which would also block the probe.
    resolver = runtime_resolver()
    agent = DriverAgent(
        config,
        plugin_class,
        resolver_reset=functools.partial(reset_resolver, server=resolver),
        runtime_resolver=resolver,
        tunnel_domains=tunnel_domains,
    )
    loop = asyncio.get_running_loop()
    for number in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(number, agent.request_stop)
    return await agent.run()


def command_capabilities() -> int:
    print(json.dumps(sole().declared_capabilities().to_dict(), ensure_ascii=False))
    return EXIT_OK


def command_status(socket_path: str) -> int:
    response = request({"command": "status"}, path=socket_path)
    if not response.get("ok"):
        return _fail(str(response.get("code", "control.status.unavailable")))
    print(json.dumps(response["observation"], ensure_ascii=False))
    return EXIT_OK


def command_routes(socket_path: str) -> int:
    """Print the bounded routes-1 document. No arguments, no stdin.

    The document is validated again before it leaves the container, so a host
    never receives a list the contract would refuse.
    """
    response = request({"command": COMMAND_ROUTES}, path=socket_path)
    if not response.get("ok"):
        return _fail(str(response.get("code", "control.routes.unavailable")))
    try:
        document = OfferedRoutesDocument.from_dict(response.get("routes"))
    except ContractError:
        return _fail("control.routes.invalid")
    print(json.dumps(document.to_dict(), ensure_ascii=False))
    return EXIT_OK


def command_health(socket_path: str) -> int:
    try:
        response = request({"command": "health"}, path=socket_path)
    except ControlError:
        # The driver is not answering at all. Docker reserves health check status
        # 2, so this is reported as unhealthy; `status` still tells the two apart.
        return EXIT_ERROR
    return EXIT_OK if response.get("healthy") is True else EXIT_ERROR


def command_auth_submit(socket_path: str, challenge_id: str) -> int:
    fields = read_response_fields()
    response = request(
        {
            "command": "auth-submit",
            "response": {"challenge_id": challenge_id, "fields": fields},
        },
        path=socket_path,
    )
    # The response body is never echoed back, here or anywhere else.
    del fields
    if not response.get("ok"):
        return _fail(str(response.get("code", "control.auth.rejected")))
    print(json.dumps({"accepted": True}))
    return EXIT_OK


def command_auth_cancel(socket_path: str, challenge_id: str) -> int:
    response = request(
        {"command": "auth-cancel", "challenge_id": challenge_id}, path=socket_path
    )
    if not response.get("ok"):
        return _fail(str(response.get("code", "control.auth.cancel_failed")))
    print(json.dumps({"cancelled": True}))
    return EXIT_OK


def command_stop(socket_path: str) -> int:
    response = request({"command": "stop"}, path=socket_path)
    if not response.get("ok"):
        return _fail(str(response.get("code", "control.stop.rejected")))
    print(json.dumps({"stopping": True}))
    return EXIT_OK


def main(arguments: list[str] | None = None) -> int:
    options = build_parser().parse_args(arguments)
    try:
        if options.command == COMMAND_SERVE:
            return asyncio.run(serve(options.config))
        if options.command == COMMAND_CAPABILITIES:
            return command_capabilities()
        if options.command == COMMAND_STATUS:
            return command_status(options.socket)
        if options.command == COMMAND_HEALTH:
            return command_health(options.socket)
        if options.command == COMMAND_ROUTES:
            return command_routes(options.socket)
        if options.command == COMMAND_AUTH_SUBMIT:
            return command_auth_submit(options.socket, options.challenge)
        if options.command == COMMAND_AUTH_CANCEL:
            return command_auth_cancel(options.socket, options.challenge)
        if options.command == COMMAND_STOP:
            return command_stop(options.socket)
    except (ContractError, RegistryError):
        return _fail("driver.error.config_invalid")
    except ControlError:
        return _fail("control.socket.unavailable", EXIT_UNAVAILABLE)
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        return 130
    return _fail("control.command.unknown")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
