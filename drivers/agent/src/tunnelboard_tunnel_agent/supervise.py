# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Asynchronous supervision of the vendor process a plugin drives.

Vendor binaries are invoked as argument arrays, never through a shell, and their
output is treated as diagnostics rather than as a control protocol. Every wait has
a bound and every child is reaped, because the agent is PID 1 in its container.
"""

from __future__ import annotations

import asyncio
import os
import signal
import time
from typing import Awaitable, Callable, Mapping, Sequence

from .redact import redact_line


LineHandler = Callable[[str], None | Awaitable[None]]
RawLineHandler = Callable[[str], None | Awaitable[None]]
TERMINATE_GRACE = 10.0
# How long an exit waits for its last output to be classified before it is
# reported. A helper that inherited stdout can hold the pipe open, so this is
# bounded rather than waiting for EOF.
DRAIN_GRACE = 2.0


class ProcessError(RuntimeError):
    """The vendor process could not be started."""


class SupervisedProcess:
    """One vendor process, its output pumps, and a bounded shutdown."""

    def __init__(
        self,
        arguments: Sequence[str],
        *,
        on_line: LineHandler | None = None,
        on_raw_line: RawLineHandler | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        pass_fds: Sequence[int] = (),
    ) -> None:
        if not arguments:
            raise ProcessError("a vendor command needs at least one argument")
        self.arguments = list(arguments)
        self._on_line = on_line
        self._on_raw_line = on_raw_line
        self._env = dict(env) if env is not None else None
        self._cwd = cwd
        self._pass_fds = tuple(pass_fds)
        self._process: asyncio.subprocess.Process | None = None
        self._pumps: list[asyncio.Task[None]] = []
        self._stdin_closed = False
        self._exited_at: float | None = None

    @property
    def pid(self) -> int | None:
        return self._process.pid if self._process else None

    @property
    def running(self) -> bool:
        """Whether the process is alive, or its final output is still being read.

        A vendor's last lines usually say why it exited. Reporting the exit only
        once they have been handled lets a plugin classify the failure from them
        instead of reporting a generic process failure first.
        """
        if self._process is None:
            return False
        if self._process.returncode is None:
            return True
        if all(pump.done() for pump in self._pumps):
            return False
        now = time.monotonic()
        if self._exited_at is None:
            self._exited_at = now
        return now - self._exited_at < DRAIN_GRACE

    @property
    def returncode(self) -> int | None:
        return self._process.returncode if self._process else None

    async def start(self) -> None:
        try:
            self._process = await asyncio.create_subprocess_exec(
                *self.arguments,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=self._env,
                cwd=self._cwd,
                pass_fds=self._pass_fds,
                # Its own process group, so terminating the vendor client also
                # terminates whatever it spawned (pppd, backend services).
                start_new_session=True,
            )
        except (OSError, ValueError) as error:
            raise ProcessError(
                f"could not start {self.arguments[0]}: {redact_line(str(error))}"
            ) from error
        if self._process.stdout is not None:
            self._pumps.append(asyncio.create_task(self._pump(self._process.stdout)))

    async def write_secret(self, value: str, *, close: bool = True) -> None:
        """Deliver a credential on stdin, and by default close it immediately.

        stdin, not argv: an argument list is visible in `/proc` to anything that can
        read it, and it ends up in every diagnostic that records a command line.

        `close=False` keeps the pipe open for a client that prompts again later,
        such as one asking for a token after the password.
        """
        if self._process is None or self._process.stdin is None:
            raise ProcessError("the vendor process has no open standard input")
        if self._stdin_closed:
            raise ProcessError("the vendor process already consumed its input")
        self._process.stdin.write(value.encode("utf-8"))
        await self._process.stdin.drain()
        if close:
            self.close_stdin()

    def close_stdin(self) -> None:
        if self._process is not None and self._process.stdin is not None:
            if not self._stdin_closed:
                self._stdin_closed = True
                try:
                    self._process.stdin.close()
                except (OSError, RuntimeError):
                    pass

    async def wait(self, timeout: float | None = None) -> int:
        if self._process is None:
            raise ProcessError("the vendor process was never started")
        if timeout is None:
            return await self._process.wait()
        return await asyncio.wait_for(self._process.wait(), timeout)

    async def stop(self, grace: float = TERMINATE_GRACE) -> int | None:
        """Terminate the process group, escalate on timeout, then reap the pumps."""
        process = self._process
        if process is None:
            return None
        if process.returncode is None:
            self._signal_group(signal.SIGTERM)
            try:
                await asyncio.wait_for(process.wait(), grace)
            except asyncio.TimeoutError:
                self._signal_group(signal.SIGKILL)
                try:
                    await asyncio.wait_for(process.wait(), grace)
                except asyncio.TimeoutError:  # pragma: no cover - unkillable child
                    pass
        for pump in self._pumps:
            pump.cancel()
        if self._pumps:
            await asyncio.gather(*self._pumps, return_exceptions=True)
        self._pumps.clear()
        return process.returncode

    def _signal_group(self, number: int) -> None:
        process = self._process
        if process is None or process.returncode is not None:
            return
        try:
            os.killpg(os.getpgid(process.pid), number)
        except (ProcessLookupError, PermissionError, OSError):
            # The group is already gone, or we are not allowed to signal it; fall
            # back to the direct child so shutdown still makes progress.
            try:
                process.send_signal(number)
            except (ProcessLookupError, OSError):
                pass

    async def _pump(self, stream: asyncio.StreamReader) -> None:
        while True:
            try:
                raw = await stream.readline()
            except (asyncio.LimitOverrunError, ValueError):
                # A pathologically long line is diagnostics, not control data.
                continue
            except asyncio.IncompleteReadError:
                return
            if not raw:
                return
            decoded = raw.decode("utf-8", "replace")
            # A vendor plugin may need to recognize one tightly constrained value
            # before generic opaque-blob redaction, such as a public certificate
            # fingerprint. Raw text stays inside the driver boundary and is never
            # logged by this supervisor.
            if self._on_raw_line is not None:
                await _call_handler(self._on_raw_line, decoded.rstrip("\r\n"))
            line = redact_line(decoded)
            if not line or self._on_line is None:
                continue
            await _call_handler(self._on_line, line)


async def _call_handler(handler: LineHandler, line: str) -> None:
    """Run one output handler without letting its failure stop the pump.

    A pump that stops leaves the vendor's stdout unread, and a vendor that fills
    the pipe blocks on its next write, which looks like a hung tunnel.
    """
    try:
        result = handler(line)
        if asyncio.iscoroutine(result):
            await result
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - diagnostics must not stall the vendor
        pass


async def reap_orphans() -> None:
    """Reap any process reparented to the agent, which runs as PID 1.

    Without this a forked vendor helper becomes a zombie and, as the FortiClient
    spike found the hard way, a session bus daemon that looks alive is not.
    """
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return
