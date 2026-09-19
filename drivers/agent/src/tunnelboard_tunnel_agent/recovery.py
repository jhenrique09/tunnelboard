# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Preserve native reconnect loops and pace recoverable process restarts."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import replace

from tunnelboard_tunnel_contract import ErrorCode, TunnelState

from .plugin import VendorState


class SessionRecovery:
    """Retry only after a successful connection, with no background task."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.established = False
        self.stopped = False
        self._retry_at: float | None = None
        self._delay = 5.0
        self._native_since: float | None = None
        self._nudged = False

    def stop(self) -> None:
        self.stopped = True
        self._reset()

    def _reset(self) -> None:
        self._retry_at = None
        self._delay = 5.0
        self._native_since = None
        self._nudged = False

    async def observe(
        self,
        state: VendorState,
        *,
        reusable: bool,
        native_retry: bool,
        recover: Callable[[], Awaitable[bool]],
    ) -> VendorState:
        if self.stopped:
            return VendorState(TunnelState.STOPPED)
        if state.state is TunnelState.CONNECTED:
            self.established = True
            self._reset()
            return state
        transient = state.state in {TunnelState.CONNECTING, TunnelState.DEGRADED} or (
            state.state is TunnelState.FAILED
            and state.error_code in {
                ErrorCode.ENDPOINT_UNREACHABLE, ErrorCode.VENDOR_PROCESS_FAILED,
            }
        )
        if not self.established or not reusable or not transient or state.challenge:
            self._reset()
            return state

        now = self.clock()
        if native_retry:
            # Let the vendor retain its own retry timing and session. A live client
            # that still reports connected can need one explicit recovery signal.
            self._retry_at = None
            if self._native_since is None:
                self._native_since = now
            if not self._nudged and now - self._native_since >= 15:
                self._nudged = True
                await recover()
        else:
            self._native_since = None
            self._nudged = False
            if self._retry_at is None:
                self._retry_at = now + self._delay
            elif now >= self._retry_at:
                started = await recover()
                self._delay = min(self._delay * 2, 60.0)
                self._retry_at = None if started else self.clock() + self._delay
        if self.stopped:
            return VendorState(TunnelState.STOPPED)
        return replace(
            state,
            state=TunnelState.CONNECTING,
            error_code=ErrorCode.NONE,
            message_code="driver.state.reconnecting",
            message_arguments={},
            retrying=True,
        )
