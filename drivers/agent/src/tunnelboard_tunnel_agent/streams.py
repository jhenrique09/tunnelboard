# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Teardown helpers shared by the agent's own listeners.

A listener that closes must not wait on a client, and must not serve a connection
it accepted just before closing. Both the SOCKS5 endpoint and the sign-in bridge
need exactly that, so it lives in one place.
"""

from __future__ import annotations

import asyncio


def abort_connection(writer: asyncio.StreamWriter) -> None:
    """Drop a connection immediately, without a graceful close."""
    transport = writer.transport
    if transport is not None and not transport.is_closing():
        transport.abort()


def abort_server_clients(server: asyncio.AbstractServer) -> None:
    """Abort every connection the server accepted, where the runtime allows it.

    `abort_clients()` exists from Python 3.13; earlier versions rely on the
    generation check and on cancelling the tracked sessions.
    """
    abort = getattr(server, "abort_clients", None)
    if abort is not None:
        abort()


async def cancel_sessions(sessions: set[asyncio.Task[None]]) -> None:
    pending = set(sessions)
    sessions.clear()
    for session in pending:
        session.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
