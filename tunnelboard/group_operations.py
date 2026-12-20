# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Sequential connection group lifecycle coordination."""

from __future__ import annotations

from typing import Any, Callable, Iterable

from .errors import operator_message_of

# Operator messages that mean the sign-in was not completed, rather than that
# the connection failed.
AUTHENTICATION_ENDED_CODES = frozenset(
    {"driver.error.auth_timeout", "driver.error.auth_cancelled"}
)


class ConnectionGroupCoordinator:
    """Run a bounded group operation while exposing one member challenge at a time."""

    def __init__(
        self,
        *,
        start: Callable[[Any, Any, Any], None],
        stop: Callable[[Any, Any], None],
        restart: Callable[[Any, Any, Any], None],
        cleanup: Callable[[Any, Any], None],
        running: Callable[[Any, tuple[Any, ...]], Iterable[str]] | None = None,
    ) -> None:
        self.start = start
        self.stop = stop
        self.restart = restart
        self.cleanup = cleanup
        self.running = running

    def _running_names(self, settings: Any, members: tuple[Any, ...]) -> set[str] | None:
        if self.running is None:
            return None
        try:
            return set(self.running(settings, members))
        except Exception:
            # Unknown state skips nothing.
            return None

    def run(self, settings: Any, members: Iterable[Any], action: str, update) -> dict[str, object]:
        selected = tuple(members)
        outcomes: list[dict[str, object]] = []
        running = (
            self._running_names(settings, selected) if action in {"start", "stop"} else None
        )
        for position, member in enumerate(selected, start=1):
            update(
                f"{action}_member",
                f"operation.group.{action}",
                {"position": position, "total": len(selected)},
            )
            if running is not None and (member.name in running) == (action == "start"):
                # Already in the requested state: nothing to start or stop.
                outcomes.append({"connection": member.name, "status": "skipped"})
                continue
            try:
                if action == "start":
                    self.start(settings, member, update)
                elif action == "restart":
                    self.restart(settings, member, update)
                else:
                    self.stop(settings, member)
                outcomes.append({"connection": member.name, "status": "succeeded"})
            except Exception as error:
                operator_message = operator_message_of(error)
                status = (
                    "authentication_cancelled"
                    if operator_message is not None
                    and operator_message.code in AUTHENTICATION_ENDED_CODES
                    else "failed"
                )
                outcomes.append({"connection": member.name, "status": status})
                if action in {"start", "restart"}:
                    try:
                        self.cleanup(settings, member)
                    except Exception:
                        pass
        counts = {
            key: sum(item["status"] == key for item in outcomes)
            for key in ("succeeded", "failed", "skipped", "authentication_cancelled")
        }
        return {
            "action": action,
            "outcomes": outcomes[:256],
            "total": len(outcomes),
            "truncated": max(0, len(outcomes) - 256),
            "counts": counts,
            "partial_failure": counts["failed"] > 0 or counts["authentication_cancelled"] > 0,
        }
