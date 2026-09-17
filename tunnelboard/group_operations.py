# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Sequential connection group lifecycle coordination."""

from __future__ import annotations

from typing import Any, Callable, Iterable


class ConnectionGroupCoordinator:
    """Run a bounded group operation while exposing one member challenge at a time."""

    def __init__(
        self,
        *,
        start: Callable[[Any, Any, Any], None],
        stop: Callable[[Any, Any], None],
        restart: Callable[[Any, Any, Any], None],
        cleanup: Callable[[Any, Any], None],
    ) -> None:
        self.start = start
        self.stop = stop
        self.restart = restart
        self.cleanup = cleanup

    def run(self, settings: Any, members: Iterable[Any], action: str, update) -> dict[str, object]:
        selected = tuple(members)
        outcomes: list[dict[str, object]] = []
        for position, member in enumerate(selected, start=1):
            update(
                f"{action}_member",
                f"operation.group.{action}",
                {"position": position, "total": len(selected)},
            )
            try:
                if action == "start":
                    self.start(settings, member, update)
                elif action == "restart":
                    self.restart(settings, member, update)
                else:
                    self.stop(settings, member)
                outcomes.append({"connection": member.name, "status": "succeeded"})
            except Exception as error:
                status = (
                    "authentication_cancelled"
                    if "cancel" in str(error).casefold() or "expired" in str(error).casefold()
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
