# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared TunnelBoard exceptions."""

from __future__ import annotations

from .localization import Message


class TunnelBoardError(RuntimeError):
    """An expected configuration or runtime error."""

    def __init__(self, detail: str = "", *, operator_message: Message | None = None) -> None:
        super().__init__(detail)
        self.operator_message = operator_message


class ServiceSetupError(TunnelBoardError):
    """A native service setup failed before the new configuration was applied.

    The detail is the installer's own output, which belongs in the application log
    and not in the interface, so the operator is told where to read it instead of
    being shown that the request "could not be completed".
    """

    def __init__(self, detail: str = "", *, operator_message: Message | None = None) -> None:
        super().__init__(
            detail,
            operator_message=operator_message or Message("error.service_setup_failed", {}),
        )


class RouteConflictError(TunnelBoardError):
    """A route overlaps another client's destination ownership."""

    def __init__(self, requested: str, owner: str, existing: str) -> None:
        super().__init__(
            f"route {requested} conflicts with {existing} owned by {owner}"
        )
        self.requested = requested
        self.owner = owner
        self.existing = existing

    def to_dict(self) -> dict[str, str]:
        return {
            "code": "route_conflict",
            "requested": self.requested,
            "owner": self.owner,
            "existing": self.existing,
        }


class RouteReviewStaleError(TunnelBoardError):
    """The reviewed revision or active interruption set changed before apply."""

    def __init__(self) -> None:
        super().__init__(
            "route review is stale",
            operator_message=Message("error.route_review_stale", {}),
        )

    def to_dict(self) -> dict[str, object]:
        return {"code": "error.route_review_stale", "arguments": {}}


class RouteSyncStaleError(RouteReviewStaleError):
    """The VPN offer or the saved routes changed between review and save."""

    def __init__(self) -> None:
        TunnelBoardError.__init__(
            self,
            "The VPN networks or your routes changed while you were reviewing",
            operator_message=Message("error.route_sync_stale", {}),
        )

    def to_dict(self) -> dict[str, object]:
        return {"code": "error.route_sync_stale", "arguments": {}}


class RouteSyncRejectedError(TunnelBoardError):
    """A synchronization request that would touch a manual route or an unknown row."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            detail, operator_message=Message("error.route_sync_rejected", {})
        )


class OrganizationConflictError(TunnelBoardError):
    """An organization write used an obsolete optimistic revision."""

    def __init__(self, revision: str) -> None:
        super().__init__("connection organization changed before this update")
        self.revision = revision

    def to_dict(self) -> dict[str, object]:
        return {
            "code": "error.organization_conflict",
            "arguments": {"revision": self.revision},
        }
