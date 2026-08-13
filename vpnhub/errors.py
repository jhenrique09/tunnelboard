"""Shared VPN Hub exceptions."""


class VpnHubError(RuntimeError):
    """An expected configuration or runtime error."""


class ServiceSetupError(VpnHubError):
    """A native service setup failed before the new configuration was applied."""


class RouteConflictError(VpnHubError):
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
