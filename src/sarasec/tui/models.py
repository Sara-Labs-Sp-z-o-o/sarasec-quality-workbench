"""Presentation contracts; the backend integration will implement TargetSource."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Target:
    id: str
    name: str
    path: str


class TargetSource(Protocol):
    def list_targets(self) -> list[Target]:
        """Return configured targets, or raise an error if they cannot be loaded."""
        ...


class UnavailableTargetSource:
    """Represent the not-yet-integrated backend without inventing target data."""

    def list_targets(self) -> list[Target]:
        raise RuntimeError("Target registry is not available yet.")
