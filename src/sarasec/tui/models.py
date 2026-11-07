"""Read target data through the shared backend registry and manifest loader."""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from sarasec.config.loader import ConfigError, load_manifest
from sarasec.core.store import Store


@dataclass(frozen=True, slots=True)
class Target:
    id: str
    repository: str
    manifest_path: str
    profiles: tuple[str, ...] = ()
    default_profile: str = "standard"
    error: str | None = None


class TargetSource(Protocol):
    def list_targets(self) -> list[Target]:
        """Return registry entries with their validated profile information."""
        ...


class RegistryTargetSource:
    def __init__(self, store: Store | None = None) -> None:
        self.store = store if store is not None else Store()

    def list_targets(self) -> list[Target]:
        targets = []
        for record in self.store.list_targets():
            try:
                loaded = load_manifest(Path(record.manifest_path))
                manifest = loaded.manifest
                if (
                    manifest.target.id != record.id
                    or manifest.target.repository != record.repository
                ):
                    raise ConfigError("Target identity changed; register this manifest again.")
                targets.append(
                    Target(
                        record.id,
                        record.repository,
                        record.manifest_path,
                        tuple(sorted(manifest.effective_profiles())),
                        manifest.execution.default_profile,
                    )
                )
            except ConfigError as exc:
                targets.append(
                    Target(record.id, record.repository, record.manifest_path, error=str(exc))
                )
        return targets
