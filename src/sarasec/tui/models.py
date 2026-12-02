"""Read target data through the shared backend registry and manifest loader."""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from sarasec.config.loader import ConfigError
from sarasec.core.module_config import ModuleConfiguration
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
                state = ModuleConfiguration(self.store, record.id).load(recover=True)
                manifest = state.effective.manifest
                if (manifest.target.repository, state.base.path) != (
                    record.repository,
                    Path(record.manifest_path).resolve(),
                ):
                    raise ConfigError("Target registration changed. Press F5 on Targets.")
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
