"""Validated, target-local module settings for the CLI and TUI."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from sarasec.config.loader import (
    MAX_MANIFEST_BYTES,
    ConfigError,
    LoadedManifest,
    canonical_json,
    load_manifest,
    manifest_digest,
)
from sarasec.config.schema import Manifest
from sarasec.core.modules import MODULES, Mode, ModuleKind
from sarasec.core.netgrant import in_ci_job
from sarasec.core.planner import CI_ARTIFACTS_INPUT, Context, PlanError, build_plan
from sarasec.core.store import ModuleRevision, Store
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.registry import PluginRegistry, load_registry

_MODULE_FIELDS = frozenset({"checks", "plugin_checks", "integrations"})


def validate_module_configuration(manifest: Manifest, registry: PluginRegistry) -> None:
    for key, config in manifest.plugin_checks.items():
        if config.mode == "off":
            continue
        registered = registry.check(key)
        if registered is None or not registered.available:
            raise ConfigError(f"{key}: plugin is unavailable")
        if config.mode not in {mode.value for mode in registered.check.modes}:
            raise ConfigError(f"{key}: mode {config.mode!r} is not allowed")
        try:
            effective_check_config(key, registered.check, config.settings)
        except CheckConfigError as exc:
            raise ConfigError(str(exc), exc.problems) from exc
    digest = manifest_digest(manifest)
    for profile in manifest.effective_profiles():
        try:
            build_plan(manifest, digest, profile, Context.LOCAL, registry)
        except PlanError as exc:
            raise ConfigError(f"{profile}: {exc}") from exc


def _check_network_changes(base: Manifest, updated: Manifest, registry: PluginRegistry) -> None:
    # The version-controlled manifest remains the source for active network checks.
    # Compare against the current registry at read time as aliases and permissions can change.
    for spec in MODULES:
        before = base.checks.get(spec.group, {}).get(spec.name)
        after = updated.checks.get(spec.group, {}).get(spec.name)
        if before == after or (after is not None and after.mode is Mode.OFF):
            continue
        registered = registry.check(spec.key)
        if (spec.network_active and spec.kind is ModuleKind.DETERMINISTIC) or (
            registered is not None and registered.check.permissions.network
        ):
            raise ConfigError(f"{spec.key}: configure active network checks in the manifest")
    for key in base.plugin_checks.keys() | updated.plugin_checks.keys():
        if base.plugin_checks.get(key) == updated.plugin_checks.get(key):
            continue
        registered = registry.check(key)
        if registered is not None and registered.check.permissions.network:
            # A plugin configuration also supplies settings for its aliases, even when
            # an alias has an explicit built-in mode.
            raise ConfigError(f"{key}: configure network plugin settings in the manifest")
    if (
        base.integrations.ci_artifact_ingest.mode == "off"
        and updated.integrations.ci_artifact_ingest.mode == "on"
        and any(
            registered.check.permissions.network and CI_ARTIFACTS_INPUT in registered.check.inputs
            for registered in registry.checks()
        )
    ):
        raise ConfigError("Configure artifact ingestion for network checks in the manifest.")


@dataclass(frozen=True)
class ModuleConfigurationState:
    base: LoadedManifest
    effective: LoadedManifest
    revisions: list[ModuleRevision]


@dataclass(frozen=True)
class ModuleConfiguration:
    store: Store
    target: str
    registry: PluginRegistry | None = None
    context: Context = Context.LOCAL

    @property
    def local(self) -> bool:
        return self.context is Context.LOCAL and not in_ci_job()

    def load(self, *, history: bool = False) -> ModuleConfigurationState:
        record = self.store.get_target(self.target)
        if record is None:
            raise ConfigError(
                f"unknown target {self.target!r}; register it with sarasec targets add"
            )
        base = load_manifest(Path(record.manifest_path))
        if (base.manifest.target.id, base.manifest.target.repository) != (
            record.id,
            record.repository,
        ):
            raise ConfigError("Target identity changed. Register this manifest again.")
        revisions = (
            self.store.module_revisions(record, base.digest, latest_only=not history)
            if self.local and Path(record.manifest_path) == base.path
            else []
        )
        effective = self.effective(base, revisions[0]) if revisions else base
        return ModuleConfigurationState(base, effective, revisions)

    def effective(self, base: LoadedManifest, revision: ModuleRevision | None) -> LoadedManifest:
        if revision is None:
            return base
        try:
            fields = json.loads(revision.settings_json)
            if not isinstance(fields, dict) or fields.keys() - _MODULE_FIELDS:
                raise ValueError
            updated = Manifest.model_validate(
                {**base.manifest.model_dump(mode="json", exclude_unset=True), **fields}
            )
        except ValueError as exc:
            raise ConfigError(f"Module revision {revision.id} is invalid") from exc
        if base.manifest.execution.network != "denied":
            _check_network_changes(
                base.manifest, updated, self.registry or load_registry(self.store)
            )
        return LoadedManifest(updated, base.path, manifest_digest(updated))

    def save(
        self, base: LoadedManifest, expected_revision: int | None, draft: Manifest
    ) -> ModuleRevision:
        if not self.local:
            raise ConfigError("Module settings can only be saved in a local session.")
        record = self.store.get_target(self.target)
        if record is None or Path(record.manifest_path) != base.path:
            raise ConfigError("Target registration changed. Reopen Modules.")
        if (record.id, record.repository) != (
            base.manifest.target.id,
            base.manifest.target.repository,
        ):
            raise ConfigError("Target registration changed. Reopen Modules.")
        current = load_manifest(base.path)
        if current.path != base.path or current.digest != base.digest:
            raise ConfigError("The manifest changed on disk. Reopen Modules.")
        base_json = base.manifest.model_dump(mode="json")
        draft_json = draft.model_dump(mode="json")
        if any(base_json[key] != draft_json[key] for key in base_json.keys() - _MODULE_FIELDS):
            raise ConfigError(
                "A module revision can only change checks, plugin checks or integrations."
            )
        settings = {
            key: draft_json[key] for key in _MODULE_FIELDS if base_json[key] != draft_json[key]
        }
        if "integrations" in settings:
            settings["integrations"] = {
                key: value
                for key, value in settings["integrations"].items()
                if key in base.manifest.integrations.model_fields_set
                or base_json["integrations"][key] != value
            }
        serialized = canonical_json(settings)
        if len(serialized) > MAX_MANIFEST_BYTES:
            raise ConfigError("Module settings exceed the size limit.")
        revision = ModuleRevision(0, serialized, "")
        updated = self.effective(base, revision)
        validate_module_configuration(updated.manifest, self.registry or load_registry(self.store))
        return self.store.append_module_revision(record, base.digest, expected_revision, serialized)
