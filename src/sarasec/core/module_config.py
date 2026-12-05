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
from sarasec.config.schema import Manifest, Threshold
from sarasec.core.modules import MODULES, MODULES_BY_KEY, Mode, ModuleKind
from sarasec.core.netgrant import in_ci_job
from sarasec.core.planner import (
    CI_ARTIFACTS_INPUT,
    Context,
    PlanError,
    build_plan,
    effective_module,
)
from sarasec.core.store import ModuleRevision, Store
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.registry import PluginRegistry, load_registry

_MODULE_FIELDS = frozenset({"checks", "plugin_checks", "integrations", "profiles", "execution"})


def validate_module_configuration(
    manifest: Manifest, registry: PluginRegistry, *, reference: Manifest | None = None
) -> None:
    for key, config in manifest.plugin_checks.items():
        if config.mode == "off" or (
            reference is not None and reference.plugin_checks.get(key) == config
        ):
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


def _profile_network_check(
    key: str, base: Manifest, updated: Manifest, registry: PluginRegistry
) -> bool:
    registered = registry.check(key)
    if registered is not None and registered.check.permissions.network:
        return True
    spec = MODULES_BY_KEY.get(key)
    return spec is not None and (
        spec.network_active
        or any(effective_module(manifest, spec)[3] == "cloud" for manifest in (base, updated))
    )


def _check_profile_changes(base: Manifest, updated: Manifest, registry: PluginRegistry) -> None:
    original = base.effective_profiles()
    profiles = updated.effective_profiles()
    if original.keys() - profiles.keys():
        raise ConfigError("Local revisions cannot remove repository profiles.")
    for profile, members in profiles.items():
        for key in sorted(set(members) ^ set(original.get(profile, ()))):
            if _profile_network_check(key, base, updated, registry):
                raise ConfigError(f"{profile}: configure network check membership in the manifest")
    default = updated.execution.default_profile
    if (
        default != base.execution.default_profile
        and base.execution.network == "allowed"
        and any(_profile_network_check(key, base, updated, registry) for key in profiles[default])
    ):
        raise ConfigError("Set the default for a network check profile in the manifest.")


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
class GateChange:
    key: str
    profiles: tuple[str, ...]
    threshold: Threshold


def _gate_keys(manifest: Manifest, profile: str, registry: PluginRegistry) -> set[str]:
    plan = build_plan(manifest, manifest_digest(manifest), profile, Context.LOCAL, registry)
    return {entry.key for entry in plan.entries if entry.mode == Mode.GATE}


def _configured_gates(manifest: Manifest) -> set[str]:
    return {
        f"{group}.{name}"
        for group, checks in manifest.checks.items()
        for name, check in checks.items()
        if check.mode == Mode.GATE
    } | {key for key, check in manifest.plugin_checks.items() if check.mode == Mode.GATE}


@dataclass(frozen=True)
class ModuleConfigurationState:
    base: LoadedManifest
    effective: LoadedManifest
    revisions: list[ModuleRevision]
    recovery_reason: str | None = None


@dataclass(frozen=True)
class ModuleConfiguration:
    store: Store
    target: str
    registry: PluginRegistry | None = None
    context: Context = Context.LOCAL

    @property
    def local(self) -> bool:
        return self.context is Context.LOCAL and not in_ci_job()

    def load(self, *, history: bool = False, recover: bool = False) -> ModuleConfigurationState:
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
        try:
            effective = self.effective(base, revisions[0]) if revisions else base
        except ConfigError as exc:
            message = f"Saved module revision {revisions[0].id} cannot be applied. {exc}"
            if history or recover:
                return ModuleConfigurationState(base, base, revisions, message)
            raise ConfigError(f"{message} Open Modules to restore a previous revision.") from exc
        return ModuleConfigurationState(base, effective, revisions)

    def effective(self, base: LoadedManifest, revision: ModuleRevision | None) -> LoadedManifest:
        if revision is None:
            return base
        return self._apply_settings(base, revision.settings_json, f"Module revision {revision.id}")

    def _apply_settings(
        self, base: LoadedManifest, settings_json: str, label: str
    ) -> LoadedManifest:
        try:
            fields = json.loads(settings_json)
            if not isinstance(fields, dict) or fields.keys() - _MODULE_FIELDS:
                raise ValueError
            if "execution" in fields:
                execution = fields["execution"]
                if not isinstance(execution, dict) or set(execution) != {"default_profile"}:
                    raise ValueError
                fields["execution"] = {
                    **base.manifest.execution.model_dump(mode="json", exclude_unset=True),
                    **execution,
                }
            updated = Manifest.model_validate(
                {**base.manifest.model_dump(mode="json", exclude_unset=True), **fields}
            )
        except ValueError as exc:
            raise ConfigError(f"{label} is invalid") from exc
        network_allowed = base.manifest.execution.network != "denied"
        profile_changes = bool({"profiles", "execution"} & fields.keys())
        if profile_changes or network_allowed:
            registry = self.registry or load_registry(self.store)
            if profile_changes:
                _check_profile_changes(base.manifest, updated, registry)
            if network_allowed:
                _check_network_changes(base.manifest, updated, registry)
        return LoadedManifest(updated, base.path, manifest_digest(updated))

    def prepare(
        self, state: ModuleConfigurationState, draft: Manifest
    ) -> tuple[LoadedManifest, str]:
        return self._prepare(state.base, draft, reference=state.effective.manifest)

    def gate_changes(
        self, state: ModuleConfigurationState, draft: Manifest
    ) -> tuple[GateChange, ...]:
        """Compare the profiles that would use the saved revision to their current plans."""
        registry = self.registry or load_registry(self.store)
        current = state.effective.manifest
        profiles = draft.effective_profiles()
        selected = {key for members in profiles.values() for key in members}
        unselected = _configured_gates(draft) - _configured_gates(current) - selected
        changes: dict[str, list[str]] = {}
        for key in unselected:
            registered = registry.check(key) if "/" in key else None
            inherited = (
                registered is not None
                and key not in current.plugin_checks
                and registered.check.default_mode.value == Mode.GATE
            )
            if not inherited:
                changes[key] = []
        for profile in sorted(profiles):
            try:
                proposed = _gate_keys(draft, profile, registry)
            except PlanError as exc:
                raise ConfigError(f"{profile}: {exc}") from exc
            try:
                previous = _gate_keys(current, profile, registry)
            except PlanError:
                # A broken previous plan cannot establish that a gate was already active.
                previous = set()
            for key in proposed - previous:
                changes.setdefault(key, []).append(profile)
        return tuple(
            GateChange(key, tuple(profiles), draft.policy.threshold_for(key))
            for key, profiles in sorted(changes.items())
        )

    def _prepare(
        self, base: LoadedManifest, draft: Manifest, *, reference: Manifest
    ) -> tuple[LoadedManifest, str]:
        base_json = base.manifest.model_dump(mode="json")
        draft_json = draft.model_dump(mode="json")
        if any(base_json[key] != draft_json[key] for key in base_json.keys() - _MODULE_FIELDS):
            raise ConfigError(
                "A module revision can only change module settings, integrations or profiles."
            )
        settings = {
            key: draft_json[key] for key in _MODULE_FIELDS if base_json[key] != draft_json[key]
        }
        if "execution" in settings:
            default = draft.execution.default_profile
            if draft.execution != base.manifest.execution.model_copy(
                update={"default_profile": default}
            ):
                raise ConfigError("A local revision may only set the default profile in execution.")
            settings["execution"] = {"default_profile": default}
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
        updated = self._apply_settings(base, serialized, "Module draft")
        validate_module_configuration(
            updated.manifest, self.registry or load_registry(self.store), reference=reference
        )
        return updated, serialized

    def save(
        self, state: ModuleConfigurationState, draft: Manifest, *, policy_owner: str | None = None
    ) -> tuple[LoadedManifest, ModuleRevision]:
        return self._commit(
            state, draft, reference=state.effective.manifest, policy_owner=policy_owner
        )

    def restore(
        self,
        state: ModuleConfigurationState,
        revision_id: int | None,
        *,
        policy_owner: str | None = None,
    ) -> tuple[LoadedManifest, ModuleRevision]:
        revision = next((r for r in state.revisions[1:] if r.id == revision_id), None)
        if revision_id is not None and revision is None:
            raise ConfigError("This module revision cannot be restored.")
        restored = self.effective(state.base, revision).manifest
        return self._commit(state, restored, reference=restored, policy_owner=policy_owner)

    def _commit(
        self,
        state: ModuleConfigurationState,
        draft: Manifest,
        *,
        reference: Manifest,
        policy_owner: str | None,
    ) -> tuple[LoadedManifest, ModuleRevision]:
        if not self.local:
            raise ConfigError("Module settings can only be saved in a local session.")
        base = state.base
        record = self.store.get_target(self.target)
        if record is None or (record.id, record.repository, Path(record.manifest_path)) != (
            base.manifest.target.id,
            base.manifest.target.repository,
            base.path,
        ):
            raise ConfigError("Target registration changed. Reopen Modules.")
        current = load_manifest(base.path)
        if current.path != base.path or current.digest != base.digest:
            raise ConfigError("The manifest changed on disk. Reopen Modules.")
        updated, serialized = self._prepare(base, draft, reference=reference)
        if policy_owner is not None:
            policy_owner = policy_owner.strip()
            if not (1 <= len(policy_owner) <= 100 and policy_owner.isprintable()):
                raise ConfigError("Enter a policy owner using 1–100 printable characters.")
        if self.gate_changes(state, updated.manifest) and policy_owner is None:
            raise ConfigError("Confirm the new local gates and enter a policy owner.")
        expected_revision = state.revisions[0].id if state.revisions else None
        revision = self.store.append_module_revision(
            record, base.digest, expected_revision, serialized, policy_owner=policy_owner
        )
        return updated, revision
