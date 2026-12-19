"""Deterministic planner: manifest + profile + context -> execution plan.

The planner performs no I/O and reads no clock, so identical inputs always
serialize to identical bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from sarasec.bundle import BundleError
from sarasec.config.loader import canonical_json, sha256_hex
from sarasec.config.schema import Manifest
from sarasec.core.egress import is_listed
from sarasec.core.executor import IS_WINDOWS, egress_support
from sarasec.core.modules import (
    INTEGRATION_DEFAULTS,
    MODULES_BY_KEY,
    Mode,
    ModuleSpec,
)
from sarasec.core.netgrant import network_grant
from sarasec.findings.models import PluginProvenance
from sarasec.plugins.compat import HOST_API
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.network_preview import network_preview
from sarasec.plugins.windows import windows_bundle_supported

if TYPE_CHECKING:
    from sarasec.plugins.registry import PluginRegistry, RegisteredCheck

PLAN_VERSION = 1
CI_ARTIFACTS_INPUT = "ci_artifacts"  # a check input token: the check reads imported CI artifacts


class Context(StrEnum):
    LOCAL = "local"
    PULL_REQUEST = "pull_request"
    SCHEDULED = "scheduled"
    MANUAL = "manual"


class PlanStatus(StrEnum):
    PLANNED = "planned"
    DISABLED = "disabled"
    BLOCKED_NETWORK = "blocked_network"
    NOT_CONFIGURED = "not_configured"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"


class PlanError(Exception):
    pass


@dataclass(frozen=True)
class PlanEntry:
    key: str
    mode: str
    mode_source: str
    status: PlanStatus
    network_active: bool
    engine: str | None
    reason: str | None
    plugin: PluginProvenance | None = None
    network_preview: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "key": self.key,
            "mode": self.mode,
            "mode_source": self.mode_source,
            "status": self.status.value,
            "network_active": self.network_active,
            "engine": self.engine,
            "reason": self.reason,
        }
        if self.plugin is not None:  # absent for built-ins, so their plan digests are unchanged
            body["plugin"] = self.plugin.model_dump(mode="json")
        if self.network_preview is not None:
            body["network_preview"] = self.network_preview
        return body


@dataclass(frozen=True)
class Plan:
    target_id: str
    profile: str
    context: Context
    manifest_digest: str
    network: str
    integrations: dict[str, str]
    entries: tuple[PlanEntry, ...]
    only: str | None = None

    def select_check(self, key: str) -> Plan:
        selected = tuple(entry for entry in self.entries if entry.key == key)
        if not selected:
            raise PlanError(f"check {key!r} is not in profile {self.profile!r}")
        return replace(self, entries=selected, only=key)

    def body(self) -> dict[str, Any]:
        body = {
            "plan_version": PLAN_VERSION,
            "target_id": self.target_id,
            "profile": self.profile,
            "context": self.context.value,
            "manifest_digest": self.manifest_digest,
            "network": self.network,
            "integrations": dict(sorted(self.integrations.items())),
            "modules": [e.to_dict() for e in self.entries],
        }
        if self.only is not None:
            body["only"] = self.only
        return body

    @property
    def digest(self) -> str:
        return sha256_hex(canonical_json(self.body()))

    def to_dict(self) -> dict[str, Any]:
        return {**self.body(), "plan_digest": self.digest}

    def to_json(self) -> str:
        return canonical_json(self.to_dict())


def effective_module(
    manifest: Manifest, spec: ModuleSpec
) -> tuple[Mode, str, str | None, str | None]:
    """Return (mode, source, engine, provider) applying defaults -> manifest."""
    cfg = manifest.checks.get(spec.group, {}).get(spec.name)
    if cfg is None:
        return spec.default_mode, "default", (spec.engines[0] if spec.engines else None), None
    engine = cfg.engine or (spec.engines[0] if spec.engines else None)
    return cfg.mode, "manifest", engine, cfg.provider


def _plugin_entry(
    key: str,
    registered: RegisteredCheck | None,
    mode: str,
    mode_source: str,
    settings: dict[str, Any],
    context: Context,
    manifest: Manifest,
    ingest_on: bool = True,
) -> PlanEntry:
    """Plan one plugin check. Pure: availability and the descriptor come from the registry."""
    if mode == "off":
        return PlanEntry(key, mode, mode_source, PlanStatus.DISABLED, False, None, "mode is off")
    if registered is None:
        return PlanEntry(
            key,
            mode,
            mode_source,
            PlanStatus.UNAVAILABLE,
            False,
            None,
            "plugin check is not registered",
        )
    check, plugin = registered.check, registered.plugin
    engine = registered.check_id
    if mode not in {m.value for m in check.modes}:
        allowed = ", ".join(m.value for m in check.modes)
        raise PlanError(f"{registered.check_id}: mode {mode!r} is not allowed (use {allowed})")
    network = check.permissions.network
    preview: dict[str, Any] | None = None

    def entry(
        status: PlanStatus, reason: str | None, ref: PluginProvenance | None = None
    ) -> PlanEntry:
        return PlanEntry(key, mode, mode_source, status, network, engine, reason, ref, preview)

    if not plugin.available:
        why = f"plugin {plugin.plugin_id} is {plugin.availability.value}"
        return entry(PlanStatus.UNAVAILABLE, f"{why}: {plugin.reason}" if plugin.reason else why)
    try:
        config = effective_check_config(registered.check_id, check, settings)
    except CheckConfigError as exc:
        raise PlanError("; ".join((str(exc), *exc.problems))) from exc
    if network:
        try:
            preview = network_preview(registered, config.values, manifest)
        except ValueError as exc:
            raise PlanError(f"{registered.check_id}: {exc}") from exc
    ref = PluginProvenance(
        plugin_id=plugin.plugin_id,
        plugin_version=plugin.version,
        package_digest=plugin.digest,
        check_id=registered.check_id,
        config_digest=config.digest,
        host_api=str(HOST_API),
    )
    if context.value not in {c.value for c in check.contexts}:
        return entry(
            PlanStatus.NOT_APPLICABLE, f"check does not support the {context.value} context", ref
        )
    if network:
        # Declared permissions are requests, never grants: the manifest has to name where the
        # dynamic tests may go (see sarasec.core.netgrant).
        grant = network_grant(manifest, pull_request=context is Context.PULL_REQUEST)
        if isinstance(grant, str):
            return entry(
                PlanStatus.BLOCKED_NETWORK, f"plugin requests network access; {grant}", ref
            )
        try:
            windows_broker = IS_WINDOWS and windows_bundle_supported(
                registered, plugin.digest, network=True
            )
        except BundleError as exc:
            raise PlanError(str(exc)) from exc
        if windows_broker:
            # The network preview has already validated the URL and settings.
            base_url = config.values["base_url"]
            origin = urlsplit(base_url)
            if origin.path.rstrip("/") or "?" in base_url or "#" in base_url:
                return entry(
                    PlanStatus.NOT_CONFIGURED, "service health requires an origin-root URL", ref
                )
            default_port = 443 if origin.scheme == "https" else 80
            port = origin.port or default_port
            listed = origin.hostname is not None and is_listed(
                origin.hostname, port, grant.hosts, default_ports=(default_port,)
            )
            if not listed or config.values["environment"] not in grant.environments:
                return entry(
                    PlanStatus.BLOCKED_NETWORK,
                    "service health endpoint or environment is outside the network grant",
                    ref,
                )
        problem = None if windows_broker else egress_support()
        if problem is not None:
            # Fail closed: without a sandbox that can restrict destinations the grant would
            # not be enforced, so the check does not run.
            return entry(
                PlanStatus.BLOCKED_NETWORK,
                f"plugin requests network access; this host cannot confine it to the granted "
                f"destinations: {problem}",
                ref,
            )
    if check.entrypoint is None:
        return entry(
            PlanStatus.UNAVAILABLE, "check declares no entrypoint, so nothing can run it", ref
        )
    if CI_ARTIFACTS_INPUT in check.inputs and not ingest_on:
        # Same rule as built-in modules with a ci_artifacts source: without ingestion and
        # without a directly executed alternative the check cannot be green.
        return entry(PlanStatus.NOT_CONFIGURED, "integrations.ci_artifact_ingest is off", ref)
    return entry(PlanStatus.PLANNED, None, ref)


def build_plan(
    manifest: Manifest,
    digest: str,
    profile: str | None,
    context: Context,
    registry: PluginRegistry | None = None,
) -> Plan:
    profiles = manifest.effective_profiles()
    name = profile or manifest.execution.default_profile
    if name not in profiles:
        raise PlanError(f"unknown profile {name!r}; available: {', '.join(sorted(profiles))}")

    ingest_on = manifest.integrations.ci_artifact_ingest.mode == "on"
    entries: list[PlanEntry] = []
    for key in profiles[name]:
        plugin_cfg = manifest.plugin_checks.get(key)
        if "/" in key:  # a plugin check named directly in the profile
            registered = registry.check(key) if registry else None
            entries.append(
                _plugin_entry(
                    key,
                    registered,
                    plugin_cfg.mode
                    if plugin_cfg
                    else (registered.check.default_mode.value if registered else "audit"),
                    "manifest" if plugin_cfg else "default",
                    dict(plugin_cfg.settings) if plugin_cfg else {},
                    context,
                    manifest,
                    ingest_on,
                )
            )
            continue
        spec = MODULES_BY_KEY[key]
        owner = registry.alias_owner(key) if registry else None
        if owner is not None:  # a plugin check takes over this built-in key as a stable alias
            assert registry is not None
            mode, source, _, _ = effective_module(manifest, spec)
            builtin_cfg = manifest.checks.get(spec.group, {}).get(spec.name)
            if builtin_cfg is not None and builtin_cfg.engine is not None and mode is not Mode.OFF:
                raise PlanError(f"{key}: engine selection does not apply to plugin check {owner}")
            alias_cfg = manifest.plugin_checks.get(owner)
            if builtin_cfg is None and alias_cfg is not None:
                mode_value, source = alias_cfg.mode, "manifest"
            else:
                mode_value = mode.value
            entries.append(
                _plugin_entry(
                    key,
                    registry.check(owner),
                    mode_value,
                    source,
                    dict(alias_cfg.settings) if alias_cfg else {},
                    context,
                    manifest,
                    ingest_on,
                )
            )
            continue
        mode, source, engine, provider = effective_module(manifest, spec)
        cfg = manifest.checks.get(spec.group, {}).get(spec.name)
        network = spec.network_active or (spec.key == "assist.llm_review" and provider == "cloud")
        status = PlanStatus.PLANNED
        reason: str | None = None
        if mode is Mode.OFF:
            status, reason = PlanStatus.DISABLED, "mode is off"
        elif network and manifest.execution.network == "denied":
            status, reason = (
                PlanStatus.BLOCKED_NETWORK,
                "network-active module; execution.network is denied",
            )
        elif network and context is Context.PULL_REQUEST and spec.kind.value == "deterministic":
            status, reason = (
                PlanStatus.BLOCKED_NETWORK,
                "network-active modules do not run in pull_request context",
            )
        elif (
            spec.sources
            and (cfg.source if cfg and cfg.source else spec.sources[0]) == "ci_artifacts"
            and not ingest_on
        ):
            status, reason = PlanStatus.NOT_CONFIGURED, "integrations.ci_artifact_ingest is off"
        entries.append(PlanEntry(key, mode.value, source, status, network, engine, reason))

    integrations = {k: getattr(manifest.integrations, k).mode for k in INTEGRATION_DEFAULTS}
    return Plan(
        target_id=manifest.target.id,
        profile=name,
        context=context,
        manifest_digest=digest,
        network=manifest.execution.network,
        integrations=integrations,
        entries=tuple(entries),
    )
