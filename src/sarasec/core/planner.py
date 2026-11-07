"""Deterministic planner: manifest + profile + context -> execution plan.

The planner performs no I/O and reads no clock, so identical inputs always
serialize to identical bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sarasec.config.loader import canonical_json, sha256_hex
from sarasec.config.schema import Manifest
from sarasec.core.modules import (
    INTEGRATION_DEFAULTS,
    MODULES_BY_KEY,
    Mode,
    ModuleSpec,
)

PLAN_VERSION = 1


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "mode": self.mode,
            "mode_source": self.mode_source,
            "status": self.status.value,
            "network_active": self.network_active,
            "engine": self.engine,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Plan:
    target_id: str
    profile: str
    context: Context
    manifest_digest: str
    network: str
    integrations: dict[str, str]
    entries: tuple[PlanEntry, ...]

    def body(self) -> dict[str, Any]:
        return {
            "plan_version": PLAN_VERSION,
            "target_id": self.target_id,
            "profile": self.profile,
            "context": self.context.value,
            "manifest_digest": self.manifest_digest,
            "network": self.network,
            "integrations": dict(sorted(self.integrations.items())),
            "modules": [e.to_dict() for e in self.entries],
        }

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


def build_plan(manifest: Manifest, digest: str, profile: str | None, context: Context) -> Plan:
    profiles = manifest.effective_profiles()
    name = profile or manifest.execution.default_profile
    if name not in profiles:
        raise PlanError(f"unknown profile {name!r}; available: {', '.join(sorted(profiles))}")

    ingest_on = manifest.integrations.ci_artifact_ingest.mode == "on"
    entries: list[PlanEntry] = []
    for key in profiles[name]:
        spec = MODULES_BY_KEY[key]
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
