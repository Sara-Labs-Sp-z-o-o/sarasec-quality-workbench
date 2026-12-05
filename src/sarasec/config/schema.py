"""Strict, versioned target manifest schema (schema_version 1)."""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from sarasec.core.modules import (
    DEFAULT_PROFILES,
    INTEGRATIONS,
    MODULES_BY_KEY,
    Mode,
)
from sarasec.findings.models import Confidence, Severity

SCHEMA_VERSION = 1

_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_.-]{0,127}$")
# <plugin-id>/<local-check-id>; mirrors the descriptor patterns (not imported: no cycle).
PLUGIN_CHECK_ID = re.compile(
    r"^[a-z][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){1,7}/[a-z][a-z0-9_-]{0,63}$"
)
_PLUGIN_MODES = frozenset({"off", "audit", "gate", "advisory", "on"})
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_GLOB_CHARS = "*?["
DEFAULT_THRESHOLD_KEY = "default"
MAX_WAIVER_DAYS = 180  # a waiver is a time-boxed acceptance, never a permanent ignore rule
MAX_WAIVERS = 500

Identifier = Annotated[str, StringConstraints(pattern=_ID.pattern)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Language(StrEnum):
    PYTHON = "python"
    TYPESCRIPT = "typescript"


class Environment(StrEnum):
    ISOLATED_TEST = "isolated_test"
    STAGING = "staging"


def check_safe_relative_path(value: str) -> str:
    """Reject absolute, parent-escaping, drive-qualified or control-character paths."""
    if not value or any(ord(c) < 32 for c in value) or "\\" in value:
        raise ValueError(f"unsafe path: {value!r}")
    posix = PurePosixPath(value)
    if posix.is_absolute() or PureWindowsPath(value).drive or value.startswith("~"):
        raise ValueError(f"path must be relative to the repository: {value!r}")
    if ".." in posix.parts:
        raise ValueError(f"path must not contain '..': {value!r}")
    return value


def _known_module(key: str) -> bool:
    return key in MODULES_BY_KEY or bool(PLUGIN_CHECK_ID.match(key))


class Target(_Strict):
    id: str
    repository: str
    languages: tuple[Language, ...] = Field(min_length=1)
    components: dict[str, str] = Field(default_factory=dict)
    baseline_ref: str = "origin/main"
    environments: tuple[Environment, ...] = ()
    rule_packs: tuple[str, ...] = ()
    artifacts: dict[str, str] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must match [a-z0-9][a-z0-9_-]{0,63}")
        return v

    @field_validator("repository")
    @classmethod
    def _repo(cls, v: str) -> str:
        if not _REPO.match(v):
            raise ValueError("repository must look like owner/name")
        return v

    @field_validator("baseline_ref")
    @classmethod
    def _ref(cls, v: str) -> str:
        if not _REF.match(v) or ".." in v:
            raise ValueError(f"invalid baseline ref: {v!r}")
        return v

    @field_validator("components", "artifacts")
    @classmethod
    def _paths(cls, v: dict[str, str]) -> dict[str, str]:
        for name, path in v.items():
            if not _ID.match(name):
                raise ValueError(f"invalid key {name!r}")
            check_safe_relative_path(path)
        return v

    @field_validator("languages")
    @classmethod
    def _unique_languages(cls, v: tuple[Language, ...]) -> tuple[Language, ...]:
        if len(set(v)) != len(v):
            raise ValueError("duplicate languages")
        return v


class Execution(_Strict):
    default_profile: str = "standard"
    network: Literal["denied", "allowed"] = "denied"
    max_parallel_checks: int = Field(default=3, ge=1, le=32)


class ModuleConfig(_Strict):
    mode: Mode
    engine: str | None = None
    source: str | None = None
    provider: str | None = None

    @field_validator("mode", mode="before")
    @classmethod
    def _yaml_bool(cls, v: Any) -> Any:
        # Unquoted `off` is parsed as boolean False by YAML 1.1 loaders.
        if v is False:
            return "off"
        return v


class PluginCheckConfig(_Strict):
    """Mode and settings for one plugin check. Both are validated against the plugin's
    descriptor when a plan is built, because the descriptor lives in the plugin registry."""

    mode: str
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("mode", mode="before")
    @classmethod
    def _yaml_bool(cls, v: Any) -> Any:
        if v is False:
            return "off"
        if v is True:
            return "on"
        return v

    @field_validator("mode")
    @classmethod
    def _known_mode(cls, v: str) -> str:
        if v not in _PLUGIN_MODES:
            raise ValueError(f"unknown mode {v!r}; use one of {', '.join(sorted(_PLUGIN_MODES))}")
        return v


class IntegrationConfig(_Strict):
    mode: Literal["on", "off"]

    @field_validator("mode", mode="before")
    @classmethod
    def _yaml_bool(cls, v: Any) -> Any:
        # Unquoted on/off are parsed as booleans by YAML 1.1 loaders.
        if v is True:
            return "on"
        if v is False:
            return "off"
        return v


class Integrations(_Strict):
    ci_artifact_ingest: IntegrationConfig = IntegrationConfig(mode="on")
    github_feedback: IntegrationConfig = IntegrationConfig(mode="off")


class Threshold(_Strict):
    """Smallest severity and confidence at which a gate-mode finding can block."""

    min_severity: Severity = Severity.LOW
    min_confidence: Confidence = Confidence.MEDIUM


class Policy(_Strict):
    strategy: Literal["baseline_aware"] = "baseline_aware"
    critical_legacy_policy: Literal["explicit_approval_required", "off"] = (
        "explicit_approval_required"
    )
    thresholds: dict[str, Threshold] = Field(default_factory=dict)

    def threshold_for(self, module_key: str) -> Threshold:
        """The module's own threshold, else the `default` entry, else the built-in default."""
        return (
            self.thresholds.get(module_key)
            or self.thresholds.get(DEFAULT_THRESHOLD_KEY)
            or Threshold()
        )


class Waiver(_Strict):
    """An accountable, scoped, expiring acceptance of one finding or one narrow rule/path set.

    A waiver needs an approver, a reason and an expiry no more than ``MAX_WAIVER_DAYS`` after it
    was created. It names either one finding fingerprint or a rule together with a path glob
    that contains at least one literal path segment, so a blanket ignore cannot be written.
    """

    id: Identifier
    module: str
    fingerprint: str | None = None
    rule_id: str | None = Field(default=None, min_length=1, max_length=128)
    path: str | None = Field(default=None, max_length=512)
    reason: str = Field(min_length=10, max_length=500)
    approver: str = Field(min_length=1, max_length=100)
    created: date
    expires: date
    # A fingerprint waiver approves a finding as it was: this many occurrences. A head with
    # more needs a new approval (raise this number in a reviewed change to the manifest).
    occurrences: int = Field(default=1, ge=1, le=1000)

    @field_validator("reason", "approver", "rule_id")
    @classmethod
    def _printable(cls, v: str | None) -> str | None:
        if v is not None and (not v.isprintable() or not v.strip()):
            raise ValueError("must be printable text")
        return v

    @model_validator(mode="after")
    def _scope_and_dates(self) -> Waiver:
        by_fingerprint = self.fingerprint is not None
        by_rule = self.rule_id is not None or self.path is not None
        if by_fingerprint == by_rule:
            raise ValueError("use either fingerprint, or rule_id together with path")
        if by_rule and "occurrences" in self.model_fields_set:
            raise ValueError("occurrences applies to fingerprint waivers only")
        if self.fingerprint is not None and not _FINGERPRINT.match(self.fingerprint):
            raise ValueError("fingerprint must be 64 lowercase hex characters")
        if by_rule:
            if self.rule_id is None or self.path is None:
                raise ValueError("a rule waiver needs both rule_id and path")
            check_safe_relative_path(self.path)
            if all(any(c in part for c in _GLOB_CHARS) for part in PurePosixPath(self.path).parts):
                raise ValueError("path must contain at least one literal segment, not only globs")
        if self.expires <= self.created:
            raise ValueError("expires must be after created")
        if (self.expires - self.created).days > MAX_WAIVER_DAYS:
            raise ValueError(f"a waiver may last at most {MAX_WAIVER_DAYS} days")
        return self


class NetworkTests(_Strict):
    allowed_environments: tuple[Environment, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    unreachable_hosts: tuple[str, ...] = ()  # listed hosts a check may fail to reach on purpose
    max_requests: int = Field(default=100, ge=1, le=10_000)
    max_duration_seconds: int = Field(default=120, ge=1, le=3_600)
    max_concurrency: int = Field(default=2, ge=1, le=16)

    @field_validator("allowed_hosts", "unreachable_hosts")
    @classmethod
    def _hosts(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for host in v:
            if not re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?(:\d{1,5})?$", host):
                raise ValueError(f"invalid host (no schemes, paths or wildcards): {host!r}")
        return v


class Manifest(_Strict):
    schema_version: Literal[1]
    target: Target
    execution: Execution = Field(default_factory=Execution)
    profiles: dict[Identifier, tuple[str, ...]] = Field(default_factory=dict)
    checks: dict[str, dict[str, ModuleConfig]] = Field(default_factory=dict)
    plugin_checks: dict[str, PluginCheckConfig] = Field(default_factory=dict)
    integrations: Integrations = Field(default_factory=Integrations)
    policy: Policy = Field(default_factory=Policy)
    waivers: tuple[Waiver, ...] = Field(default=(), max_length=MAX_WAIVERS)
    network_tests: NetworkTests = Field(default_factory=NetworkTests)

    @model_validator(mode="after")
    def _cross_checks(self) -> Manifest:
        for group, entries in self.checks.items():
            for name, cfg in entries.items():
                key = f"{group}.{name}"
                spec = MODULES_BY_KEY.get(key)
                if spec is None:
                    raise ValueError(f"unknown module: {key}")
                if cfg.mode not in spec.allowed_modes:
                    allowed = ", ".join(m.value for m in spec.allowed_modes)
                    raise ValueError(f"{key}: mode '{cfg.mode.value}' not allowed (use {allowed})")
                if cfg.engine is not None and cfg.engine not in spec.engines:
                    raise ValueError(f"{key}: unsupported engine {cfg.engine!r}")
                if cfg.source is not None and cfg.source not in spec.sources:
                    raise ValueError(f"{key}: unsupported source {cfg.source!r}")
                if cfg.provider is not None and cfg.provider not in spec.providers:
                    raise ValueError(f"{key}: unsupported provider {cfg.provider!r}")
        for check_id in self.plugin_checks:
            if not PLUGIN_CHECK_ID.match(check_id):
                raise ValueError(f"plugin_checks: {check_id!r} is not <plugin-id>/<check-id>")
        for key in self.policy.thresholds:
            if key != DEFAULT_THRESHOLD_KEY and not _known_module(key):
                raise ValueError(f"policy.thresholds: unknown module {key!r}")
        seen_waivers: set[str] = set()
        for waiver in self.waivers:
            if waiver.id in seen_waivers:
                raise ValueError(f"duplicate waiver id {waiver.id!r}")
            seen_waivers.add(waiver.id)
            if not _known_module(waiver.module):
                raise ValueError(f"waiver {waiver.id}: unknown module {waiver.module!r}")
        for pname, members in self.profiles.items():
            if len(set(members)) != len(members):
                raise ValueError(f"profile {pname}: duplicate modules")
            for key in members:
                if key not in MODULES_BY_KEY and not PLUGIN_CHECK_ID.match(key):
                    raise ValueError(f"profile {pname}: unknown module {key}")
        if self.execution.default_profile not in self.effective_profiles():
            raise ValueError(f"unknown default_profile: {self.execution.default_profile}")
        if self.execution.network == "allowed" and not self.network_tests.allowed_environments:
            raise ValueError("network 'allowed' requires network_tests.allowed_environments")
        if self.network_tests.allowed_hosts and not self.network_tests.allowed_environments:
            raise ValueError("allowed_hosts requires allowed_environments")
        unlisted = set(self.network_tests.unreachable_hosts) - set(self.network_tests.allowed_hosts)
        if unlisted:
            raise ValueError(
                f"network_tests.unreachable_hosts must also be in allowed_hosts: {sorted(unlisted)}"
            )
        return self

    def effective_profiles(self) -> dict[str, tuple[str, ...]]:
        merged: dict[str, tuple[str, ...]] = dict(DEFAULT_PROFILES)
        merged.update(self.profiles)
        return merged


assert set(INTEGRATIONS) == set(Integrations.model_fields)
