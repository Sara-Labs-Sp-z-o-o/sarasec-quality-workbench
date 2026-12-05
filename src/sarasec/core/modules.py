"""Static registry of check and integration modules.

Every module is addressable by a stable key (``group.name``) and is always listed,
including modules that do not apply to a target's languages.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Mode(StrEnum):
    OFF = "off"
    AUDIT = "audit"
    GATE = "gate"
    ADVISORY = "advisory"


class ModuleKind(StrEnum):
    DETERMINISTIC = "deterministic"
    ADVISORY = "advisory"


@dataclass(frozen=True)
class ModuleSpec:
    group: str
    name: str
    kind: ModuleKind
    default_mode: Mode
    network_active: bool = False
    engines: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    providers: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.group}.{self.name}"

    @property
    def allowed_modes(self) -> tuple[Mode, ...]:
        if self.kind is ModuleKind.ADVISORY:
            return (Mode.OFF, Mode.ADVISORY)
        return (Mode.OFF, Mode.AUDIT, Mode.GATE)


def _det(
    group: str,
    name: str,
    default: Mode = Mode.OFF,
    *,
    network: bool = False,
    engines: tuple[str, ...] = (),
    sources: tuple[str, ...] = (),
) -> ModuleSpec:
    return ModuleSpec(group, name, ModuleKind.DETERMINISTIC, default, network, engines, sources)


_A = Mode.AUDIT

MODULES: tuple[ModuleSpec, ...] = (
    _det("quality", "ruff", _A),
    _det("quality", "mypy", _A),
    _det("quality", "typescript", _A),
    _det("quality", "eslint", _A),
    _det("quality", "tests", _A, sources=("ci_artifacts",)),
    _det("quality", "coverage", _A, sources=("ci_artifacts",)),
    _det("quality", "architecture", _A),
    _det("quality", "test_integrity", _A),
    _det("quality", "complexity"),
    _det("quality", "duplication"),
    _det("quality", "mutation_smoke"),
    _det("quality", "performance_budget"),
    _det("security", "secrets", _A, engines=("trufflehog",)),
    _det("security", "dependencies", _A, engines=("osv-scanner",)),
    _det("security", "sast", _A, engines=("semgrep",)),
    _det("security", "containers_iac", engines=("trivy",)),
    _det("security", "api_contract", network=True, engines=("schemathesis",)),
    _det("security", "authorization", network=True),
    _det("security", "dast", network=True, engines=("nuclei",)),
    _det("ai", "prompt_redteam", network=True, engines=("promptfoo",)),
    ModuleSpec("assist", "llm_review", ModuleKind.ADVISORY, Mode.OFF, providers=("local", "cloud")),
    ModuleSpec("signals", "posthog", ModuleKind.ADVISORY, Mode.OFF, network_active=True),
)

MODULES_BY_KEY: dict[str, ModuleSpec] = {m.key: m for m in MODULES}

INTEGRATIONS: tuple[str, ...] = ("ci_artifact_ingest", "github_feedback")
INTEGRATION_DEFAULTS: dict[str, str] = {"ci_artifact_ingest": "on", "github_feedback": "off"}
# Artifact ingestion may use a local or remote source; no network requirement is known yet.
INTEGRATION_NETWORK: dict[str, bool | None] = {
    "ci_artifact_ingest": None,
    "github_feedback": True,
}

DEFAULT_PROFILES: dict[str, tuple[str, ...]] = {
    "fast": ("quality.ruff", "quality.mypy", "quality.typescript", "security.secrets"),
    "standard": (
        "quality.ruff",
        "quality.mypy",
        "quality.typescript",
        "quality.eslint",
        "quality.tests",
        "quality.coverage",
        "quality.architecture",
        "quality.test_integrity",
        "security.secrets",
        "security.dependencies",
        "security.sast",
    ),
    "deep": (
        "quality.complexity",
        "quality.duplication",
        "quality.mutation_smoke",
        "security.containers_iac",
        "security.api_contract",
        "security.authorization",
        "security.dast",
        "ai.prompt_redteam",
        "assist.llm_review",
        "signals.posthog",
    ),
}
