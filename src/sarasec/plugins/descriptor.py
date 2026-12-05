"""Strict v1 plugin descriptor (``sarasec-plugin.yaml``).

The descriptor is data: it is parsed with a safe YAML loader and validated before any
plugin code could run. Unknown fields are errors except inside the namespaced
``extensions`` object. Every limit is finite.
"""

from __future__ import annotations

import re
import unicodedata
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from sarasec.config.schema import check_safe_relative_path
from sarasec.core.modules import MODULES_BY_KEY, ModuleKind

DESCRIPTOR_FILE = "sarasec-plugin.yaml"
DESCRIPTOR_SCHEMA_VERSION = 1
MAX_DESCRIPTOR_BYTES = 256 * 1024

PLUGIN_ID_PATTERN = r"^[a-z][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62}){1,7}$"
LOCAL_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
TOKEN_PATTERN = r"^[a-z][a-z0-9_-]{0,63}$"
TOOL_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$"
OPTION_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_VERSION_CLAUSE = re.compile(r"^\s*(==|!=|>=|<=|>|<|~=)\s*[0-9][0-9A-Za-z.*+-]{0,63}\s*$")
_EXTENSION_KEY = re.compile(PLUGIN_ID_PATTERN)

PluginId = Annotated[str, StringConstraints(pattern=PLUGIN_ID_PATTERN, max_length=255)]
LocalId = Annotated[str, StringConstraints(pattern=LOCAL_ID_PATTERN)]
Token = Annotated[str, StringConstraints(pattern=TOKEN_PATTERN)]
ToolName = Annotated[str, StringConstraints(pattern=TOOL_PATTERN)]
OptionName = Annotated[str, StringConstraints(pattern=OPTION_PATTERN)]
Text = Annotated[str, StringConstraints(min_length=1, max_length=200)]
LongText = Annotated[str, StringConstraints(min_length=1, max_length=2000)]


class DescriptorError(Exception):
    def __init__(self, message: str, problems: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.problems = problems


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CheckKind(StrEnum):
    DETERMINISTIC = "deterministic"
    ADVISORY = "advisory"
    INTEGRATION = "integration"


class CheckMode(StrEnum):
    OFF = "off"
    AUDIT = "audit"
    GATE = "gate"
    ADVISORY = "advisory"
    ON = "on"


ALLOWED_MODES: dict[CheckKind, frozenset[CheckMode]] = {
    CheckKind.DETERMINISTIC: frozenset({CheckMode.OFF, CheckMode.AUDIT, CheckMode.GATE}),
    CheckKind.ADVISORY: frozenset({CheckMode.OFF, CheckMode.ADVISORY}),
    CheckKind.INTEGRATION: frozenset({CheckMode.OFF, CheckMode.ON}),
}


class Category(StrEnum):
    QUALITY = "quality"
    SECURITY = "security"
    AI = "ai"
    ASSIST = "assist"
    SIGNALS = "signals"
    INTEGRATION = "integration"


class Context(StrEnum):
    LOCAL = "local"
    PULL_REQUEST = "pull_request"
    SCHEDULED = "scheduled"
    MANUAL = "manual"


def _yaml_mode(v: Any) -> Any:
    # YAML 1.1 loaders parse unquoted on/off as booleans.
    if v is True:
        return "on"
    if v is False:
        return "off"
    return v


def has_control_chars(value: str) -> bool:
    """Whether ``value`` contains a control character (C0, DEL or C1)."""
    return any(unicodedata.category(c) == "Cc" for c in value)


def _unique(values: tuple[Any, ...], what: str) -> None:
    if len(set(values)) != len(values):
        raise ValueError(f"duplicate {what}")


class HostApiRange(_Strict):
    """Compatible host API: same ``major``, host minor within [min_minor, max_minor]."""

    major: int = Field(ge=1, le=999)
    min_minor: int = Field(default=0, ge=0, le=999)
    max_minor: int | None = Field(default=None, ge=0, le=999)

    @model_validator(mode="after")
    def _ordered(self) -> HostApiRange:
        if self.max_minor is not None and self.max_minor < self.min_minor:
            raise ValueError("max_minor must be >= min_minor")
        return self

    def __str__(self) -> str:
        upper = (
            f"{self.major}.{self.max_minor}" if self.max_minor is not None else f"{self.major}.x"
        )
        return f"{self.major}.{self.min_minor}..{upper}"


# ---- check configuration schema -------------------------------------------------------


class BooleanOption(_Strict):
    type: Literal["boolean"]
    description: Text | None = None
    default: bool | None = None


class IntegerOption(_Strict):
    type: Literal["integer"]
    description: Text | None = None
    minimum: int = Field(ge=-(2**53), le=2**53)
    maximum: int = Field(ge=-(2**53), le=2**53)
    default: int | None = None

    @model_validator(mode="after")
    def _bounds(self) -> IntegerOption:
        if self.minimum > self.maximum:
            raise ValueError("minimum must be <= maximum")
        if self.default is not None and not self.minimum <= self.default <= self.maximum:
            raise ValueError("default is outside [minimum, maximum]")
        return self


class StringOption(_Strict):
    type: Literal["string"]
    description: Text | None = None
    max_length: int = Field(ge=1, le=1024)
    default: str | None = None

    @model_validator(mode="after")
    def _bounds(self) -> StringOption:
        if self.default is not None:
            if len(self.default) > self.max_length:
                raise ValueError("default is longer than max_length")
            if has_control_chars(self.default):
                raise ValueError("default contains control characters")
        return self


class EnumOption(_Strict):
    type: Literal["enum"]
    description: Text | None = None
    choices: tuple[Annotated[str, StringConstraints(min_length=1, max_length=64)], ...] = Field(
        min_length=1, max_length=64
    )
    default: str | None = None

    @model_validator(mode="after")
    def _bounds(self) -> EnumOption:
        _unique(self.choices, "choices")
        if self.default is not None and self.default not in self.choices:
            raise ValueError("default is not one of choices")
        return self


class StringListOption(_Strict):
    type: Literal["string_list"]
    description: Text | None = None
    max_items: int = Field(ge=1, le=256)
    max_length: int = Field(ge=1, le=1024)
    default: tuple[str, ...] | None = None

    @model_validator(mode="after")
    def _bounds(self) -> StringListOption:
        if self.default is not None:
            if len(self.default) > self.max_items:
                raise ValueError("default has more than max_items entries")
            if any(len(s) > self.max_length for s in self.default):
                raise ValueError("default entry is longer than max_length")
            if any(has_control_chars(s) for s in self.default):
                raise ValueError("default entry contains control characters")
        return self


ConfigOption = Annotated[
    BooleanOption | IntegerOption | StringOption | EnumOption | StringListOption,
    Field(discriminator="type"),
]


class ConfigSchema(_Strict):
    version: int = Field(default=1, ge=1, le=999)
    options: dict[OptionName, ConfigOption] = Field(default_factory=dict, max_length=64)


# ---- check descriptor ------------------------------------------------------------------


class Applicability(_Strict):
    languages: tuple[Token, ...] = Field(default=(), max_length=32)
    files: tuple[Annotated[str, StringConstraints(max_length=256)], ...] = Field(
        default=(), max_length=64
    )

    @field_validator("files")
    @classmethod
    def _globs(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in v:
            check_safe_relative_path(pattern)
        return v


class ToolRequirement(_Strict):
    name: ToolName
    version: Annotated[str, StringConstraints(max_length=128)] | None = None

    @field_validator("version")
    @classmethod
    def _constraint(cls, v: str | None) -> str | None:
        if v is not None and not all(_VERSION_CLAUSE.match(c) for c in v.split(",")):
            raise ValueError(f"invalid version constraint {v!r} (use e.g. '>=0.6,<1')")
        return v


class Resources(_Strict):
    timeout_s: int = Field(default=120, ge=1, le=3600)
    max_output_bytes: int = Field(default=1_000_000, ge=1, le=64 * 1024 * 1024)
    cpu_seconds: int | None = Field(default=None, ge=1, le=3600)


class Permissions(_Strict):
    """Requests only. The host decides what is granted."""

    network: bool = False
    writable_output: bool = False


class Entrypoint(_Strict):
    """The script the host runs for a check (host API 1.1).

    The path is relative to the package root. The host runs it with a fixed interpreter and a
    fixed argument list; a descriptor cannot supply command lines or shell syntax.
    """

    script: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    interpreter: Literal["python3"] = "python3"

    @field_validator("script")
    @classmethod
    def _script(cls, v: str) -> str:
        check_safe_relative_path(v)
        if not v.endswith(".py") or v.startswith("-") or "/-" in v:
            raise ValueError("script must be a .py file path that does not start with '-'")
        return v


class CheckDescriptor(_Strict):
    id: LocalId
    title: Text
    description: LongText | None = None
    category: Category
    kind: CheckKind
    contexts: tuple[Context, ...] = Field(max_length=4)
    modes: tuple[CheckMode, ...] = Field(max_length=3)
    default_mode: CheckMode = CheckMode.OFF
    config: ConfigSchema = Field(default_factory=ConfigSchema)
    applicability: Applicability = Field(default_factory=Applicability)
    tools: tuple[ToolRequirement, ...] = Field(default=(), max_length=16)
    inputs: tuple[Token, ...] = Field(default=(), max_length=16)
    outputs: tuple[Token, ...] = Field(default=("findings",), min_length=1, max_length=16)
    resources: Resources = Field(default_factory=Resources)
    permissions: Permissions = Field(default_factory=Permissions)
    entrypoint: Entrypoint | None = None
    aliases: tuple[Annotated[str, StringConstraints(max_length=64)], ...] = Field(
        default=(), max_length=8
    )

    @field_validator("modes", mode="before")
    @classmethod
    def _yaml_modes(cls, v: Any) -> Any:
        return [_yaml_mode(m) for m in v] if isinstance(v, list | tuple) else v

    @field_validator("default_mode", mode="before")
    @classmethod
    def _yaml_default(cls, v: Any) -> Any:
        return _yaml_mode(v)

    @model_validator(mode="after")
    def _consistent(self) -> CheckDescriptor:
        if not self.contexts:
            raise ValueError("contexts must list at least one context")
        _unique(self.contexts, "contexts")
        _unique(self.modes, "modes")
        _unique(self.inputs, "inputs")
        _unique(self.outputs, "outputs")
        _unique(self.aliases, "aliases")
        _unique(tuple(t.name for t in self.tools), "tools")
        allowed = ALLOWED_MODES[self.kind]
        bad = [m.value for m in self.modes if m not in allowed]
        if bad:
            names = ", ".join(sorted(m.value for m in allowed))
            raise ValueError(f"{self.kind.value} checks allow only {names}; got {', '.join(bad)}")
        if CheckMode.OFF not in self.modes:
            raise ValueError("modes must include 'off': every check can be disabled")
        if len(self.modes) < 2:
            raise ValueError("modes must include at least one mode besides 'off'")
        if self.default_mode not in self.modes:
            raise ValueError("default_mode must be one of modes")
        for alias in self.aliases:
            spec = MODULES_BY_KEY.get(alias)
            if spec is None:
                raise ValueError(f"alias {alias!r} is not a built-in module key")
            if not _kind_matches(spec.kind, self.kind):
                raise ValueError(
                    f"alias {alias!r} is {spec.kind.value}, check is {self.kind.value}"
                )
        return self


def _kind_matches(builtin: ModuleKind, kind: CheckKind) -> bool:
    return (builtin is ModuleKind.DETERMINISTIC and kind is CheckKind.DETERMINISTIC) or (
        builtin is ModuleKind.ADVISORY and kind is CheckKind.ADVISORY
    )


# ---- plugin descriptor -----------------------------------------------------------------


class PluginDescriptor(_Strict):
    """v1 plugin descriptor."""

    schema_version: Literal[1]
    plugin_id: PluginId
    plugin_version: Annotated[str, StringConstraints(max_length=64)]
    host_api: HostApiRange
    title: Text
    publisher: Text
    documentation: Annotated[str, StringConstraints(max_length=512)]
    license: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    checks: tuple[CheckDescriptor, ...] = Field(max_length=64)
    extensions: dict[str, Any] = Field(default_factory=dict, max_length=16)

    @field_validator("plugin_version")
    @classmethod
    def _semver(cls, v: str) -> str:
        if not _SEMVER.match(v):
            raise ValueError(f"plugin_version must be a semantic version, got {v!r}")
        return v

    @field_validator("documentation")
    @classmethod
    def _https(cls, v: str) -> str:
        if not re.match(r"^https://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[^\s]*)?$", v):
            raise ValueError("documentation must be an https:// URL")
        return v

    @field_validator("extensions")
    @classmethod
    def _namespaced(cls, v: dict[str, Any]) -> dict[str, Any]:
        for key in v:
            if not _EXTENSION_KEY.match(key):
                raise ValueError(f"extension key {key!r} must be a reverse-domain namespace")
        return v

    @model_validator(mode="after")
    def _unique_checks(self) -> PluginDescriptor:
        if not self.checks:
            raise ValueError("a plugin must contribute at least one check")
        ids = tuple(c.id for c in self.checks)
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate check ids: {', '.join(dupes)}")
        if any(c.entrypoint for c in self.checks) and self.host_api.min_minor < 1:
            raise ValueError("checks with an entrypoint require host_api min_minor >= 1")
        aliases = [a for c in self.checks for a in c.aliases]
        dup_aliases = sorted({a for a in aliases if aliases.count(a) > 1})
        if dup_aliases:
            raise ValueError(f"alias claimed by more than one check: {', '.join(dup_aliases)}")
        return self

    def check_id(self, check: CheckDescriptor) -> str:
        return f"{self.plugin_id}/{check.id}"


def semver_key(version: str) -> tuple[Any, ...]:
    """Sort key following semantic-version precedence (build metadata ignored)."""
    m = _SEMVER.match(version)
    if m is None:
        raise ValueError(f"not a semantic version: {version!r}")
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return (*core, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (*core, 0, ids)


def _problems(exc: ValidationError) -> tuple[str, ...]:
    return tuple(
        f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
    )


def parse_descriptor(raw: Any) -> PluginDescriptor:
    if not isinstance(raw, dict):
        raise DescriptorError("descriptor must be a mapping")
    try:
        return PluginDescriptor.model_validate(raw)
    except ValidationError as exc:
        problems = _problems(exc)
        raise DescriptorError(
            f"descriptor failed validation ({len(problems)} problem(s))", problems
        ) from exc


def load_descriptor(package: Path) -> PluginDescriptor:
    """Read and validate ``<package>/sarasec-plugin.yaml`` without running plugin code."""
    path = package / DESCRIPTOR_FILE
    try:
        st = path.lstat()
    except OSError as exc:
        raise DescriptorError(f"no {DESCRIPTOR_FILE} in {package}: {exc.strerror}") from exc
    if path.is_symlink() or not path.is_file():
        raise DescriptorError(f"{DESCRIPTOR_FILE} must be a regular file, not a link")
    if st.st_size > MAX_DESCRIPTOR_BYTES:
        raise DescriptorError(
            f"descriptor too large ({st.st_size} bytes, limit {MAX_DESCRIPTOR_BYTES})"
        )
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise DescriptorError(f"cannot read {DESCRIPTOR_FILE}: {exc.strerror}") from exc
    return parse_descriptor_bytes(data)


def parse_descriptor_bytes(data: bytes) -> PluginDescriptor:
    """Validate descriptor bytes already read, e.g. from the snapshot that was digested."""
    if len(data) > MAX_DESCRIPTOR_BYTES:
        raise DescriptorError(f"descriptor too large (limit {MAX_DESCRIPTOR_BYTES} bytes)")
    try:
        raw = yaml.safe_load(data.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise DescriptorError(f"descriptor is not valid YAML: {exc}") from exc
    return parse_descriptor(raw)


def descriptor_json_schema() -> dict[str, Any]:
    schema = PluginDescriptor.model_json_schema()
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **schema}
