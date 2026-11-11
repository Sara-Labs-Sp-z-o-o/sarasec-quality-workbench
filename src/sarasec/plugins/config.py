"""Validate a target's settings for one plugin check against the check's declared schema."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sarasec.config.loader import canonical_json, sha256_hex
from sarasec.plugins.descriptor import (
    BooleanOption,
    CheckDescriptor,
    ConfigOption,
    EnumOption,
    IntegerOption,
    StringListOption,
    StringOption,
    has_control_chars,
)


class CheckConfigError(Exception):
    def __init__(self, message: str, problems: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.problems = problems


@dataclass(frozen=True)
class EffectiveCheckConfig:
    check_id: str
    schema_version: int
    values: dict[str, Any]
    sources: dict[str, str]

    @property
    def digest(self) -> str:
        return sha256_hex(
            canonical_json(
                {"check": self.check_id, "schema": self.schema_version, "values": self.values}
            )
        )


def _check_value(name: str, option: ConfigOption, value: Any) -> str | None:
    if isinstance(option, BooleanOption):
        return None if isinstance(value, bool) else f"{name}: expected a boolean"
    if isinstance(option, IntegerOption):
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{name}: expected an integer"
        if not option.minimum <= value <= option.maximum:
            return f"{name}: {value} is outside [{option.minimum}, {option.maximum}]"
        return None
    if isinstance(option, StringOption):
        if not isinstance(value, str):
            return f"{name}: expected a string"
        if len(value) > option.max_length:
            return f"{name}: longer than {option.max_length} characters"
        if has_control_chars(value):
            return f"{name}: control characters are not allowed"
        return None
    if isinstance(option, EnumOption):
        if value not in option.choices:
            return f"{name}: must be one of {', '.join(option.choices)}"
        return None
    if isinstance(option, StringListOption):
        if not isinstance(value, list | tuple) or not all(isinstance(v, str) for v in value):
            return f"{name}: expected a list of strings"
        if len(value) > option.max_items:
            return f"{name}: more than {option.max_items} entries"
        if any(len(v) > option.max_length or has_control_chars(v) for v in value):
            return f"{name}: entries must be at most {option.max_length} printable characters"
        return None
    return f"{name}: unsupported option type"  # pragma: no cover - exhaustive union


def effective_check_config(
    check_id: str, check: CheckDescriptor, settings: Mapping[str, Any] | None
) -> EffectiveCheckConfig:
    """Apply declared defaults, then settings. Unknown, mistyped or missing values fail."""
    settings = dict(settings or {})
    options = check.config.options
    problems = [f"{k}: unknown setting" for k in sorted(settings) if k not in options]
    values: dict[str, Any] = {}
    sources: dict[str, str] = {}
    for name in sorted(options):
        option = options[name]
        if name in settings:
            error = _check_value(name, option, settings[name])
            if error:
                problems.append(error)
                continue
            raw = settings[name]
            values[name] = list(raw) if isinstance(raw, tuple) else raw
            sources[name] = "settings"
        elif option.default is not None:
            default = option.default
            error = _check_value(name, option, default)  # defaults obey the same rules
            if error:
                problems.append(f"invalid default for {error}")
                continue
            values[name] = list(default) if isinstance(default, tuple) else default
            sources[name] = "default"
        else:
            problems.append(f"{name}: required setting is missing")
    if problems:
        raise CheckConfigError(
            f"{check_id}: configuration failed validation ({len(problems)} problem(s))",
            tuple(problems),
        )
    return EffectiveCheckConfig(check_id, check.config.version, values, sources)
