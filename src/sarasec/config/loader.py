"""Manifest loading with fail-closed validation and a stable digest."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from sarasec.config.schema import Manifest

MAX_MANIFEST_BYTES = 256 * 1024


class ConfigError(Exception):
    """Raised when a manifest cannot be loaded or fails validation."""

    def __init__(self, message: str, problems: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.problems = problems


@dataclass(frozen=True)
class LoadedManifest:
    manifest: Manifest
    path: Path
    digest: str


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def manifest_digest(manifest: Manifest) -> str:
    return sha256_hex(canonical_json(manifest.model_dump(mode="json")))


def load_manifest(path: Path) -> LoadedManifest:
    try:
        path = path.expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"cannot resolve manifest path: {exc}") from exc
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ConfigError(f"cannot read manifest: {exc.strerror}: {path}") from exc
    if size > MAX_MANIFEST_BYTES:
        raise ConfigError(f"manifest too large ({size} bytes, limit {MAX_MANIFEST_BYTES})")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        raise ConfigError(f"manifest is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("manifest must be a YAML mapping")
    try:
        manifest = Manifest.model_validate(raw)
    except ValidationError as exc:
        problems = tuple(
            f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        )
        raise ConfigError(
            f"manifest failed validation ({len(problems)} problem(s))", problems
        ) from exc
    return LoadedManifest(manifest=manifest, path=path, digest=manifest_digest(manifest))
