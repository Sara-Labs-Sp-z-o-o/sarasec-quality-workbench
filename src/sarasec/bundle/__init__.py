"""First-party plugin packages that ship with SaraSec (the default bundle).

Each subdirectory is an ordinary plugin package with its own ``sarasec-plugin.yaml``. It is
registered, digest-pinned and run through the same host contract as any other plugin; being
shipped here grants it nothing extra. Nothing is registered automatically: the operator runs
``sarasec plugins bundle add``, which pins each package to the digest recorded in
``bundle.lock.json``. A package that no longer matches its lock is refused.

After changing a bundled package, regenerate the lock with
``uv run python -m sarasec.bundle --write`` and review the change.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from sarasec.plugins.registry import RegistryError, inspect_package

BUNDLE_DIR = Path(__file__).resolve().parent
LOCK_NAME = "bundle.lock.json"
LOCK_VERSION = 1


class BundleError(Exception):
    pass


@dataclass(frozen=True)
class BundledPackage:
    directory: str
    plugin_id: str
    version: str
    digest: str

    @property
    def path(self) -> Path:
        return BUNDLE_DIR / self.directory


def package_dirs() -> tuple[str, ...]:
    return tuple(
        sorted(
            p.name
            for p in BUNDLE_DIR.iterdir()
            if p.is_dir() and (p / "sarasec-plugin.yaml").is_file()
        )
    )


def compute() -> tuple[BundledPackage, ...]:
    """Digest every bundled package as it is on disk now."""
    out: list[BundledPackage] = []
    for name in package_dirs():
        try:
            info = inspect_package(BUNDLE_DIR / name)
        except RegistryError as exc:
            raise BundleError(f"bundled package {name} is invalid: {exc}") from exc
        out.append(
            BundledPackage(
                name, info.descriptor.plugin_id, info.descriptor.plugin_version, info.digest
            )
        )
    return tuple(out)


def load_lock() -> tuple[BundledPackage, ...]:
    """The packages and digests this release of SaraSec ships, from ``bundle.lock.json``."""
    try:
        raw = json.loads((BUNDLE_DIR / LOCK_NAME).read_text(encoding="utf-8"))
        if raw["lock_version"] != LOCK_VERSION:
            raise BundleError(f"unsupported bundle lock version {raw['lock_version']!r}")
        return tuple(
            BundledPackage(p["directory"], p["plugin_id"], p["version"], p["digest"])
            for p in raw["packages"]
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BundleError(f"cannot read {LOCK_NAME}: {exc}") from exc


def lock_text(packages: tuple[BundledPackage, ...]) -> str:
    body = {
        "lock_version": LOCK_VERSION,
        "packages": [
            {
                "directory": p.directory,
                "plugin_id": p.plugin_id,
                "version": p.version,
                "digest": p.digest,
            }
            for p in packages
        ],
    }
    return json.dumps(body, indent=2, sort_keys=True) + "\n"


def drift(locked: tuple[BundledPackage, ...], actual: tuple[BundledPackage, ...]) -> list[str]:
    """Why the lock and the packages on disk disagree (empty when they match)."""
    problems: list[str] = []
    by_dir = {p.directory: p for p in actual}
    for p in locked:
        found = by_dir.get(p.directory)
        if found is None:
            problems.append(f"{p.directory}: locked but not present")
        elif found.digest != p.digest:
            problems.append(
                f"{p.directory}: contents changed ({found.digest} != locked {p.digest})"
            )
    for name in sorted(set(by_dir) - {p.directory for p in locked}):
        problems.append(f"{name}: present but not in the lock")
    return problems
