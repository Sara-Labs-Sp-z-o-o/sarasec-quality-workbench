"""Shared plugin registry and trusted, explicit registration.

Registration is explicit and pinned: the operator supplies a local package directory and
the content digest they reviewed. The host verifies the digest, validates the descriptor
and the host API range, and rejects duplicate IDs and alias claims. Nothing is downloaded,
discovered from a target checkout, imported or executed.

CLI, TUI and CI build their view from :func:`load_registry`, so every surface sees the
same plugins, checks, availability and reasons.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from sarasec.core.store import PluginEvent, Store, StoredPlugin
from sarasec.plugins.compat import HOST_API, HostApi, incompatibility
from sarasec.plugins.descriptor import (
    DESCRIPTOR_FILE,
    MAX_DESCRIPTOR_BYTES,
    CheckDescriptor,
    DescriptorError,
    PluginDescriptor,
    parse_descriptor_bytes,
    semver_key,
)
from sarasec.plugins.package import PackageError, is_digest, package_digest, scan_package


class RegistryError(Exception):
    def __init__(self, message: str, problems: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.problems = problems


class Availability(StrEnum):
    AVAILABLE = "available"
    INCOMPATIBLE = "incompatible"
    MISSING = "missing"
    DIGEST_MISMATCH = "digest_mismatch"
    INVALID = "invalid"


@dataclass(frozen=True)
class InstalledPlugin:
    plugin_id: str
    version: str
    digest: str
    source: str
    registered_at: str
    descriptor: PluginDescriptor | None
    availability: Availability
    reason: str | None = None

    @property
    def available(self) -> bool:
        return self.availability is Availability.AVAILABLE


@dataclass(frozen=True)
class RegisteredCheck:
    plugin: InstalledPlugin
    check: CheckDescriptor

    @property
    def check_id(self) -> str:
        return f"{self.plugin.plugin_id}/{self.check.id}"

    @property
    def available(self) -> bool:
        return self.plugin.available


class PluginRegistry:
    """Immutable view of registered plugins. Duplicates fail; nothing is overridden."""

    def __init__(self, plugins: Iterable[InstalledPlugin] = ()) -> None:
        by_id: dict[str, InstalledPlugin] = {}
        aliases: dict[str, str] = {}
        for plugin in plugins:
            if plugin.plugin_id in by_id:
                raise RegistryError(f"duplicate plugin id: {plugin.plugin_id}")
            by_id[plugin.plugin_id] = plugin
            if plugin.descriptor is None:
                continue
            for check in plugin.descriptor.checks:
                check_id = plugin.descriptor.check_id(check)
                for alias in check.aliases:
                    owner = aliases.get(alias)
                    if owner is not None:
                        raise RegistryError(
                            f"alias {alias!r} is claimed by both {owner} and {check_id}"
                        )
                    aliases[alias] = check_id
        self._plugins = dict(sorted(by_id.items()))
        self._aliases = aliases

    @property
    def plugins(self) -> tuple[InstalledPlugin, ...]:
        return tuple(self._plugins.values())

    def get(self, plugin_id: str) -> InstalledPlugin | None:
        return self._plugins.get(plugin_id)

    def checks(self) -> tuple[RegisteredCheck, ...]:
        return tuple(
            RegisteredCheck(p, c)
            for p in self._plugins.values()
            if p.descriptor is not None
            for c in p.descriptor.checks
        )

    def check(self, check_id: str) -> RegisteredCheck | None:
        """Look up ``<plugin-id>/<check-id>`` or a built-in module alias."""
        check_id = self._aliases.get(check_id, check_id)
        plugin_id, _, local = check_id.partition("/")
        plugin = self._plugins.get(plugin_id)
        if plugin is None or plugin.descriptor is None:
            return None
        for check in plugin.descriptor.checks:
            if check.id == local:
                return RegisteredCheck(plugin, check)
        return None

    def alias_owner(self, module_key: str) -> str | None:
        return self._aliases.get(module_key)


# ---- inspection ------------------------------------------------------------------------


@dataclass(frozen=True)
class PackageInfo:
    path: Path
    digest: str
    descriptor: PluginDescriptor
    incompatible: str | None


def inspect_package(path: Path, host: HostApi = HOST_API) -> PackageInfo:
    """Digest and validate a local package. Read-only; registers nothing.

    The descriptor is parsed from the very bytes that went into the digest, so the metadata
    that gets stored always belongs to the package contents the digest pins.
    """
    try:
        root = path.expanduser().resolve(strict=True)
        digest, captured = scan_package(
            root, capture=(DESCRIPTOR_FILE,), capture_limit=MAX_DESCRIPTOR_BYTES
        )
        if DESCRIPTOR_FILE not in captured:
            raise DescriptorError(f"no {DESCRIPTOR_FILE} in {root}")
        descriptor = parse_descriptor_bytes(captured[DESCRIPTOR_FILE])
    except (OSError, RuntimeError) as exc:
        raise RegistryError(f"cannot read plugin package {path}: {exc}") from exc
    except PackageError as exc:
        raise RegistryError(str(exc)) from exc
    except DescriptorError as exc:
        raise RegistryError(str(exc), exc.problems) from exc
    return PackageInfo(root, digest, descriptor, incompatibility(descriptor.host_api, host))


# ---- registration ----------------------------------------------------------------------


class Action(StrEnum):
    REGISTER = "register"
    UPGRADE = "upgrade"
    DOWNGRADE = "downgrade"
    REINSTALL = "reinstall"
    UNCHANGED = "unchanged"
    REMOVE = "remove"


@dataclass(frozen=True)
class RegistrationResult:
    action: Action
    package: PackageInfo
    previous_version: str | None
    removed_checks: tuple[str, ...]
    added_checks: tuple[str, ...]
    applied: bool


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _action(previous: StoredPlugin | None, info: PackageInfo) -> Action:
    if previous is None:
        return Action.REGISTER
    new, old = semver_key(info.descriptor.plugin_version), semver_key(previous.plugin_version)
    if new > old:
        return Action.UPGRADE
    if new < old:
        return Action.DOWNGRADE
    if previous.package_digest == info.digest and previous.source_path == str(info.path):
        return Action.UNCHANGED
    return Action.REINSTALL


def register_package(
    store: Store,
    path: Path,
    pinned_digest: str,
    *,
    upgrade: bool = False,
    dry_run: bool = False,
    host: HostApi = HOST_API,
) -> RegistrationResult:
    """Register (or with ``upgrade`` replace) a plugin after verifying its pinned digest."""
    if not is_digest(pinned_digest):
        raise RegistryError("pinned digest must look like sha256:<64 lowercase hex digits>")
    info = inspect_package(path, host)
    if info.digest != pinned_digest:
        raise RegistryError(
            "package digest does not match the pinned digest; review the package and pin again",
            (f"pinned:   {pinned_digest}", f"computed: {info.digest}"),
        )
    if info.incompatible:
        raise RegistryError(f"{info.descriptor.plugin_id}: incompatible: {info.incompatible}")

    plugin_id = info.descriptor.plugin_id
    new_checks = {info.descriptor.check_id(c) for c in info.descriptor.checks}
    registered_at = _now()
    candidate = InstalledPlugin(
        plugin_id,
        info.descriptor.plugin_version,
        info.digest,
        str(info.path),
        registered_at,
        info.descriptor,
        Availability.AVAILABLE,
    )

    # The existence, upgrade and alias checks run in the same transaction as the write, so a
    # concurrent registration cannot slip in between them and be silently replaced.
    with store.plugin_transaction() as tx:
        previous = tx.get_plugin(plugin_id)
        if previous is not None and not upgrade:
            raise RegistryError(
                f"{plugin_id} {previous.plugin_version} is already registered;"
                " pass --upgrade to replace it"
            )
        old_checks: set[str] = set()
        if previous is not None:
            try:
                old_checks = {
                    f"{plugin_id}/{c.id}"
                    for c in PluginDescriptor.model_validate_json(previous.descriptor_json).checks
                }
            except ValueError:
                old_checks = set()
        others = [
            _installed(row, verify=False, host=host)
            for row in tx.list_plugins()
            if row.plugin_id != plugin_id
        ]
        PluginRegistry([*others, candidate])  # raises on alias conflicts

        action = _action(previous, info)
        removed = tuple(sorted(old_checks - new_checks))
        added = tuple(sorted(new_checks - old_checks))
        previous_version = previous.plugin_version if previous else None
        if not (dry_run or action is Action.UNCHANGED):
            note = f"removed checks: {', '.join(removed)}" if removed else None
            tx.save_plugin(
                StoredPlugin(
                    plugin_id,
                    info.descriptor.plugin_version,
                    info.digest,
                    str(info.path),
                    info.descriptor.model_dump_json(),
                    registered_at,
                ),
                PluginEvent(
                    plugin_id,
                    action.value,
                    previous_version,
                    info.descriptor.plugin_version,
                    info.digest,
                    str(host),
                    note,
                    registered_at,
                ),
            )
            return RegistrationResult(action, info, previous_version, removed, added, applied=True)
    return RegistrationResult(action, info, previous_version, removed, added, applied=False)


def unregister(store: Store, plugin_id: str, host: HostApi = HOST_API) -> bool:
    previous = store.get_plugin(plugin_id)
    if previous is None:
        return False
    return store.remove_plugin(
        plugin_id,
        PluginEvent(
            plugin_id,
            Action.REMOVE.value,
            previous.plugin_version,
            None,
            previous.package_digest,
            str(host),
            "registration removed; historical reports are kept",
            _now(),
        ),
    )


# ---- loading ---------------------------------------------------------------------------


def _installed(row: StoredPlugin, *, verify: bool, host: HostApi) -> InstalledPlugin:
    def make(
        descriptor: PluginDescriptor | None, availability: Availability, reason: str | None = None
    ) -> InstalledPlugin:
        return InstalledPlugin(
            row.plugin_id,
            row.plugin_version,
            row.package_digest,
            row.source_path,
            row.registered_at,
            descriptor,
            availability,
            reason,
        )

    try:
        descriptor = PluginDescriptor.model_validate_json(row.descriptor_json)
    except ValueError:
        return make(None, Availability.INVALID, "stored descriptor no longer validates")
    reason = incompatibility(descriptor.host_api, host)
    if reason:
        return make(descriptor, Availability.INCOMPATIBLE, reason)
    if verify:
        source = Path(row.source_path)
        if not source.is_dir():
            return make(descriptor, Availability.MISSING, f"package not found at {source}")
        try:
            current = package_digest(source)
        except PackageError as exc:
            return make(descriptor, Availability.MISSING, str(exc))
        if current != row.package_digest:
            return make(
                descriptor,
                Availability.DIGEST_MISMATCH,
                "package contents changed since registration; review and re-register",
            )
    return make(descriptor, Availability.AVAILABLE)


def load_registry(store: Store, *, verify: bool = True, host: HostApi = HOST_API) -> PluginRegistry:
    """Build the shared registry. With ``verify`` each package is re-digested on disk."""
    return PluginRegistry(_installed(r, verify=verify, host=host) for r in store.list_plugins())
