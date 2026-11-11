from __future__ import annotations

import os
import shutil
import sys
import threading
from pathlib import Path

import pytest
import yaml

from sarasec.core.store import Store
from sarasec.plugins import conformance, registry
from sarasec.plugins.compat import HOST_API, HostApi
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.descriptor import (
    CheckDescriptor,
    DescriptorError,
    StringOption,
    load_descriptor,
    parse_descriptor,
    semver_key,
)
from sarasec.plugins.package import PackageError, package_digest, scan_package
from sarasec.plugins.registry import (
    Action,
    Availability,
    RegistryError,
    load_registry,
    register_package,
    unregister,
)


def make_package(root: Path, **changes: object) -> Path:
    shutil.copytree(conformance.sample_plugin(), root)
    if changes:
        path = root / "sarasec-plugin.yaml"
        data = yaml.safe_load(path.read_text())
        data.update(changes)
        path.write_text(yaml.safe_dump(data, sort_keys=False))
    return root


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "store")


@pytest.fixture
def pkg(tmp_path: Path) -> Path:
    return make_package(tmp_path / "sample")


# ---- package digest --------------------------------------------------------------------


def test_digest_is_stable_and_content_sensitive(pkg: Path, tmp_path: Path) -> None:
    first = package_digest(pkg)
    assert first.startswith("sha256:") and first == package_digest(pkg)
    copy = tmp_path / "copy"
    shutil.copytree(pkg, copy)
    assert package_digest(copy) == first, "digest must not depend on location or mtimes"
    (copy / "README.md").write_text("changed\n")
    assert package_digest(copy) != first


def test_digest_ignores_bytecode_caches(pkg: Path) -> None:
    before = package_digest(pkg)
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "x.cpython-312.pyc").write_bytes(b"\0")
    (pkg / "y.pyc").write_bytes(b"\0")
    assert package_digest(pkg) == before


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlinks_are_refused(pkg: Path, tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("s")
    os.symlink(outside, pkg / "link.txt")
    with pytest.raises(PackageError, match="symlink"):
        package_digest(pkg)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_directory_symlinks_are_refused(pkg: Path, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", pkg / "linked", target_is_directory=True)
    with pytest.raises(PackageError, match="symlink"):
        package_digest(pkg)


def test_special_files_are_refused(pkg: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("FIFOs are POSIX-only")
    os.mkfifo(pkg / "pipe")
    with pytest.raises(PackageError, match="special file"):
        package_digest(pkg)


# ---- descriptor loading -----------------------------------------------------------------


def test_missing_descriptor(tmp_path: Path) -> None:
    with pytest.raises(DescriptorError, match="no sarasec-plugin.yaml"):
        load_descriptor(tmp_path)


def test_oversized_descriptor_is_refused(pkg: Path) -> None:
    (pkg / "sarasec-plugin.yaml").write_text("# " + "x" * 300_000)
    with pytest.raises(DescriptorError, match="too large"):
        load_descriptor(pkg)


def test_yaml_tags_are_not_executed(pkg: Path) -> None:
    (pkg / "sarasec-plugin.yaml").write_text("!!python/object/apply:os.system ['echo pwned']\n")
    with pytest.raises(DescriptorError, match="not valid YAML"):
        load_descriptor(pkg)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_descriptor_symlink_is_refused(pkg: Path, tmp_path: Path) -> None:
    real = tmp_path / "real.yaml"
    (pkg / "sarasec-plugin.yaml").rename(real)
    os.symlink(real, pkg / "sarasec-plugin.yaml")
    with pytest.raises(DescriptorError, match="regular file"):
        load_descriptor(pkg)


def test_semver_precedence() -> None:
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.10.0",
    ]
    assert sorted(ordered, key=semver_key) == ordered
    assert semver_key("1.0.0+build.5") == semver_key("1.0.0")


# ---- registration -----------------------------------------------------------------------


def test_register_requires_the_pinned_digest(store: Store, pkg: Path) -> None:
    with pytest.raises(RegistryError, match="sha256:"):
        register_package(store, pkg, "deadbeef")
    with pytest.raises(RegistryError, match="does not match the pinned digest"):
        register_package(store, pkg, "sha256:" + "0" * 64)
    assert store.list_plugins() == []


def test_register_and_load(store: Store, pkg: Path) -> None:
    result = register_package(store, pkg, package_digest(pkg))
    assert result.action is Action.REGISTER and result.applied
    registry = load_registry(store)
    plugin = registry.get("org.example.sample")
    assert plugin is not None and plugin.availability is Availability.AVAILABLE
    assert [c.check_id for c in registry.checks()] == [
        "org.example.sample/lint",
        "org.example.sample/review",
        "org.example.sample/artifact_ingest",
    ]
    assert [e.action for e in store.plugin_events("org.example.sample")] == ["register"]


def test_dry_run_writes_nothing(store: Store, pkg: Path) -> None:
    result = register_package(store, pkg, package_digest(pkg), dry_run=True)
    assert result.action is Action.REGISTER and not result.applied
    assert store.list_plugins() == []


def test_duplicate_registration_needs_upgrade(store: Store, pkg: Path, tmp_path: Path) -> None:
    register_package(store, pkg, package_digest(pkg))
    again = register_package(store, pkg, package_digest(pkg), upgrade=True)
    assert again.action is Action.UNCHANGED and not again.applied
    newer = make_package(tmp_path / "v2", plugin_version="1.1.0")
    with pytest.raises(RegistryError, match="already registered"):
        register_package(store, newer, package_digest(newer))


def test_upgrade_and_downgrade_are_recorded(store: Store, pkg: Path, tmp_path: Path) -> None:
    register_package(store, pkg, package_digest(pkg))
    data = yaml.safe_load((pkg / "sarasec-plugin.yaml").read_text())
    v2 = make_package(tmp_path / "v2", plugin_version="2.0.0", checks=data["checks"][:1])
    up = register_package(store, v2, package_digest(v2), upgrade=True)
    assert up.action is Action.UPGRADE and up.previous_version == "1.0.0"
    assert up.removed_checks == (
        "org.example.sample/artifact_ingest",
        "org.example.sample/review",
    )
    down = register_package(store, pkg, package_digest(pkg), upgrade=True)
    assert down.action is Action.DOWNGRADE
    events = store.plugin_events("org.example.sample")
    assert [(e.action, e.from_version, e.to_version) for e in events] == [
        ("register", None, "1.0.0"),
        ("upgrade", "1.0.0", "2.0.0"),
        ("downgrade", "2.0.0", "1.0.0"),
    ]
    assert events[1].note and "artifact_ingest" in events[1].note


def test_incompatible_plugin_is_refused(store: Store, tmp_path: Path) -> None:
    pkg = make_package(tmp_path / "p", host_api={"major": 2})
    with pytest.raises(RegistryError, match="incompatible"):
        register_package(store, pkg, package_digest(pkg))


def test_invalid_descriptor_is_refused_with_problems(store: Store, tmp_path: Path) -> None:
    pkg = make_package(tmp_path / "p", unexpected=True)
    with pytest.raises(RegistryError) as info:
        register_package(store, pkg, package_digest(pkg))
    assert any("unexpected" in p for p in info.value.problems)


def test_alias_conflicts_between_plugins_fail(store: Store, tmp_path: Path) -> None:
    alias_check = {
        "id": "ruff",
        "title": "Ruff",
        "category": "quality",
        "kind": "deterministic",
        "contexts": ["local"],
        "modes": ["off", "audit"],
        "aliases": ["quality.ruff"],
    }
    a = make_package(tmp_path / "a", plugin_id="org.example.a", checks=[alias_check])
    b = make_package(tmp_path / "b", plugin_id="org.example.b", checks=[alias_check])
    register_package(store, a, package_digest(a))
    with pytest.raises(RegistryError, match="claimed by both"):
        register_package(store, b, package_digest(b))
    registry = load_registry(store)
    assert registry.alias_owner("quality.ruff") == "org.example.a/ruff"
    found = registry.check("quality.ruff")
    assert found is not None and found.check_id == "org.example.a/ruff"


def test_tampered_or_moved_package_is_unavailable(store: Store, pkg: Path) -> None:
    register_package(store, pkg, package_digest(pkg))
    (pkg / "README.md").write_text("tampered\n")
    plugin = load_registry(store).get("org.example.sample")
    assert plugin is not None and plugin.availability is Availability.DIGEST_MISMATCH
    assert not load_registry(store).checks()[0].available
    shutil.rmtree(pkg)
    plugin = load_registry(store).get("org.example.sample")
    assert plugin is not None and plugin.availability is Availability.MISSING


def test_host_upgrade_can_make_a_plugin_incompatible(store: Store, pkg: Path) -> None:
    register_package(store, pkg, package_digest(pkg))
    plugin = load_registry(store, host=HostApi(2, 0)).get("org.example.sample")
    assert plugin is not None and plugin.availability is Availability.INCOMPATIBLE
    assert plugin.reason and "1.x" in plugin.reason


def test_unregister_keeps_history(store: Store, pkg: Path) -> None:
    register_package(store, pkg, package_digest(pkg))
    assert unregister(store, "org.example.sample")
    assert not unregister(store, "org.example.sample")
    assert load_registry(store).plugins == ()
    assert [e.action for e in store.plugin_events("org.example.sample")] == [
        "register",
        "remove",
    ]


def test_registration_does_not_modify_the_package(store: Store, pkg: Path) -> None:
    before = sorted((p.relative_to(pkg).as_posix(), p.stat().st_mtime_ns) for p in pkg.rglob("*"))
    register_package(store, pkg, package_digest(pkg))
    load_registry(store)
    after = sorted((p.relative_to(pkg).as_posix(), p.stat().st_mtime_ns) for p in pkg.rglob("*"))
    assert before == after


# ---- check configuration ----------------------------------------------------------------


def _lint() -> tuple[str, CheckDescriptor]:
    descriptor = load_descriptor(conformance.sample_plugin())
    check = descriptor.checks[0]
    return descriptor.check_id(check), check


def test_defaults_and_overrides() -> None:
    check_id, check = _lint()
    eff = effective_check_config(check_id, check, {"max_line_length": 120})
    assert eff.values == {
        "exclude": [],
        "max_line_length": 120,
        "profile": "recommended",
        "strict": False,
    }
    assert eff.sources["max_line_length"] == "settings"
    assert eff.sources["strict"] == "default"
    same = effective_check_config(check_id, check, {"max_line_length": 120})
    assert same.digest == eff.digest
    other = effective_check_config(check_id, check, {})
    assert other.digest != eff.digest


@pytest.mark.parametrize(
    ("settings", "problem"),
    [
        ({"unknown": 1}, "unknown: unknown setting"),
        ({"max_line_length": 10}, "outside [40, 400]"),
        ({"max_line_length": True}, "expected an integer"),
        ({"strict": "yes"}, "expected a boolean"),
        ({"profile": "everything"}, "must be one of"),
        ({"exclude": "src"}, "expected a list of strings"),
        ({"exclude": ["x"] * 33}, "more than 32 entries"),
        ({"exclude": ["a\x1b[31m"]}, "printable"),
    ],
)
def test_invalid_settings_fail(settings: dict[str, object], problem: str) -> None:
    check_id, check = _lint()
    with pytest.raises(CheckConfigError) as info:
        effective_check_config(check_id, check, settings)
    assert any(problem in p for p in info.value.problems), info.value.problems


def test_required_settings_without_default() -> None:
    descriptor = load_descriptor(conformance.sample_plugin())
    check = descriptor.checks[0].model_copy(
        update={
            "config": descriptor.checks[0].config.model_copy(
                update={
                    "options": {
                        "token_env": descriptor.checks[0]
                        .config.options["profile"]
                        .model_copy(update={"default": None})
                    }
                }
            )
        }
    )
    with pytest.raises(CheckConfigError, match="1 problem"):
        effective_check_config("x/y", check, {})


def test_defaults_are_validated_like_overrides() -> None:
    check_id, check = _lint()
    bad = StringOption.model_construct(type="string", max_length=10, default="a\x1b[2Jb")
    check = check.model_copy(
        update={"config": check.config.model_copy(update={"options": {"note": bad}})}
    )
    with pytest.raises(CheckConfigError) as info:
        effective_check_config(check_id, check, {})
    assert any("invalid default for note" in p for p in info.value.problems)
    assert effective_check_config(check_id, check, {"note": "fine"}).values == {"note": "fine"}


@pytest.mark.parametrize(
    "option",
    [
        {"type": "string", "max_length": 9, "default": "a\x1bb"},
        {"type": "string_list", "max_items": 2, "max_length": 9, "default": ["ok", "a\x9bb"]},
    ],
)
def test_descriptor_rejects_control_characters_in_defaults(option: dict[str, object]) -> None:
    data = yaml.safe_load((conformance.sample_plugin() / "sarasec-plugin.yaml").read_text())
    data["checks"][0]["config"]["options"] = {"note": option}
    with pytest.raises(DescriptorError) as info:
        parse_descriptor(data)
    assert any("control characters" in p for p in info.value.problems), info.value.problems


# ---- registration races and snapshots ---------------------------------------------------


def test_concurrent_registration_of_one_id_registers_exactly_once(
    store: Store, pkg: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    digest = package_digest(pkg)
    store.list_plugins()  # create and migrate the database first; this test is about registration
    workers = 6
    gate = threading.Barrier(workers)
    real_inspect = registry.inspect_package

    def inspect_together(path: Path, host: HostApi = HOST_API) -> registry.PackageInfo:
        info = real_inspect(path, host)
        gate.wait(timeout=10)  # every thread reaches the registration step together
        return info

    monkeypatch.setattr(registry, "inspect_package", inspect_together)
    outcomes: list[str] = []

    def attempt() -> None:
        try:
            result = register_package(store, pkg, digest)
            outcomes.append(result.action.value)
        except RegistryError as exc:
            outcomes.append(str(exc))
        except Exception as exc:  # a crashed worker must fail the test, not vanish
            outcomes.append(f"unexpected {exc!r}")

    threads = [threading.Thread(target=attempt) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("register") == 1, outcomes
    assert all("already registered" in o for o in outcomes if o != "register"), outcomes
    assert [e.action for e in store.plugin_events("org.example.sample")] == ["register"]


def test_stored_descriptor_is_the_one_that_was_digested(
    store: Store, pkg: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    descriptor_path = pkg / "sarasec-plugin.yaml"
    original = descriptor_path.read_bytes()
    digest = package_digest(pkg)
    real_scan = scan_package

    def scan_then_swap(*args: object, **kwargs: object) -> object:
        result = real_scan(*args, **kwargs)  # type: ignore[arg-type]
        # Swap in unreviewed metadata after the digest was taken, then restore it.
        descriptor_path.write_bytes(original.replace(b"title:", b"title: SWAPPED ", 1))
        return result

    def restore(*_: object) -> None:
        descriptor_path.write_bytes(original)

    monkeypatch.setattr("sarasec.plugins.registry.scan_package", scan_then_swap)
    result = register_package(store, pkg, digest)
    restore()
    assert "SWAPPED" not in result.package.descriptor.title
    stored = store.get_plugin("org.example.sample")
    assert stored is not None and "SWAPPED" not in stored.descriptor_json
    assert package_digest(pkg) == digest


def test_scan_package_captures_the_bytes_it_hashed(pkg: Path) -> None:
    digest, captured = scan_package(pkg, capture=("sarasec-plugin.yaml", "absent.txt"))
    assert digest == package_digest(pkg)
    assert captured == {"sarasec-plugin.yaml": (pkg / "sarasec-plugin.yaml").read_bytes()}
    _, truncated = scan_package(pkg, capture=("sarasec-plugin.yaml",), capture_limit=10)
    assert len(truncated["sarasec-plugin.yaml"]) == 11
