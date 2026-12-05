from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from sarasec.config.loader import ConfigError, load_manifest


def write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def base() -> dict[str, object]:
    return {
        "schema_version": 1,
        "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
    }


def test_demo_manifest_loads(demo_manifest: Path) -> None:
    loaded = load_manifest(demo_manifest)
    assert loaded.manifest.target.id == "demo-app"
    assert len(loaded.digest) == 64


def test_digest_is_stable_across_key_order(tmp_path: Path) -> None:
    a = base()
    b = dict(reversed(list(a.items())))
    assert load_manifest(write(tmp_path, a)).digest == load_manifest(write(tmp_path, b)).digest


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.update(unknown_key=1),
        lambda m: m.update(schema_version=2),
        lambda m: m["target"].update(components={"api": "../outside"}),
        lambda m: m["target"].update(components={"api": "/etc"}),
        lambda m: m["target"].update(components={"api": "C:\\x"}),
        lambda m: m["target"].update(languages=[]),
        lambda m: m["target"].update(languages=["cobol"]),
        lambda m: m["target"].update(environments=["production"]),
        lambda m: m.update(checks={"quality": {"nope": {"mode": "audit"}}}),
        lambda m: m.update(checks={"assist": {"llm_review": {"mode": "gate"}}}),
        lambda m: m.update(checks={"security": {"secrets": {"mode": "audit", "engine": "x"}}}),
        lambda m: m.update(checks={"security": {"secrets": {"mode": "audit", "token": "s"}}}),
        lambda m: m.update(profiles={"p": ["quality.nope"]}),
        lambda m: m.update(execution={"default_profile": "missing"}),
        lambda m: m.update(execution={"network": "allowed"}),
        lambda m: m.update(network_tests={"allowed_hosts": ["https://x.test"]}),
        lambda m: m.update(network_tests={"max_requests": 10**9}),
    ],
)
def test_invalid_manifests_are_rejected(tmp_path: Path, mutate) -> None:  # type: ignore[no-untyped-def]
    data = base()
    mutate(data)
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, data))


def test_unquoted_yaml_off_is_accepted_as_off(tmp_path: Path) -> None:
    path = tmp_path / "m.yaml"
    path.write_text(
        "schema_version: 1\ntarget: {id: t1, repository: o/r, languages: [python]}\n"
        "checks:\n  security:\n    dast: {mode: off}\n",
        encoding="utf-8",
    )
    assert load_manifest(path).manifest.checks["security"]["dast"].mode.value == "off"


def test_non_mapping_and_missing_file(tmp_path: Path) -> None:
    p = tmp_path / "x.yaml"
    p.write_text("- 1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_manifest(p)
    with pytest.raises(ConfigError):
        load_manifest(tmp_path / "absent.yaml")


def test_symlink_loop_is_a_config_error(tmp_path: Path) -> None:
    path = tmp_path / "loop.yaml"
    try:
        path.symlink_to(path.name)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks is unavailable")
    with pytest.raises(ConfigError, match="cannot (resolve manifest path|read manifest)"):
        load_manifest(path)
