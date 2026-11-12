from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from sarasec.config.loader import ConfigError, load_manifest
from sarasec.config.schema import MAX_WAIVER_DAYS
from sarasec.findings.models import Confidence, Severity

FP = "a" * 64


def manifest(tmp_path: Path, **extra: Any) -> Path:
    data: dict[str, Any] = {
        "schema_version": 1,
        "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
        **extra,
    }
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def waiver(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": "w1",
        "module": "quality.ruff",
        "fingerprint": FP,
        "reason": "legacy module scheduled for removal",
        "approver": "wiktor",
        "created": "2026-01-10",
        "expires": "2026-03-10",
    }
    body.update(over)
    return body


def test_defaults_need_no_policy_block(tmp_path: Path) -> None:
    loaded = load_manifest(manifest(tmp_path))
    threshold = loaded.manifest.policy.threshold_for("quality.ruff")
    assert (threshold.min_severity, threshold.min_confidence) == (Severity.LOW, Confidence.MEDIUM)
    assert loaded.manifest.waivers == ()


def test_threshold_resolution_prefers_the_module_then_default(tmp_path: Path) -> None:
    thresholds = {
        "default": {"min_severity": "medium"},
        "security.secrets": {"min_severity": "info", "min_confidence": "low"},
    }
    policy = load_manifest(manifest(tmp_path, policy={"thresholds": thresholds})).manifest.policy
    assert policy.threshold_for("quality.ruff").min_severity is Severity.MEDIUM
    assert policy.threshold_for("security.secrets").min_severity is Severity.INFO
    assert policy.threshold_for("security.secrets").min_confidence is Confidence.LOW


def test_threshold_for_unknown_module_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as caught:
        load_manifest(manifest(tmp_path, policy={"thresholds": {"quality.nope": {}}}))
    assert "unknown module" in " ".join(caught.value.problems)


def test_plugin_check_ids_are_valid_threshold_and_waiver_targets(tmp_path: Path) -> None:
    loaded = load_manifest(
        manifest(
            tmp_path,
            policy={"thresholds": {"org.sarasec.quality/ruff": {"min_severity": "high"}}},
            waivers=[waiver(module="org.sarasec.quality/ruff")],
        )
    )
    assert loaded.manifest.waivers[0].expires == date(2026, 3, 10)


def test_a_complete_waiver_loads_with_either_scope(tmp_path: Path) -> None:
    by_rule = waiver(id="w2", fingerprint=None, rule_id="E501", path="src/legacy/**")
    by_rule.pop("fingerprint")
    loaded = load_manifest(manifest(tmp_path, waivers=[waiver(), by_rule]))
    assert [w.id for w in loaded.manifest.waivers] == ["w1", "w2"]


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"fingerprint": None}, "either fingerprint"),
        ({"rule_id": "E501", "path": "src/**"}, "either fingerprint"),
        ({"fingerprint": "XYZ"}, "64 lowercase hex"),
        ({"reason": "short"}, "at least 10"),
        ({"approver": " "}, "printable text"),
        ({"expires": "2026-01-10"}, "after created"),
        ({"expires": "2026-12-31"}, f"at most {MAX_WAIVER_DAYS} days"),
        ({"module": "quality.nope"}, "unknown module"),
        ({"unknown": 1}, "Extra inputs"),
    ],
)
def test_incomplete_or_unbounded_waivers_are_rejected(
    tmp_path: Path, override: dict[str, Any], message: str
) -> None:
    with pytest.raises(ConfigError) as caught:
        load_manifest(manifest(tmp_path, waivers=[waiver(**override)]))
    assert message in " ".join(caught.value.problems)


@pytest.mark.parametrize(
    "path",
    ["**", "*", "**/*.py", "*/*", "../src", "/etc", "C:\\x", "src\\x"],
)
def test_a_blanket_or_unsafe_path_scope_is_rejected(tmp_path: Path, path: str) -> None:
    body = waiver(rule_id="E501", path=path)
    body.pop("fingerprint")
    with pytest.raises(ConfigError):
        load_manifest(manifest(tmp_path, waivers=[body]))


def test_a_rule_waiver_needs_both_halves(tmp_path: Path) -> None:
    body = waiver(rule_id="E501")
    body.pop("fingerprint")
    with pytest.raises(ConfigError, match="failed validation"):
        load_manifest(manifest(tmp_path, waivers=[body]))


def test_duplicate_waiver_ids_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as caught:
        load_manifest(manifest(tmp_path, waivers=[waiver(), waiver()]))
    assert "duplicate waiver id" in " ".join(caught.value.problems)


def test_waivers_change_the_manifest_digest(tmp_path: Path) -> None:
    plain = load_manifest(manifest(tmp_path)).digest
    waived = load_manifest(manifest(tmp_path, waivers=[waiver()])).digest
    assert plain != waived


def test_a_fingerprint_waiver_approves_one_occurrence_unless_told_otherwise(
    tmp_path: Path,
) -> None:
    loaded = load_manifest(manifest(tmp_path, waivers=[waiver(), waiver(id="w2", occurrences=3)]))
    assert [w.occurrences for w in loaded.manifest.waivers] == [1, 3]


@pytest.mark.parametrize("count", [0, -1, 1001])
def test_the_occurrence_bound_must_be_sane(tmp_path: Path, count: int) -> None:
    with pytest.raises(ConfigError):
        load_manifest(manifest(tmp_path, waivers=[waiver(occurrences=count)]))


def test_occurrences_belong_to_fingerprint_waivers_only(tmp_path: Path) -> None:
    body = waiver(rule_id="E501", path="src/legacy/**", occurrences=2)
    body.pop("fingerprint")
    with pytest.raises(ConfigError) as caught:
        load_manifest(manifest(tmp_path, waivers=[body]))
    assert "fingerprint waivers only" in " ".join(caught.value.problems)
