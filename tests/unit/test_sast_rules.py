"""The SaraSec SAST rule pack: every rule needs a positive and a negative synthetic fixture."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from bundle_support import ROOT, SECURITY_DIR

RULES = SECURITY_DIR / "rules" / "sarasec-sast.yaml"
FIXTURES = ROOT / "tests" / "fixtures" / "sast"


def rule_ids() -> list[str]:
    return [r["id"] for r in yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]]


def annotated(kind: str) -> set[str]:
    pattern = re.compile(rf"(?:#|//)\s*{kind}:\s*(\S+)")
    return {
        m.group(1)
        for f in FIXTURES.glob("sarasec-sast.*")
        for m in pattern.finditer(f.read_text(encoding="utf-8"))
    }


def test_the_pack_has_unique_namespaced_rules_with_metadata() -> None:
    ids = rule_ids()
    assert len(ids) == len(set(ids)) >= 10
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
    for rule in rules:
        assert rule["id"].startswith("sarasec-"), rule["id"]
        assert rule["metadata"]["confidence"] in {"HIGH", "MEDIUM", "LOW"}, rule["id"]
        assert rule["metadata"]["cwe"].startswith("CWE-"), rule["id"]
        assert rule["severity"] in {"ERROR", "WARNING", "INFO"}, rule["id"]


def test_every_rule_has_a_positive_and_a_negative_fixture() -> None:
    ids = set(rule_ids())
    assert annotated("ruleid") == ids, "a rule without a positive fixture, or a stale fixture"
    assert annotated("ok") == ids, "a rule without a negative fixture, or a stale fixture"


@pytest.mark.security_integration
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")
def test_semgrep_agrees_with_every_annotation(tmp_path: Path) -> None:
    # `semgrep --test` pairs a rule file with fixtures that share its file name stem.
    shutil.copy(RULES, tmp_path / RULES.name)
    for fixture in FIXTURES.glob("sarasec-sast.*"):
        shutil.copy(fixture, tmp_path / fixture.name)
    proc = subprocess.run(
        ["semgrep", "--test", "--metrics=off", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0 and "All tests passed" in proc.stdout, proc.stdout + proc.stderr
