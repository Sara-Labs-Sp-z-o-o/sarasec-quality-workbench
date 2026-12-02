from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
EXAMPLE = ROOT / "examples" / "ci" / "github-actions.yml"


@pytest.fixture(scope="module")
def workflow() -> dict[Any, Any]:
    loaded = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def steps(workflow: dict[Any, Any]) -> list[dict[Any, Any]]:
    return list(workflow["jobs"]["sarasec"]["steps"])


def test_the_workflow_runs_untrusted_code_unprivileged(workflow: dict[Any, Any]) -> None:
    triggers = workflow[True] if True in workflow else workflow["on"]  # YAML 1.1 reads `on` as True
    assert set(triggers) == {"pull_request"}
    assert workflow["permissions"] == {"contents": "read"}
    assert "pull_request_target" not in EXAMPLE.read_text(encoding="utf-8")
    for step in steps(workflow):
        if str(step.get("uses", "")).startswith("actions/checkout"):
            assert step["with"]["persist-credentials"] is False


def test_policy_and_waivers_come_from_the_base_revision(workflow: dict[Any, Any]) -> None:
    commands = "\n".join(s.get("run", "") for s in steps(workflow))
    assert commands.count('--manifest "base/$MANIFEST"') == 2
    assert commands.count("--context pull_request") == 2
    assert '--manifest "head/' not in commands
    checkouts = [s for s in steps(workflow) if "checkout" in str(s.get("uses", ""))]
    assert {c["with"]["path"] for c in checkouts} == {"head", "base"}
    base = next(c for c in checkouts if c["with"]["path"] == "base")
    assert base["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"


@pytest.mark.parametrize("wrong_revision", (None, "BASE_SHA", "HEAD_SHA"))
def test_checkout_validation_precedes_scans(
    workflow: dict[Any, Any], tmp_path: Path, wrong_revision: str | None
) -> None:
    bash = shutil.which("bash")
    if bash is None or shutil.which("git") is None:
        pytest.skip("the example workflow uses Bash and Git")
    all_steps = steps(workflow)
    verify = next(
        step for step in all_steps if step.get("name") == "Verify the base and head checkouts"
    )
    verify_at = all_steps.index(verify)
    assert all(
        index < verify_at
        for index, step in enumerate(all_steps)
        if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    assert all("sarasec run" not in step.get("run", "") for step in all_steps[:verify_at])

    env = dict(os.environ)
    for name in ("base", "head"):
        checkout = tmp_path / name
        checkout.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=CI test",
                "-c",
                "user.email=ci@example.test",
                "commit",
                "-qm",
                name,
                "--allow-empty",
            ],
            cwd=checkout,
            check=True,
        )
        env[f"{name.upper()}_SHA"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=checkout, text=True
        ).strip()
    actual = env.get(wrong_revision) if wrong_revision is not None else None
    if wrong_revision is not None:
        env[wrong_revision] = "0" * 40

    outcome = subprocess.run(
        [bash, "-e", "-c", verify["run"]], cwd=tmp_path, env=env, capture_output=True, check=False
    )
    assert outcome.returncode == (0 if wrong_revision is None else 1), outcome.stderr
    if wrong_revision is not None:
        side = wrong_revision.removesuffix("_SHA").lower()
        assert f"{side} checkout is at {actual}, expected {'0' * 40}".encode() in outcome.stderr
    for step in all_steps:
        if step.get("name") == "Export reports" or str(step.get("uses", "")).startswith(
            "actions/upload-artifact@"
        ):
            assert "steps.checkout_verification.outcome == 'success'" in step["if"]


def test_the_pull_request_scan_uses_the_baseline_and_fails_the_job_on_its_exit_code(
    workflow: dict[Any, Any],
) -> None:
    scan = next(s for s in steps(workflow) if "--baseline" in s.get("run", ""))
    assert (
        "--base " in scan["run"]
        and "--diff changes.diff" in scan["run"]
        and "-U0 -M" in scan["run"]
    )
    assert "set +e" not in scan["run"] and "|| true" not in scan["run"]


def test_the_baseline_scan_only_tolerates_the_exit_codes_that_leave_a_report(
    workflow: dict[Any, Any],
) -> None:
    base = next(s for s in steps(workflow) if "base-report.json" in s.get("run", ""))
    assert '[ "$code" -le 2 ] || exit "$code"' in base["run"]
