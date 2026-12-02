"""quality.tests: ingest JUnit XML test results (plugin protocol 1).

JUnit XML is what pytest (``--junitxml``), Vitest, Playwright and most other runners can write.
Test commands are never executed here: they are arbitrary code, so the target's own CI runs them
and this check reads what they produced. What counts as "tests ran" is deliberately strict:

* the coverage is the number of tests that actually executed (passed, failed or errored);
* no test cases, or a suite where every test was skipped, analyzes nothing, so it is incomplete
  and never green;
* a failure and an execution error (collection or setup) are different rules;
* a test reported more than once inside one report with mixed outcomes, or carrying the
  runner's own retry markers, is reported as flaky rather than as a clean pass.

Reports are matched by their exact, digest-recorded contents; a stale report cannot be told apart
from a fresh one except by the CI that produced it.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any
from xml.etree.ElementTree import Element

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = "not configured: set reports to JUnit XML test results (for example pytest --junitxml)"
_RETRY_MARKERS = frozenset({"flakyFailure", "flakyError", "rerunFailure", "rerunError"})


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


@dataclass
class Case:
    artifact: str
    classname: str
    name: str
    file: str | None
    outcomes: list[str] = field(default_factory=list)
    detail: str = ""
    retried: bool = False
    file_unmapped: bool = False

    @property
    def display(self) -> str:
        return f"{self.classname}::{self.name}" if self.classname else self.name

    def verdict(self) -> str:
        failed = any(o in ("failed", "errored") for o in self.outcomes)
        passed = "passed" in self.outcomes
        if failed and passed:
            return "flaky"
        if failed:
            return "errored" if "errored" in self.outcomes else "failed"
        if passed:
            return "flaky" if self.retried else "passed"
        return "skipped"


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0] if lines else ""


def _case_outcome(element: Element) -> tuple[str, str, bool]:
    outcome, detail, retried = "passed", "", False
    for child in element:
        tag = local(child.tag)
        if tag in _RETRY_MARKERS:
            retried = True
        elif tag in ("failure", "error", "skipped") and outcome == "passed":
            outcome = {"failure": "failed", "error": "errored", "skipped": "skipped"}[tag]
            detail = child.get("message") or _first_line(child.text or "")
    return outcome, detail, retried


def _declared_mismatch(suite: Element, artifact: Artifact) -> list[dict[str, Any]]:
    """A suite that declares more failures or errors than its test cases show is contradictory.

    Counting descendants keeps nested suites from causing false alarms: a suite's own counts may
    include them, and more observed failures than declared are real failures anyway.
    """
    observed = {"failures": 0, "errors": 0}
    for case in suite.iter():
        if local(case.tag) != "testcase":
            continue
        tags = {local(c.tag) for c in case}
        observed["failures"] += "failure" in tags
        observed["errors"] += "error" in tags
    found: list[dict[str, Any]] = []
    for attr, seen in observed.items():
        value = suite.get(attr)
        declared = int(value) if value is not None and value.isdigit() else 0
        if declared > seen:
            name = suite.get("name") or "?"
            found.append(
                _bundle.finding(
                    "test.suite-error",
                    "high",
                    artifact.path,
                    f"suite {name} declares {declared} {attr} but its test cases show {seen}; "
                    "the report is incomplete or contradictory",
                    symbol=name,
                    diagnostic=f"{artifact.path}#{name}:{attr}",
                )
            )
    return found


def _suite_activity(root: Element, required: frozenset[str]) -> dict[str, bool]:
    observed: dict[str, bool] = {}
    suites = [root] if required else []
    while suites:
        suite = suites.pop()
        suites.extend(child for child in suite if local(child.tag) in {"testsuite", "testsuites"})
        name = suite.get("name")
        if local(suite.tag) != "testsuite" or name is None or name not in required:
            continue
        ran = any(
            local(child.tag) == "testcase"
            and bool(child.get("name", "").strip())
            and _case_outcome(child)[0] in {"passed", "failed"}
            for child in suite
        )
        observed[name] = observed.get(name, True) and ran
    return observed


def parse_report(
    artifact: Artifact,
    root: str,
    *,
    validate_aggregate_counts: bool = False,
    required_suites: frozenset[str] = frozenset(),
) -> tuple[list[Case], list[dict[str, Any]], dict[str, bool]]:
    """Return cases, contradictory suite findings and observed required suite activity."""
    tree = _bundle.parse_xml(artifact)
    if local(tree.tag) not in ("testsuites", "testsuite"):
        raise CheckError(f"{artifact.path} is not a JUnit XML report")
    cases: dict[tuple[str, str, str | None], Case] = {}
    suite_findings: list[dict[str, Any]] = []
    for element in tree.iter():
        tag = local(element.tag)
        if tag == "testcase":
            name = element.get("name") or ""
            classname = element.get("classname") or ""
            file = element.get("file")
            key = (classname, name, file)
            case = cases.setdefault(key, Case(artifact.path, classname, name, file))
            outcome, detail, retried = _case_outcome(element)
            case.outcomes.append(outcome)
            case.retried = case.retried or retried
            case.detail = case.detail or detail
        elif tag in ("testsuites", "testsuite") and validate_aggregate_counts:
            suite_findings += _declared_mismatch(element, artifact)
        elif tag == "testsuite" and any(local(c.tag) == "testcase" for c in element):
            suite_findings += _declared_mismatch(element, artifact)
        elif tag == "testsuite" and not any(
            local(c.tag) in ("testcase", "testsuite") for c in element
        ):
            bad = 0
            for attr in ("errors", "failures"):
                value = element.get(attr)
                bad += int(value) if value is not None and value.isdigit() else 0
            if bad:
                suite_findings.append(
                    _bundle.finding(
                        "test.suite-error",
                        "high",
                        artifact.path,
                        f"suite {element.get('name') or '?'} reported {bad} failure(s) "
                        "without any test case",
                        symbol=element.get("name"),
                        diagnostic=f"{artifact.path}#{element.get('name') or '?'}",
                    )
                )
    for case in cases.values():
        if case.file is not None:
            case.file = _bundle.locate(case.file, root)
            case.file_unmapped = case.file is None
    return list(cases.values()), suite_findings, _suite_activity(tree, required_suites)


def case_finding(case: Case, verdict: str) -> dict[str, Any]:
    rule, severity, text = {
        "failed": ("test.failed", "high", "test failed"),
        "errored": ("test.error", "high", "test could not run (setup or collection error)"),
        "flaky": (
            "test.flaky",
            "medium",
            "test is flaky (retried or reported with mixed outcomes)",
        ),
    }[verdict]
    message = f"{text}: {case.display}" + (f": {case.detail}" if case.detail else "")
    return _bundle.finding(
        rule,
        severity,
        case.file or case.artifact,  # no file attribute: refer to the report, not an invented path
        message,
        symbol=case.display,
        diagnostic=f"{case.artifact}#{case.display}",
    )


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(unit="tests", detail=HINT)
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    findings: list[dict[str, Any]] = []
    counts = {"passed": 0, "failed": 0, "errored": 0, "skipped": 0, "flaky": 0}
    required_suites = frozenset(config.get("required_suites", []))
    seen: dict[str, bool] = {}
    for artifact in artifacts.found:
        cases, suite_findings, activity = parse_report(
            artifact, root, required_suites=required_suites
        )
        for name, ran in activity.items():
            seen[name] = seen.get(name, True) and ran
        findings += suite_findings
        for case in cases:
            verdict = case.verdict()
            counts[verdict] += 1
            if verdict in ("failed", "errored", "flaky"):
                findings.append(case_finding(case, verdict))
    versions = {"junit-reports": artifacts.fingerprint()} if artifacts.found else {}
    total = sum(counts.values())
    executed = total - counts["skipped"]
    inactive = sorted(name for name in required_suites if not seen.get(name))
    summary = (
        f"{executed} ran ({counts['passed']} passed, {counts['failed']} failed, "
        f"{counts['errored']} errors, {counts['flaky']} flaky), {counts['skipped']} skipped, "
        f"{len(artifacts.found)} report(s)"
    )
    if artifacts.missing:
        detail, analyzed = _bundle.unreadable(artifacts.missing, "JUnit"), 0
    elif inactive:
        names = ", ".join(_bundle.clean(name, 60) for name in inactive)
        detail, analyzed = f"required JUnit suites missing or without a pass/fail case: {names}", 0
    elif total == 0:
        detail, analyzed = f"no tests discovered in {len(artifacts.found)} report(s)", 0
    elif executed == 0:
        detail, analyzed = f"all {counts['skipped']} tests were skipped; nothing ran", 0
    else:
        detail, analyzed = summary, executed
    return Result(
        findings=findings, analyzed=analyzed, unit="tests", detail=detail, versions=versions
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
