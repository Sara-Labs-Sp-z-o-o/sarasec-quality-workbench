"""quality.performance_budget: judge Lighthouse and benchmark reports against declared budgets.

SaraSec runs no browser and no benchmark. It reads the JSON the target's own CI produced:
Lighthouse (``lighthouse --output json``, one report per run) and pytest-benchmark
(``--benchmark-json``). The target declares the budgets; no threshold is invented. A budget is
``"<metric> <= <number>"`` or ``"<metric> >= <number>"`` where the metric is a Lighthouse audit id
(``largest-contentful-paint``, ``total-byte-weight``, in the audit's own unit),
``performance-score`` (the category score as 0-100) or ``bench:<fullname>`` (a pytest-benchmark
test, in seconds).

Measurements are interpreted, not compared raw. Several runs of one metric are reduced to their
median, and the confidence of a finding says how much to trust it: low below the minimum
number of samples (three by default), medium
when the samples disagree by more than a quarter of the median, otherwise high. Numbers from
different environments are never mixed: reports for one metric must share a Lighthouse major
version, form factor and throttling method, or a benchmark machine, else the budget is not judged
and the result is ``incomplete``. A budget with no measurement in any report is also not judged,
and only fully judged budgets are reported as coverage.
"""

from __future__ import annotations

import hashlib
import math
import re
import statistics
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = (
    "not configured: set reports to Lighthouse JSON or pytest-benchmark JSON and declare budgets "
    "such as 'largest-contentful-paint <= 2500'"
)
_BUDGET = re.compile(r"^(\S.*?)\s*(<=|>=)\s*([0-9]+(?:\.[0-9]+)?)$")
_NOISY = 0.25
_MIN_SAMPLES = 3
MAX_METRIC = 200
MAX_LIMIT = 1e15
REPORTS_PATH = "<performance-reports>"


@dataclass(frozen=True)
class Budget:
    metric: str
    op: str
    limit: float


@dataclass(frozen=True)
class Series:
    """One report's measurement of one metric."""

    value: float
    unit: str
    samples: int
    spread: float | None  # relative spread inside the report, when it states one
    environment: str | None
    path: str
    subject: str = ""  # the page a Lighthouse run measured; runs of different pages never mix


def parse_budgets(entries: list[str]) -> list[Budget]:
    budgets: list[Budget] = []
    for entry in entries:
        match = _BUDGET.match(entry.strip())
        if match is None or len(match.group(1)) > MAX_METRIC:
            raise CheckError(
                f"invalid budget {_bundle.clean(entry, 80)!r}: use '<metric> <= <number>' "
                "or '<metric> >= <number>'"
            )
        limit = float(match.group(3))
        if not math.isfinite(limit) or limit > MAX_LIMIT:
            raise CheckError(f"budget limit is out of range: {_bundle.clean(entry, 80)!r}")
        budget = Budget(match.group(1), match.group(2), limit)
        if any(b.metric == budget.metric and b.op == budget.op for b in budgets):
            raise CheckError(f"budget declared twice: {_bundle.clean(budget.metric, 80)}")
        budgets.append(budget)
    return budgets


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _major(version: str) -> str:
    return version.split(".", 1)[0]


def _subject(data: dict[str, Any]) -> str:
    """The measured page without credentials, query values or fragment, which can carry tokens.

    A query can still tell two pages apart (``/shop?page=fast``), so a short digest of it stays
    in the name while its content never reaches the output.
    """
    raw = data.get("finalUrl") or data.get("requestedUrl")
    if not isinstance(raw, str):
        return ""
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return ""
    page = _bundle.clean(f"{parts.scheme}://{host}{port}{parts.path}", 200)
    if parts.query:
        digest = hashlib.sha256(parts.query.encode("utf-8", "replace")).hexdigest()[:8]
        page += f" [query {digest}]"
    return page


def _lighthouse(
    artifact: Artifact, data: dict[str, Any], wanted: set[str], form_factor: str
) -> tuple[dict[str, Series], bool, str | None]:
    """Measurements and page of one Lighthouse report; False when its form factor is excluded."""
    audits, settings, version = (
        data["audits"],
        data.get("configSettings"),
        data["lighthouseVersion"],
    )
    if not isinstance(audits, dict) or not isinstance(version, str):
        raise CheckError(f"{artifact.path} is not a Lighthouse JSON report")
    if isinstance(data.get("runtimeError"), dict):
        code = _bundle.clean(data["runtimeError"].get("code", "unknown"), 60)
        raise CheckError(f"{artifact.path}: the Lighthouse run failed ({code})")
    if not isinstance(settings, dict) or not isinstance(settings.get("formFactor"), str):
        raise CheckError(f"{artifact.path} is not a Lighthouse JSON report")
    factor = settings["formFactor"]
    if form_factor != "any" and factor != form_factor:
        return {}, False, None
    throttling = settings.get("throttlingMethod")
    limits = settings.get("throttling")
    shaped = (
        " ".join(
            f"{key}={_bundle.clean(limits.get(key), 12)}"
            for key in ("cpuSlowdownMultiplier", "rttMs", "throughputKbps")
        )
        if isinstance(limits, dict)
        else "unknown"
    )
    environment = (
        f"lighthouse {_major(version)} {_bundle.clean(factor, 20)} "
        f"{_bundle.clean(throttling if isinstance(throttling, str) else 'unknown', 20)} {shaped}"
    )
    subject = _subject(data)
    out: dict[str, Series] = {}
    for metric in wanted:
        if metric == "performance-score":
            categories = data.get("categories")
            category = categories.get("performance") if isinstance(categories, dict) else None
            score = _number(category.get("score")) if isinstance(category, dict) else None
            value, unit = (None if score is None else score * 100), "points"
        elif metric.startswith("bench:"):
            continue
        else:
            audit = audits.get(metric)
            value = _number(audit.get("numericValue")) if isinstance(audit, dict) else None
            raw = audit.get("numericUnit") if isinstance(audit, dict) else None
            unit = _bundle.clean(raw, 20) if isinstance(raw, str) and raw != "unitless" else ""
        if value is not None:
            out[metric] = Series(value, unit, 1, None, environment, artifact.path, subject)
    return out, True, subject


def _benchmarks(artifact: Artifact, data: dict[str, Any], wanted: set[str]) -> dict[str, Series]:
    info = data.get("machine_info")
    environment = None
    if isinstance(info, dict):
        cpu = info.get("cpu")
        parts = [
            str(info.get(key, ""))
            for key in ("system", "machine", "processor", "python_implementation")
        ] + [str(cpu.get("brand_raw", "")) if isinstance(cpu, dict) else ""]
        python = str(info.get("python_version", "")).split(".")[:2]
        environment = _bundle.clean("benchmark " + " ".join(parts + [".".join(python)]), 200)
    benchmarks = data["benchmarks"]
    if not isinstance(benchmarks, list):
        raise CheckError(f"{artifact.path} is not a pytest-benchmark JSON report")
    out: dict[str, Series] = {}
    seen: set[str] = set()
    for item in benchmarks:
        name = item.get("fullname") if isinstance(item, dict) else None
        stats = item.get("stats") if isinstance(item, dict) else None
        if not isinstance(name, str) or not isinstance(stats, dict):
            raise CheckError(f"{artifact.path}: a benchmark has no name or statistics")
        if name in seen:
            raise CheckError(f"{artifact.path}: {_bundle.clean(name, 80)} is reported twice")
        seen.add(name)
        metric = f"bench:{name}"
        if metric not in wanted:
            continue
        median, rounds, iqr = _number(stats.get("median")), stats.get("rounds"), stats.get("iqr")
        if median is None or median < 0 or not isinstance(rounds, int) or rounds < 1:
            raise CheckError(f"{artifact.path}: {_bundle.clean(name, 80)} has no usable statistics")
        spread_iqr = _number(iqr)
        spread = spread_iqr / median if spread_iqr is not None and median > 0 else None
        out[metric] = Series(median, "s", rounds, spread, environment, artifact.path)
    return out


def read_report(
    artifact: Artifact, wanted: set[str], form_factor: str
) -> tuple[dict[str, Series], bool, str | None]:
    """Measurements, whether the report is included, and the page of an included Lighthouse run."""
    data = _bundle.parse_json(artifact)
    if isinstance(data, dict) and "lighthouseVersion" in data and "audits" in data:
        return _lighthouse(artifact, data, wanted, form_factor)
    if isinstance(data, dict) and isinstance(data.get("benchmarks"), list):
        return _benchmarks(artifact, data, wanted), True, None
    raise CheckError(f"{artifact.path} is not a Lighthouse or pytest-benchmark JSON report")


def severity(value: float, budget: Budget) -> str:
    if budget.op == "<=":
        ratio = value / budget.limit if budget.limit > 0 else math.inf
    else:
        ratio = budget.limit / value if value > 0 else math.inf
    return "high" if ratio >= 2 else "medium" if ratio >= 1.25 else "low"


def judge(
    budget: Budget, series: list[Series], min_samples: int = _MIN_SAMPLES
) -> tuple[dict[str, Any] | None, str | None]:
    """Return a finding when the budget is exceeded and the reason it could not be judged.

    ``series`` are measurements of one metric on one page (or benchmark). Fewer than
    ``min_samples`` samples are too few to decide a budget either way: an exceeded budget is
    still reported, but the budget counts as not judged, so it can never pass a gate.
    """
    environments = {s.environment for s in series}
    if len(series) > 1 and (None in environments or len(environments) > 1):
        return None, f"{_bundle.clean(budget.metric, 60)}: reports come from different environments"
    subject = series[0].subject
    page = f" on {subject}" if subject else ""
    values = [s.value for s in series]
    value = statistics.median(values)
    samples = sum(s.samples for s in series)
    spread: float | None
    if len(series) > 1:
        spread = (max(values) - min(values)) / value if value > 0 else None
    else:
        spread = series[0].spread
    thin = (
        f"{_bundle.clean(budget.metric, 40)}{page}: {samples} sample(s), at least {min_samples} "
        "needed to judge a budget"
        if samples < min_samples
        else None
    )
    if budget.op == "<=" and value <= budget.limit or budget.op == ">=" and value >= budget.limit:
        return None, thin
    confidence = (
        "low"
        if samples < min_samples
        else "medium"
        if spread is None or spread > _NOISY
        else "high"
    )
    unit = f" {series[0].unit}" if series[0].unit else ""
    names = sorted({s.path for s in series})
    sources = ", ".join(names[:2]) + (f" and {len(names) - 2} more" if len(names) > 2 else "")
    verb = "exceeds" if budget.op == "<=" else "is below"
    runs = f"median of {samples} sample(s)" if samples > 1 else "single sample"
    return (
        _bundle.finding(
            "budget/benchmark" if budget.metric.startswith("bench:") else "budget/lighthouse",
            severity(value, budget),
            REPORTS_PATH,  # a report's file name can change every run and must not be the identity
            f"{budget.metric}{page} is {value:.6g}{unit} ({runs}) and {verb} the budget of "
            f"{budget.limit:.15g}{unit}; from {sources}",
            symbol=budget.metric,
            context=f"budget {budget.metric} {budget.op} {budget.limit:.15g}{page}",
            confidence=confidence,
            guidance="Find what changed this metric, or revise the budget in the settings.",
        ),
        thin,
    )


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    budgets = parse_budgets([str(b) for b in config.get("budgets") or []])
    if not patterns or not budgets:
        return Result(detail=HINT)
    form_factor = str(config.get("form_factor") or "any")
    configured = config.get("min_samples")
    min_samples = (
        configured
        if isinstance(configured, int) and not isinstance(configured, bool) and configured > 0
        else _MIN_SAMPLES
    )
    wanted = {b.metric for b in budgets}
    artifacts = _bundle.find_artifacts(patterns)
    versions = {"performance-reports": artifacts.fingerprint()} if artifacts.found else {}
    distinct: dict[str, Artifact] = {}
    for artifact in artifacts.found:  # a copy of a report is not another run
        distinct.setdefault(artifact.digest, artifact)
    duplicates = len(artifacts.found) - len(distinct)
    series: dict[str, list[Series]] = {}
    skipped = 0
    pages: set[str] = set()  # every page an included Lighthouse report measured
    for artifact in distinct.values():
        measured, used, page = read_report(artifact, wanted, form_factor)
        skipped += not used
        if page is not None:
            pages.add(page)
        for metric, one in measured.items():
            series.setdefault(metric, []).append(one)
    findings: list[dict[str, Any]] = []
    unjudged: list[str] = []
    for budget in budgets:
        found = series.get(budget.metric)
        if not found:
            unjudged.append(f"{_bundle.clean(budget.metric, 60)}: no measurement in the reports")
            continue
        by_page: dict[str, list[Series]] = {}
        for one in found:
            by_page.setdefault(one.subject, []).append(one)
        if not budget.metric.startswith("bench:"):
            for page in sorted(pages - by_page.keys()):  # a page with no value is not covered
                unjudged.append(
                    f"{_bundle.clean(budget.metric, 40)}: no measurement on "
                    f"{_bundle.clean(page, 60) or 'a page without a URL'}"
                )
        for _, same_page in sorted(by_page.items()):
            finding, reason = judge(budget, same_page, min_samples)
            if finding:
                findings.append(finding)
            if reason:
                unjudged.append(reason)
    environments = sorted({s.environment or "unknown" for each in series.values() for s in each})
    if environments:
        digest = hashlib.sha256("\n".join(environments).encode()).hexdigest()[:16]
        versions["performance-environments"] = f"sha256:{digest}"
    extra = f"; {skipped} report(s) of another form factor excluded" if skipped else ""
    extra += f"; {duplicates} identical copy(ies) of a report ignored" if duplicates else ""
    if artifacts.missing:
        return Result(
            findings=findings,
            detail=_bundle.unreadable(artifacts.missing, "performance") + extra,
            versions=versions,
        )
    if unjudged:
        return Result(
            findings=findings,
            detail=f"{len(unjudged)} budget check(s) not judged ("
            + "; ".join(unjudged[:3])
            + ")"
            + extra,
            versions=versions,
        )
    return Result(
        findings=findings,
        analyzed=len(budgets),
        unit="budgets",
        detail=f"{len(budgets)} budget(s) judged against {len(distinct) - skipped} "
        f"report(s) in {len(environments)} environment(s){extra}",
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
