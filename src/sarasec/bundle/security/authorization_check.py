"""Authorization scenarios: does the running API deny what the target's own matrix says it must?

The expected permissions come from a matrix the target owns and versions (personas, requests and
whether each must be allowed or denied); nothing is inferred. The check sends each case as the
named persona to an isolated or allowlisted staging API through the guarded client in ``_net``
and reports every case where the answer disagrees with the matrix. The personas are synthetic:
their credentials live in the matrix, are sent only to the guarded target and never appear in
findings. A case that allows another user's resource is reported as broken object-level
authorization.

Coverage is the number of cases evaluated. A run that could not evaluate every case (budget,
connection failures, refused requests) reports zero coverage with the reason, which the host
reads as incomplete; findings found so far are kept.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import _bundle
import _net
from _bundle import CheckError, Result

MAX_MATRIX_BYTES = 256 * 1024
MAX_CASES = 200
MAX_PERSONAS = 8
ANONYMOUS = "anonymous"
ALLOW_STATUS = frozenset(range(200, 300))
DENY_STATUS = frozenset({401, 403, 404})
_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}")
_FORBIDDEN_HEADERS = frozenset(
    {"host", "content-length", "connection", "transfer-encoding", "proxy-authorization"}
)
_KINDS = {
    "ownership": (
        "authorization/bola",
        "broken object-level authorization: another user's resource was served",
        "Check the resource owner against the caller before returning or changing it.",
    ),
    "role": (
        "authorization/privilege-escalation",
        "a role was allowed an action the matrix reserves for a higher one",
        "Enforce the role check on the server for this operation.",
    ),
    "authentication": (
        "authorization/missing-authentication",
        "an unauthenticated or invalid caller was served",
        "Require a valid credential for this operation.",
    ),
}


@dataclass(frozen=True)
class Step:
    persona: str
    method: str
    path: str
    body: bytes


@dataclass(frozen=True)
class Case:
    id: str
    step: Step
    expect: str
    statuses: frozenset[int]
    kind: str
    cleanup: Step | None
    cleanup_ok: frozenset[int] = ALLOW_STATUS


def _object(value: Any, what: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CheckError(f"{what} must be an object")
    extra = sorted(set(value) - allowed)
    if extra:
        raise CheckError(f"{what} has unknown field {_bundle.clean(extra[0], 40)!r}")
    return value


def _statuses(listed: Any, what: str) -> frozenset[int]:
    if (
        not isinstance(listed, list)
        or not listed
        or len(listed) > 20
        or not all(
            isinstance(s, int) and not isinstance(s, bool) and 100 <= s <= 599 for s in listed
        )
    ):
        raise CheckError(f"{what} must be a short list of HTTP codes")
    return frozenset(listed)


def _text(value: Any, what: str, limit: int) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise CheckError(f"{what} must be a non-empty string of at most {limit} characters")
    return value


def _personas(raw: Any) -> dict[str, dict[str, str]]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise CheckError("personas must be an object")
    if len(raw) > MAX_PERSONAS:
        raise CheckError(f"the matrix declares more than {MAX_PERSONAS} personas")
    personas: dict[str, dict[str, str]] = {ANONYMOUS: {}}
    for name, spec in raw.items():
        if not _ID.fullmatch(name):
            raise CheckError("persona names use letters, digits, '_', '.' and '-'")
        headers = _object(spec, f"persona {name}", {"headers"}).get("headers", {})
        if not isinstance(headers, dict):
            raise CheckError(f"persona {name} headers must be an object")
        clean_headers: dict[str, str] = {}
        for header, value in headers.items():
            if not _HEADER.fullmatch(header) or header.lower() in _FORBIDDEN_HEADERS:
                raise CheckError(f"persona {name} sets a header that is not allowed")
            value = _text(value, f"persona {name} header value", 512)
            if any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise CheckError(f"persona {name} has a header value with control characters")
            clean_headers[header] = value
        personas[name] = clean_headers
    return personas


def _step(
    raw: dict[str, Any], personas: dict[str, dict[str, str]], what: str, unsafe: bool
) -> Step:
    persona = raw.get("persona", ANONYMOUS)
    if persona not in personas:
        raise CheckError(f"{what} names an unknown persona")
    method = _text(raw.get("method"), f"{what} method", 10).upper()
    allowed = (*_net.SAFE_METHODS, *(_net.UNSAFE_METHODS if unsafe else ()))
    if method not in allowed:
        raise CheckError(
            f"{what} uses {method}; only {', '.join(allowed)} are allowed"
            + ("" if unsafe else " (set allow_unsafe_methods for the others)")
        )
    path = _text(raw.get("path"), f"{what} path", 512)
    if not _net._PATH.fullmatch(path):
        raise CheckError(f"{what} path must start with / and contain no whitespace or #")
    body = b""
    if "body" in raw:
        body = json.dumps(raw["body"], separators=(",", ":")).encode("utf-8")
        if len(body) > _net.MAX_REQUEST_BODY:
            raise CheckError(f"{what} body is larger than {_net.MAX_REQUEST_BODY} bytes")
    return Step(persona, method, path, body)


def without_positive_control(
    personas: dict[str, dict[str, str]], cases: list[Case], working: set[str]
) -> list[str]:
    """Personas that carry credentials, appear in a denied case and never got a 2xx answer.

    A deny case passes on 401, 403 and 404 alike, so an expired token or a mistyped route would
    look like a correctly enforced boundary. ``working`` holds the personas that were actually
    answered with a success status by an ``allow`` case (the response is what counts, not the
    expectation the matrix declares).
    """
    denied = {c.step.persona for c in cases if c.expect == "deny" and personas[c.step.persona]}
    return sorted(denied - working)


def parse_matrix(data: bytes, unsafe: bool) -> tuple[dict[str, dict[str, str]], list[Case]]:
    if len(data) > MAX_MATRIX_BYTES:
        raise CheckError(f"the authorization matrix is larger than {MAX_MATRIX_BYTES} bytes")
    try:
        document = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheckError("the authorization matrix is not valid UTF-8 JSON") from exc
    top = _object(document, "the matrix", {"version", "personas", "cases"})
    if top.get("version") != 1:
        raise CheckError("the authorization matrix must declare version 1")
    personas = _personas(top.get("personas"))
    raw_cases = top.get("cases", [])
    if not isinstance(raw_cases, list) or len(raw_cases) > MAX_CASES:
        raise CheckError(f"cases must be a list of at most {MAX_CASES} entries")
    cases: list[Case] = []
    seen: set[str] = set()
    fields = {"id", "persona", "method", "path", "body", "expect", "status", "kind", "cleanup"}
    for index, raw in enumerate(raw_cases):
        entry = _object(raw, f"case {index + 1}", fields)
        case_id = _text(entry.get("id"), f"case {index + 1} id", 64)
        if not _ID.fullmatch(case_id) or case_id in seen:
            raise CheckError(f"case id {_bundle.clean(case_id, 40)!r} is invalid or repeated")
        seen.add(case_id)
        expect = entry.get("expect")
        if expect not in ("allow", "deny"):
            raise CheckError(f"case {case_id} must expect 'allow' or 'deny'")
        step = _step(entry, personas, f"case {case_id}", unsafe)
        # A case with no credential at all can only be about authentication.
        kind = entry.get("kind", "ownership" if personas[step.persona] else "authentication")
        if kind not in _KINDS:
            raise CheckError(f"case {case_id} has an unknown kind")
        statuses = ALLOW_STATUS if expect == "allow" else DENY_STATUS
        if "status" in entry:
            statuses = _statuses(entry["status"], f"case {case_id} status")
        cleanup = None
        cleanup_ok = ALLOW_STATUS
        if "cleanup" in entry:
            raw_cleanup = _object(
                entry["cleanup"],
                f"case {case_id} cleanup",
                {"persona", "method", "path", "body", "accept"},
            )
            cleanup = _step(raw_cleanup, personas, f"case {case_id} cleanup", unsafe)
            if "accept" in raw_cleanup:
                cleanup_ok = _statuses(raw_cleanup["accept"], f"case {case_id} cleanup accept")
        cases.append(
            Case(
                case_id,
                step,
                expect,
                frozenset(statuses),
                kind,
                cleanup,
                cleanup_ok,
            )
        )
    return personas, cases


def judge(case: Case, status: int, location: str) -> dict[str, Any] | None:
    """A finding when the response disagrees with the matrix, else None."""
    if status in case.statuses:
        return None
    step = case.step
    # The context is the finding's identity, so it names the request and the expectation but not
    # the status; the observed status is in the message.
    context = f"{step.persona} {step.method} {step.path}; matrix expects {case.expect}"
    seen = f"{step.persona} {step.method} {step.path} returned {status}"
    if case.expect == "deny" and 200 <= status < 300:
        rule, what, guidance = _KINDS[case.kind]
        return _bundle.finding(
            rule,
            "high",
            location,
            f"case {case.id}: {what} ({seen})",
            symbol=case.id,
            context=context,
            guidance=guidance,
            category="security",
        )
    if case.expect == "allow":
        rule, message = "authorization/unexpected-denial", "an expected permission was refused"
    else:
        rule, message = "authorization/unexpected-response", "neither a denial nor a success"
    return _bundle.finding(
        rule,
        "medium",
        location,
        f"case {case.id}: {message} ({seen}; matrix expects {case.expect})",
        symbol=case.id,
        context=context,
        guidance="Check the matrix and the API behaviour for this case.",
        category="security",
    )


def _send(guard: _net.Guard, personas: dict[str, dict[str, str]], step: Step) -> _net.Reply:
    headers = {"Accept": "application/json", **personas[step.persona]}
    if step.body:
        headers.setdefault("Content-Type", "application/json")
    return guard.exchange(step.method, step.path, headers, step.body)


def _read_matrix(relative: str) -> bytes:
    root = Path(os.getcwd()).resolve()
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise CheckError("the authorization matrix must be inside the repository") from exc
    if not path.is_file():
        raise CheckError(f"the authorization matrix {relative} was not found")
    if path.stat().st_size > MAX_MATRIX_BYTES:
        raise CheckError(f"the authorization matrix is larger than {MAX_MATRIX_BYTES} bytes")
    return path.read_bytes()


def run(config: dict[str, Any]) -> Result:
    base_url = str(config.get("base_url") or "").strip()
    if not base_url:
        raise CheckError("base_url is not set; name the isolated or staging API to test")
    environment = str(config.get("environment") or "isolated_test")
    unsafe = config.get("allow_unsafe_methods") is True
    relative = _bundle.safe_relative(str(config.get("matrix") or ""))
    data = _read_matrix(relative)
    personas, cases = parse_matrix(data, unsafe)
    versions = {"authorization-matrix": _bundle.file_digest(Path(relative)) or "unknown"}
    if not cases:
        return Result(detail="the matrix defines no cases", versions=versions)

    methods = (*_net.SAFE_METHODS, *(_net.UNSAFE_METHODS if unsafe else ()))
    guard = _net.Guard(_net.load_grant(), _net.parse_endpoint(base_url), environment, methods)
    findings: list[dict[str, Any]] = []
    evaluated = 0
    unevaluated: list[str] = []
    cleanup_failed: list[str] = []
    working: set[str] = set()
    for case in cases:
        try:
            try:
                reply = _send(guard, personas, case.step)
            except _net.Unreachable:
                unevaluated.append(case.id)
            else:
                evaluated += 1
                if case.expect == "allow" and 200 <= reply.status < 300:
                    working.add(case.step.persona)
                if (found := judge(case, reply.status, relative)) is not None:
                    findings.append(found)
        except _net.Stopped:
            break
        finally:
            if case.cleanup is not None and guard.sent:
                try:
                    done = _send(guard, personas, case.cleanup)
                except (_net.Unreachable, _net.Stopped):
                    cleanup_failed.append(case.id)
                else:
                    # 2xx unless the case says which other answers are acceptable (a cleanup that
                    # is idempotent on 404 must say so): anything else may have left the fixture
                    # changed.
                    if done.status not in case.cleanup_ok:
                        cleanup_failed.append(case.id)
    skipped = len(cases) - evaluated - len(unevaluated)
    gaps = list(guard.gaps())
    for name in without_positive_control(personas, cases, working):
        gaps.append(
            f"persona {name} is denied somewhere but never shown to be allowed "
            "(no allowed case was answered with a 2xx), so a denial may only mean a bad "
            "credential or route"
        )
    if skipped:
        gaps.append(f"{skipped} case(s) not run")
    if unevaluated:
        gaps.append(f"{len(unevaluated)} case(s) could not reach the API")
    if cleanup_failed:
        gaps.append(
            f"cleanup did not succeed for {len(cleanup_failed)} case(s) (a success expected), "
            "so the fixture may have been left changed"
        )
    gaps.extend(guard.notes)
    detail = f"{evaluated} of {len(cases)} case(s) evaluated; {guard.summary()}"
    if gaps:
        return Result(
            findings,
            0,
            "cases",
            f"not fully evaluated: {detail}; " + "; ".join(gaps),
            versions=versions,
        )
    return Result(findings, evaluated, "cases", detail, versions=versions)


if __name__ == "__main__":
    raise SystemExit(_bundle.main(run))
