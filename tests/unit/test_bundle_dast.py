"""Curated Nuclei checks: real fixture scans, hostile output and fail-closed coverage."""

from __future__ import annotations

import json
import shutil
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from typing import Any

import dast_check as check
import pytest
import yaml
from _bundle import CheckError
from bundle_support import (
    NO_SANDBOX,
    fake_tool,
    manifest,
    module_of,
    needs_sandbox,
    python_only_path,
    registry_with_bundle,
    run_key,
)
from rich.console import Console
from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.core import executor
from sarasec.core.egress_tls import EgressTLS
from sarasec.core.planner import Context, PlanError, PlanStatus, build_plan
from sarasec.findings.models import ModuleStatus
from sarasec.tui.plan import render_plan

KEY = "security.dast"
REAL = pytest.mark.skipif(
    NO_SANDBOX or shutil.which("nuclei") is None,
    reason="needs pinned Nuclei and the OS sandbox",
)


@contextmanager
def fixture_api(
    *,
    vulnerable: bool = False,
    status: int = 200,
    tls: ssl.SSLContext | None = None,
    head: str | None = None,
) -> Iterator[tuple[str, list[str]]]:
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:
            seen.append(self.path)
            body = b"not exposed"
            if vulnerable:
                body = (
                    b"ref: refs/heads/synthetic\n"
                    if self.path.endswith("/.git/HEAD")
                    else b'<title>Index of /</title><a href="../">Parent Directory</a>'
                )
            if head is not None and self.path.endswith("/.git/HEAD"):
                body = (head + "\n").encode()
            self.send_response(status)
            if 300 <= status < 400:
                self.send_header("Location", "http://unlisted.invalid/secret")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


def dynamic(url: str, **over: Any) -> dict[str, Any]:
    from urllib.parse import urlsplit

    return {
        "environments": ["isolated_test"],
        "network_tests": {
            "allowed_environments": ["isolated_test"],
            "allowed_hosts": [urlsplit(url).netloc],
            "max_requests": 10,
            **over,
        },
    }


def stub(root: Path, body: str = "pass", version: str = check.VERSION) -> Path:
    directory = root / "bin"
    fake_tool(
        directory,
        "nuclei",
        f"""
if "-version" in sys.argv:
    print("Nuclei Engine Version: v{version}")
    raise SystemExit(0)
{body}
""",
    )
    return directory


@pytest.mark.parametrize("vulnerable", [False, True])
@REAL
def test_real_nuclei_only_sends_the_two_previewed_requests(
    tmp_path: Path, vulnerable: bool
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with fixture_api(vulnerable=vulnerable) as (url, seen):
        module = module_of(run_key(tmp_path, repo, KEY, {"base_url": url}, dynamic=dynamic(url)))
    assert seen == ["/.git/HEAD", "/"]
    assert module.status is (ModuleStatus.FINDINGS if vulnerable else ModuleStatus.PASSED)
    assert module.coverage and module.coverage.analyzed == 2
    assert len(module.findings) == (2 if vulnerable else 0)
    assert module.engine_version == check.VERSION
    assert "refs/heads/synthetic" not in module.model_dump_json()
    assert all(f.path == "scenarios/dast" for f in module.findings)


@REAL
def test_real_https_uses_verified_host_tls_and_the_curated_http_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = EgressTLS(["127.0.0.1"])
    original = EgressTLS

    def trusted(hosts: Any) -> EgressTLS:
        identity = original(hosts)
        identity.upstream.load_verify_locations(cadata=upstream.ca_pem.decode())
        return identity

    monkeypatch.setattr(executor, "EgressTLS", trusted)
    with fixture_api(vulnerable=True, tls=upstream.contexts["127.0.0.1"]) as (url, seen):
        module = module_of(
            run_key(tmp_path, tmp_path, KEY, {"base_url": url}, dynamic=dynamic(url))
        )
    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert seen == ["/.git/HEAD", "/"] and len(module.findings) == 2


@REAL
def test_budget_stops_real_scanner_and_keeps_earlier_findings(tmp_path: Path) -> None:
    with fixture_api(vulnerable=True) as (url, seen):
        module = module_of(
            run_key(
                tmp_path, tmp_path, KEY, {"base_url": url}, dynamic=dynamic(url, max_requests=1)
            )
        )
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.coverage and module.coverage.analyzed == 0
    assert seen == ["/.git/HEAD"] and len(module.findings) == 1


@pytest.mark.parametrize("status", [202, 206, 300, 302, 304, 399, 408, 425, 429, 500])
@REAL
def test_redirects_rate_limits_and_server_errors_are_not_clean_scans(
    tmp_path: Path, status: int
) -> None:
    with fixture_api(status=status) as (url, seen):
        module = module_of(
            run_key(tmp_path, tmp_path, KEY, {"base_url": url}, dynamic=dynamic(url))
        )
    assert seen == ["/.git/HEAD", "/"]
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings


@needs_sandbox
@pytest.mark.parametrize("body", ["pass", "raise SystemExit(2)", "print('not-json')"])
def test_no_requests_or_tool_failures_cannot_report_a_pass(tmp_path: Path, body: str) -> None:
    with fixture_api() as (url, seen):
        module = module_of(
            run_key(
                tmp_path,
                tmp_path,
                KEY,
                {"base_url": url},
                bin_dir=stub(tmp_path, body),
                dynamic=dynamic(url),
            )
        )
    assert module.status in (ModuleStatus.INCOMPLETE, ModuleStatus.ERROR) and not seen


@needs_sandbox
def test_wrong_scanner_version_is_incomplete(tmp_path: Path) -> None:
    with fixture_api() as (url, seen):
        module = module_of(
            run_key(
                tmp_path,
                tmp_path,
                KEY,
                {"base_url": url},
                bin_dir=stub(tmp_path, version="3.0.0"),
                dynamic=dynamic(url),
            )
        )
    assert module.status is ModuleStatus.INCOMPLETE and not seen


@needs_sandbox
def test_an_unlisted_host_is_refused_without_scanning(tmp_path: Path) -> None:
    with fixture_api() as (url, seen):
        grant = dynamic(url)
        grant["network_tests"]["allowed_hosts"] = ["other.invalid"]
        module = module_of(
            run_key(
                tmp_path, tmp_path, KEY, {"base_url": url}, bin_dir=stub(tmp_path), dynamic=grant
            )
        )
    assert module.status is ModuleStatus.ERROR and not seen


@needs_sandbox
@pytest.mark.parametrize(
    "method,path,payload",
    [
        ("GET", "/outside-curated-scope", None),
        ("POST", "/", None),
        ("GET", "/", b"body"),
    ],
)
def test_tool_cannot_send_requests_outside_the_curated_scope(
    tmp_path: Path, method: str, path: str, payload: bytes | None
) -> None:
    body = f"""
import urllib.request
proxy = sys.argv[sys.argv.index("-proxy")+1]
url = sys.argv[sys.argv.index("-u")+1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{"http":proxy}}))
try:
    opener.open(urllib.request.Request(url+{path!r}, data={payload!r}, method={method!r}),timeout=2)
except OSError:
    pass
"""
    with fixture_api() as (url, seen):
        module = module_of(
            run_key(
                tmp_path,
                tmp_path,
                KEY,
                {"base_url": url},
                bin_dir=stub(tmp_path, body),
                dynamic=dynamic(url),
            )
        )
    assert not seen and module.status is ModuleStatus.INCOMPLETE


@needs_sandbox
def test_missing_scanner_is_incomplete(tmp_path: Path) -> None:
    with fixture_api() as (url, seen):
        module = module_of(
            run_key(
                tmp_path,
                tmp_path,
                KEY,
                {"base_url": url},
                dynamic=dynamic(url),
                search_path=python_only_path(tmp_path / "only-python"),
            )
        )
    assert module.status is ModuleStatus.INCOMPLETE and not seen


def sample_report(**over: Any) -> bytes:
    return json.dumps(
        {
            "template-id": check.TEMPLATES[0].id,
            "type": "http",
            "matched-at": "http://example.test/.git/HEAD",
            **over,
        }
    ).encode()


def test_finding_uses_fixed_metadata_and_discards_raw_tool_fields() -> None:
    data = sample_report(
        response="SECRET",
        extracted_results=["SECRET"],
        info={"severity": "critical", "name": "SECRET"},
    )
    findings = check.parse_report(data, check.TEMPLATES[0], "http://example.test/.git/HEAD")
    assert findings[0]["severity"] == "high" and "SECRET" not in json.dumps(findings)


@pytest.mark.parametrize(
    "data",
    [
        b"[]",
        b"null",
        b"not json",
        sample_report(type="dns"),
        sample_report(**{"template-id": "other"}),
        sample_report(**{"matched-at": "http://evil.test/"}),
        sample_report(**{"matcher-status": False}),
        sample_report() + b"\n" + sample_report(),
    ],
)
def test_malformed_out_of_scope_and_duplicate_findings_are_rejected(data: bytes) -> None:
    with pytest.raises(CheckError):
        check.parse_report(data, check.TEMPLATES[0], "http://example.test/.git/HEAD")


def test_report_size_is_bounded() -> None:
    with pytest.raises(CheckError, match="larger"):
        check.parse_report(b" " * (check.MAX_REPORT_BYTES + 1), check.TEMPLATES[0], "http://x/")


def test_plan_previews_requests_and_limits_without_running_tools(tmp_path: Path) -> None:
    registry = registry_with_bundle(tmp_path)
    url = "https://api.example.test/base"
    m = manifest(
        KEY,
        {"base_url": url, "environment": "staging"},
        dynamic={
            "environments": ["staging"],
            "network_tests": {
                "allowed_environments": ["staging"],
                "allowed_hosts": ["api.example.test"],
                "max_requests": 7,
            },
        },
    )
    plan = build_plan(m, "0" * 64, "p", Context.LOCAL, registry)
    preview = plan.entries[0].network_preview
    assert preview is not None
    assert preview["requests"] == [f"GET {url}/.git/HEAD", f"GET {url}/"]
    assert preview["max_requests"] == 7 and preview["environment"] == "staging"
    assert plan.entries[0].status is PlanStatus.PLANNED
    stream = StringIO()
    Console(file=stream, width=160).print(render_plan(plan, m, {KEY}))
    assert "GET" in stream.getvalue() and "/.git/HEAD" in stream.getvalue()
    file = tmp_path / "manifest.yaml"
    file.write_text(yaml.safe_dump(m.model_dump(mode="json")), encoding="utf-8")
    installed = CliRunner().invoke(app, ["plugins", "bundle", "add"])
    assert installed.exit_code == 0, installed.stdout
    result = CliRunner().invoke(app, ["plan", "--manifest", str(file), "--profile", "p"])
    assert result.exit_code == 0, result.stdout
    assert f"GET {url}/.git/HEAD" in result.stdout and "7 requests" in result.stdout
    denied = build_plan(m, "0" * 64, "p", Context.PULL_REQUEST, registry)
    assert denied.entries[0].status is PlanStatus.NOT_APPLICABLE
    assert denied.entries[0].network_preview == preview


@pytest.mark.parametrize(
    "url",
    [
        "",
        "file:///tmp/a",
        "https://a.test/?token=secret",
        "http://user:secret@a.test/",
        "http://a.test/#part",
    ],
)
def test_invalid_preview_target_is_rejected_before_execution(tmp_path: Path, url: str) -> None:
    registry = registry_with_bundle(tmp_path)
    with pytest.raises(PlanError):
        build_plan(manifest(KEY, {"base_url": url}), "0" * 64, "p", Context.LOCAL, registry)


def test_templates_and_preview_match_and_only_declare_single_get_requests(tmp_path: Path) -> None:
    registry = registry_with_bundle(tmp_path)
    entry = registry.check("org.sarasec.security/dast")
    assert entry is not None and entry.plugin.descriptor is not None
    preview = entry.plugin.descriptor.extensions["org.sarasec.http-preview"]["dast"]["requests"]
    for item, template in zip(preview, check.TEMPLATES, strict=True):
        source = Path(check.__file__).parent / "nuclei" / f"{template.id}.yaml"
        doc = yaml.safe_load(source.read_text())
        assert set(doc) == {"id", "info", "http"}
        assert doc["id"] == template.id
        assert len(doc["http"]) == 1
        http = doc["http"][0]
        assert http["method"] == item["method"] == "GET"
        assert http["path"] == ["{{BaseURL}}" + item["path"]]
        assert http["redirects"] is False
    assert entry.check.default_mode.value == "off"


@REAL
@pytest.mark.parametrize(
    "head, exposed",
    [
        ("a" * 40, True),
        ("B" * 64, True),
        ("c" * 39, False),
        ("ref: refs/heads/feature+release", True),
        ("ref: refs/heads/feat@work", True),
        ("ref: refs/heads/café", True),
    ],
)
def test_git_head_formats_are_detected_but_short_hash_is_not(
    tmp_path: Path, head: str, exposed: bool
) -> None:
    with fixture_api(head=head) as (url, seen):
        module = module_of(
            run_key(tmp_path, tmp_path, KEY, {"base_url": url}, dynamic=dynamic(url))
        )
    assert seen == ["/.git/HEAD", "/"]
    assert module.status is (ModuleStatus.FINDINGS if exposed else ModuleStatus.PASSED)
    assert len(module.findings) == int(exposed)
    assert module.coverage and module.coverage.analyzed == 2


def test_demo_deep_plan_survives_disabled_legacy_dast_engine(tmp_path: Path) -> None:
    from sarasec.config.loader import load_manifest

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    registry = registry_with_bundle(tmp_path)
    plan = build_plan(loaded.manifest, loaded.digest, "deep", Context.LOCAL, registry)
    entry = next(entry for entry in plan.entries if entry.key == "security.dast")
    assert entry.status is PlanStatus.DISABLED and entry.network_preview is None
    assert len(plan.entries) > 1


def test_cli_scope_preview_replaces_bidirectional_formatting_controls(tmp_path: Path) -> None:
    url = "http://api.example.test/\u202ereverse"
    m = manifest(KEY, {"base_url": url})
    file = tmp_path / "manifest.yaml"
    file.write_text(yaml.safe_dump(m.model_dump(mode="json")), encoding="utf-8")
    installed = CliRunner().invoke(app, ["plugins", "bundle", "add"])
    assert installed.exit_code == 0, installed.output
    result = CliRunner().invoke(app, ["plan", "--manifest", str(file), "--profile", "p"])
    assert result.exit_code == 0, result.output
    assert "\u202e" not in result.output and "�reverse" in result.output
