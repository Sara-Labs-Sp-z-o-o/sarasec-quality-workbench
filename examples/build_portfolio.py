"""Package SaraSec command output and reports for the offline demo."""

from __future__ import annotations

import argparse
import json
import os
import shutil
from html import escape
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    index = args.site / "index.html"
    page = index.read_text(encoding="utf-8")
    for marker, filename in (
        ("CLI_OUTPUT", "cli.txt"),
        ("CI_OUTPUT", "ci.txt"),
        ("CI_SUMMARY", "ci-summary.md"),
    ):
        result = (args.output / filename).read_text(encoding="utf-8").strip()
        token = f"<!-- {marker} -->"
        if not result or page.count(token) != 1:
            raise ValueError(f"Invalid portfolio output for {marker}")
        page = page.replace(token, escape(result))
    repository = os.environ.get("GITHUB_REPOSITORY")
    run = os.environ.get("GITHUB_RUN_ID")
    if repository and run:
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        url = escape(f"{server}/{repository}/actions/runs/{run}")
        page = page.replace(
            "<!-- CI_RUN -->", f'<p><a href="{url}">View this run on GitHub Actions</a></p>'
        )
    report = json.loads((args.output / "head-report.json").read_text(encoding="utf-8"))
    if report["status"] != "policy_failed" or len(report["verdict"]["blocking"]) != 1:
        raise ValueError("Expected one policy blocker in the demo run")
    sarif = json.loads((args.output / "sarasec.sarif").read_text(encoding="utf-8"))
    if sarif["version"] != "2.1.0":
        raise ValueError("Expected a SARIF 2.1.0 export")
    reports = args.site / "reports"
    reports.mkdir(exist_ok=True)
    for name in ("head-report.json", "sarasec.sarif"):
        shutil.copyfile(args.output / name, reports / name)
    index.write_text(page, encoding="utf-8")


if __name__ == "__main__":
    main()
