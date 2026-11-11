from __future__ import annotations

import json
from pathlib import Path

import pytest

from sarasec.plugins import conformance
from sarasec.plugins.descriptor import descriptor_json_schema, load_descriptor

SCHEMA_FILE = Path(conformance.__file__).parent.parent / "schema" / "plugin-descriptor.v1.json"


@pytest.mark.parametrize("case", conformance.cases(), ids=lambda c: c.file)
def test_descriptor_case(case: conformance.Case) -> None:
    outcome, message = conformance.check_case(case)
    assert outcome == case.outcome, message
    if case.error is not None:
        assert case.error in message


def test_every_fixture_descriptor_has_a_case() -> None:
    listed = {c.file for c in conformance.cases()}
    on_disk = {p.name for p in (conformance.FIXTURE_DIR / "descriptors").glob("*.yaml")}
    assert listed == on_disk


def test_sample_plugin_is_valid() -> None:
    descriptor = load_descriptor(conformance.sample_plugin())
    assert descriptor.plugin_id == "org.example.sample"
    kinds = {c.kind.value for c in descriptor.checks}
    assert kinds == {"deterministic", "advisory", "integration"}


def test_published_schema_matches_the_models() -> None:
    published = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    assert published == descriptor_json_schema(), (
        "regenerate src/sarasec/plugins/schema/plugin-descriptor.v1.json"
        " with `sarasec plugins schema`"
    )
