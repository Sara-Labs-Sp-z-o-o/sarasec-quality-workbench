"""Default bundle: the architecture check (E-BPR06). Fixtures are synthetic."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import architecture_check as arch
import pytest
from _bundle import CheckError
from bundle_support import module_of, run_key

from sarasec.findings.models import ModuleStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)

ROOTS = ["", "src"]


def py_edges(path: str, source: str, files: list[str]) -> dict[str, int]:
    return arch.python_edges(path, source, ROOTS, frozenset(files))


# ---- Python imports --------------------------------------------------------------------


def test_absolute_imports_resolve_to_modules_and_packages_in_the_repository() -> None:
    files = ["src/app/__init__.py", "src/app/core.py", "src/app/util/__init__.py", "main.py"]
    source = "import app.core\nimport app.util\nimport os\nimport requests\nimport main\n"
    assert py_edges("other.py", source, files) == {
        "src/app/core.py": 1,
        "src/app/util/__init__.py": 2,
        "main.py": 5,
    }


def test_from_imports_prefer_a_submodule_and_fall_back_to_the_module() -> None:
    files = ["src/app/__init__.py", "src/app/core.py", "src/app/consts.py"]
    assert py_edges("x.py", "from app import core\n", files) == {"src/app/core.py": 1}
    assert py_edges("x.py", "from app.consts import LIMIT\n", files) == {"src/app/consts.py": 1}
    assert py_edges("x.py", "from app import LIMIT\n", files) == {"src/app/__init__.py": 1}


def test_relative_imports_resolve_from_the_importing_package() -> None:
    files = ["pkg/__init__.py", "pkg/a.py", "pkg/b.py", "pkg/sub/__init__.py", "pkg/sub/c.py"]
    assert py_edges(
        "pkg/sub/c.py", "from .. import a\nfrom ..b import x\nfrom . import y\n", files
    ) == {
        "pkg/a.py": 1,
        "pkg/b.py": 2,
        "pkg/sub/__init__.py": 3,
    }
    assert py_edges("pkg/a.py", "from . import b\n", files) == {"pkg/b.py": 1}


def test_only_imports_that_run_when_the_module_loads_count() -> None:
    files = ["a.py", "b.py", "c.py", "d.py", "e.py"]
    source = (
        "import a\n"
        "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n    import b\n"
        "try:\n    import c\nexcept ImportError:\n    import d\n"
        "def lazy():\n    import e\n"
    )
    assert sorted(py_edges("m.py", source, files)) == ["a.py", "c.py", "d.py"]


def test_importing_itself_is_not_an_edge() -> None:
    assert py_edges("a.py", "import a\n", ["a.py"]) == {}


def test_module_imports_ignores_function_and_class_bodies() -> None:
    tree = ast.parse("import a\ndef f():\n    import b\nclass K:\n    import c\n")
    assert [m for _, _, m, _ in arch.module_imports(tree)] == ["a"]


# ---- TypeScript and JavaScript imports -------------------------------------------------

TS = frozenset(
    {"src/a.ts", "src/b.tsx", "src/lib/index.ts", "src/lib/x.ts", "src/c.js", "src/types.ts"}
)


def test_relative_specifiers_resolve_with_extensions_and_index_files() -> None:
    source = (
        "import a from './a';\nimport b from './b';\nexport * from './lib';\n"
        "const x = require('./lib/x');\nimport('./c.js');\nimport z from 'react';\n"
        "import w from '../outside';\n"
    )
    assert arch.js_edges("src/main.ts", source, TS) == {
        "src/a.ts": 1,
        "src/b.tsx": 2,
        "src/lib/index.ts": 3,
        "src/lib/x.ts": 4,
        "src/c.js": 5,
    }


def test_a_js_extension_resolves_to_the_typescript_source() -> None:
    assert arch.js_edges("src/m.ts", "import a from './a.js';\n", TS) == {"src/a.ts": 1}


def test_a_type_declaration_does_not_hide_a_real_import_that_follows_it() -> None:
    source = (
        "export type Props = { a: number }\n"
        'export { a } from "./a"\n'
        "import type Default, { T } from './types'\n"
        "export type * from './types'\n"
        "export type * as ns from './types'\n"
    )
    assert arch.js_edges("src/m.ts", source, TS) == {"src/a.ts": 2}


def test_dynamic_and_required_literal_paths_count_as_imports() -> None:
    source = "async function f() {\n  return import('./a');\n}\nconst b = require('./b');\n"
    assert arch.js_edges("src/m.ts", source, TS) == {"src/a.ts": 2, "src/b.tsx": 4}


def test_comments_and_type_only_imports_are_ignored() -> None:
    source = (
        "// import a from './a';\n/* import b from './b';\n   import c from './c'; */\n"
        "import type { T } from './types';\nimport type {\n  U,\n} from './types';\n"
        "export type { V } from './types';\nimport real from './lib/x';\n"
    )
    assert arch.js_edges("src/m.ts", source, TS) == {"src/lib/x.ts": 9}


# ---- rules -----------------------------------------------------------------------------


def graph_of(**edges: dict[str, int]) -> dict[str, dict[str, int]]:
    return {
        name.replace("__", "/") + ".py": {k + ".py": v for k, v in e.items()}
        for name, e in edges.items()
    }


def test_a_forbidden_direction_is_reported_at_the_importing_line() -> None:
    graph = {
        "src/domain/a.py": {"src/infra/db.py": 3, "src/domain/b.py": 4},
        "src/domain/b.py": {},
        "src/infra/db.py": {"src/domain/a.py": 1},
    }
    found = arch.verify(graph, [("src/domain/**", "src/infra/**")], [], False)
    assert [(f["rule_id"], f["path"], f["span"]["line_start"]) for f in found] == [
        ("architecture/forbidden-import", "src/domain/a.py", 3)
    ]
    assert found[0]["severity"] == "high"
    assert "src/infra/db.py" in found[0]["message"]


def test_a_directory_with_or_without_a_slash_names_everything_below_it() -> None:
    graph = {"src/a/x.py": {"src/b/y.py": 1}, "src/b/y.py": {}}
    for rule in (("src/a", "src/b"), ("src/a/", "src/b/"), ("src/a/x.py", "src/b/y.py")):
        assert arch.verify(graph, [rule], [], False), rule


def test_a_trailing_slash_names_a_directory() -> None:
    graph = {"src/a/x.py": {"src/b/y.py": 1}, "src/b/y.py": {}}
    assert arch.verify(graph, [("src/a/", "src/b/")], [], False)
    assert not arch.verify(graph, [("src/b/", "src/a/")], [], False)


def test_layers_forbid_upward_imports_only() -> None:
    layers = ["src/api/**", "src/service/**", "src/db/**"]
    graph = {
        "src/api/h.py": {"src/service/s.py": 1, "src/db/d.py": 2},  # down: allowed
        "src/service/s.py": {"src/api/h.py": 5, "src/service/t.py": 6},  # up: not allowed
        "src/service/t.py": {},
        "src/db/d.py": {"src/service/s.py": 7},  # up: not allowed
        "other.py": {"src/api/h.py": 1},  # outside every layer: unconstrained
    }
    found = arch.verify(graph, [], layers, False)
    assert [(f["rule_id"], f["path"], f["span"]["line_start"]) for f in found] == [
        ("architecture/layer-violation", "src/db/d.py", 7),
        ("architecture/layer-violation", "src/service/s.py", 5),
    ]


def test_cycles_are_found_once_each_with_a_stable_identity() -> None:
    graph = {
        "a.py": {"b.py": 1},
        "b.py": {"c.py": 2},
        "c.py": {"a.py": 3, "d.py": 4},
        "d.py": {},
        "e.py": {"f.py": 1},
        "f.py": {"e.py": 1},
    }
    assert arch.cycles(graph) == [["a.py", "b.py", "c.py"], ["e.py", "f.py"]]
    found = arch.verify(graph, [], [], True)
    assert [(f["path"], f["rule_id"]) for f in found] == [
        ("a.py", "architecture/import-cycle"),
        ("e.py", "architecture/import-cycle"),
    ]
    graph["c.py"]["g.py"] = 5
    graph["g.py"] = {"a.py": 1}
    grown = arch.verify(graph, [], [], True)
    assert grown[0]["context"] == found[0]["context"], "a new member is not a new finding"


def test_a_long_dependency_chain_does_not_hit_the_recursion_limit() -> None:
    graph = {f"m{i}.py": {f"m{i + 1}.py": 1} for i in range(3000)}
    graph["m3000.py"] = {"m0.py": 1}
    assert len(arch.cycles(graph)[0]) == 3001


def test_forbidden_rules_must_have_two_sides() -> None:
    assert arch.parse_forbidden(["a/** -> b/**", " c -> d "]) == [("a/**", "b/**"), ("c", "d")]
    for bad in ("a/**", "-> b", "a ->", "a -> b -> c"):
        with pytest.raises(CheckError):
            arch.parse_forbidden([bad])


# ---- through the host ------------------------------------------------------------------


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    files = {
        "src/shop/__init__.py": "",
        "src/shop/domain/__init__.py": "",
        "src/shop/domain/order.py": "from shop.infra import db\nfrom shop.domain import rules\n",
        "src/shop/domain/rules.py": "",
        "src/shop/infra/__init__.py": "",
        "src/shop/infra/db.py": "from shop.domain.order import Order\n",
        "web/app.ts": "import { x } from './util';\n",
        "web/util.ts": "import { y } from './app';\n",
    }
    for name, text in files.items():
        path = r / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return r


RULES = {"forbidden": ["src/shop/domain/** -> src/shop/infra/**"]}


@POSIX
def test_declared_rules_are_checked_and_files_are_the_coverage(tmp_path: Path, repo: Path) -> None:
    result = module_of(run_key(tmp_path, repo, "quality.architecture", RULES))
    assert result.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in result.findings] == [
        ("architecture/forbidden-import", "src/shop/domain/order.py")
    ]
    assert result.coverage and (result.coverage.analyzed, result.coverage.unit) == (8, "files")


@POSIX
def test_cycles_across_python_and_typescript_are_opt_in(tmp_path: Path, repo: Path) -> None:
    result = module_of(run_key(tmp_path, repo, "quality.architecture", {"forbid_cycles": True}))
    assert sorted((f.rule_id, f.path) for f in result.findings) == [
        ("architecture/import-cycle", "src/shop/domain/order.py"),
        ("architecture/import-cycle", "web/app.ts"),
    ]


@POSIX
def test_layers_and_exclusions(tmp_path: Path, repo: Path) -> None:
    settings = {"layers": ["src/shop/domain/**", "src/shop/infra/**"]}
    result = module_of(run_key(tmp_path, repo, "quality.architecture", settings))
    assert [(f.rule_id, f.path) for f in result.findings] == [
        ("architecture/layer-violation", "src/shop/infra/db.py")
    ]
    excluded = module_of(
        run_key(tmp_path, repo, "quality.architecture", {**settings, "exclude": ["src/shop/infra"]})
    )
    assert excluded.status is ModuleStatus.PASSED


@POSIX
def test_nothing_declared_is_incomplete_not_a_pass(tmp_path: Path, repo: Path) -> None:
    result = module_of(run_key(tmp_path, repo, "quality.architecture"))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "no architecture rules declared" in result.reason


@POSIX
def test_a_file_that_cannot_be_parsed_makes_the_result_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "src" / "shop" / "broken.py").write_text("def f(:\n")
    result = module_of(run_key(tmp_path, repo, "quality.architecture", RULES))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "src/shop/broken.py" in result.reason
    assert len(result.findings) == 1


@POSIX
def test_a_malformed_rule_is_an_error(tmp_path: Path, repo: Path) -> None:
    result = module_of(run_key(tmp_path, repo, "quality.architecture", {"forbidden": ["nope"]}))
    assert result.status is ModuleStatus.ERROR
    assert result.reason is not None and "from-glob -> to-glob" in result.reason


@POSIX
def test_limiting_paths_or_excluding_files_does_not_hide_an_import_into_them(
    tmp_path: Path, repo: Path
) -> None:
    for settings in ({"paths": ["src/shop/domain"]}, {"exclude": ["src/shop/infra"]}):
        result = module_of(run_key(tmp_path, repo, "quality.architecture", {**RULES, **settings}))
        assert [(f.rule_id, f.path) for f in result.findings] == [
            ("architecture/forbidden-import", "src/shop/domain/order.py")
        ], settings


@POSIX
def test_a_rule_that_matches_no_file_is_named_in_the_detail(tmp_path: Path, repo: Path) -> None:
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "quality.architecture",
            {"forbidden": ["src/shop/domian -> src/shop/infra"]},
        )
    )
    assert result.status is ModuleStatus.PASSED
    assert result.coverage and result.coverage.detail is not None
    assert "matches no file: src/shop/domian" in result.coverage.detail
