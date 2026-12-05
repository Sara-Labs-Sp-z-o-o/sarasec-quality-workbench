"""Verify the exact portable archive from a relocated directory and clean user state."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from build import ROOT, sha256

STANDARD_RULES = {"test.failed", "coverage.below-threshold", "coverage.branch-below-threshold"}


def smoke(output: Path) -> None:
    # Reuse the terminal driver used by the source-install smoke test.
    sys.path.insert(0, str(ROOT / "tests"))
    try:
        from tui_terminal_support import verify_terminal
    finally:
        sys.path.pop(0)

    windows = sys.platform == "win32"
    (archive,) = output.glob("*.zip" if windows else "*.tar.gz")
    check = archive.with_name(archive.name + ".sha256").read_text(encoding="utf-8")
    if check.strip() != f"{sha256(archive)}  {archive.name}":
        raise RuntimeError("Portable archive checksum mismatch.")

    with tempfile.TemporaryDirectory(prefix="sarasec extracted app ") as temp:
        root = Path(temp)
        if windows:
            shutil.unpack_archive(archive, root)
        else:
            shutil.unpack_archive(archive, root, filter="data")
        (app,) = root.iterdir()
        if windows:
            assert not list((app / "runtime").rglob("*.pdb")), "Windows runtime contains PDB files"
        build_info = json.loads((app / "BUILD-INFO.json").read_text(encoding="utf-8"))
        if source := os.environ.get("GITHUB_SHA"):
            assert build_info["source_commit"] == source, build_info
        work = root / "operator workspace"
        work.mkdir()
        target = app / "demo"
        before = {path.name: path.read_bytes() for path in target.iterdir()}
        launcher = app / ("sarasec.cmd" if windows else "sarasec")
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.upper().startswith(("PYTHON", "SARASEC_", "GITHUB_", "UV_"))
            and key.upper() not in {"VIRTUAL_ENV", "CONDA_PREFIX", "CI"}
        }
        env["SARASEC_HOME"] = str(root / "state")
        env["NO_COLOR"] = "1"
        empty_path = root / "empty path"
        empty_path.mkdir()
        env["PATH"] = str(empty_path)
        if windows:
            system = Path(os.environ["SystemRoot"]) / "System32"
            env["PATH"] = str(system)

        def invoke(*args: str | Path) -> str:
            argv = [str(launcher), *(str(arg) for arg in args)]
            command: str | list[str] = argv
            if windows:
                cmd = subprocess.list2cmdline([str(system / "cmd.exe")])
                command = f'{cmd} /d /s /c "{subprocess.list2cmdline(argv)}"'
            result = subprocess.run(
                command,
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                encoding="utf-8",
                timeout=90,
            )
            if result.returncode:
                raise RuntimeError(
                    f"Portable launch failed for {args[0]} ({result.returncode}):\n"
                    f"{result.stdout}{result.stderr}"
                )
            return result.stdout

        assert "tui" in invoke("--help")
        assert invoke("version").strip() == build_info["version"], build_info
        invoke("plugins", "bundle", "add")
        invoke("targets", "add", target / "sarasec.yaml")

        # Registrations store absolute paths and are re-established after moving the app.
        relocated = root / "moved SaraSec"
        app.rename(relocated)
        launcher = relocated / launcher.name
        target = relocated / "demo"
        invoke("plugins", "bundle", "add", "--upgrade")
        invoke("targets", "add", target / "sarasec.yaml")
        plan = invoke("plan", "--target", "artifact-demo", "--profile", "fast", "--dry-run")
        assert "network denied" in plan and "adapter registered" in plan, plan
        assert "quality.tests" in plan and "quality.coverage" not in plan, plan

        report = json.loads(
            invoke(
                "run",
                "--target",
                "artifact-demo",
                "--repo",
                target,
                "--profile",
                "standard",
                "--json",
            )
        )
        assert report["verdict"]["status"] == "passed", report
        assert {module["status"] for module in report["modules"]} == {"findings"}, report
        rules = {
            finding["rule_id"] for module in report["modules"] for finding in module["findings"]
        }
        assert rules == STANDARD_RULES, report
        summary = invoke("export", "--run-id", report["run_id"], "--format", "markdown")
        assert all(rule in summary for rule in STANDARD_RULES), summary
        assert {path.name: path.read_bytes() for path in target.iterdir()} == before

        terminal = system / "cmd.exe" if windows else launcher
        terminal_args = (
            f'/d /s /c "{subprocess.list2cmdline([str(launcher)])}"' if windows else None
        )
        verify_terminal(
            terminal,
            (),
            env=env,
            cwd=work,
            expected=(b"artifact-demo",),
            windows_cmdline=terminal_args,
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python distribution/smoke.py OUTPUT_DIRECTORY")
    smoke(Path(sys.argv[1]))
    print("Portable package passed offline demo, report export and terminal launch.")
