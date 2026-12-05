"""Build the portable preview archive for the current host platform."""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
PYTHON_VERSION = "3.12.16"
PYTHON_BUILD = "20261124"
PYTHON_RELEASE = (
    f"https://github.com/astral-sh/python-build-standalone/releases/download/{PYTHON_BUILD}"
)
RUNTIMES = {
    "linux": (
        "linux-x64",
        "x86_64-unknown-linux-gnu",
        "6774c7f49ee21c1723f7ac91961a5bf9f3ee3ae6e4d82ff58bd358958b546461",
        Path(f"bin/python{PYTHON_VERSION.rsplit('.', 1)[0]}"),
        "gztar",
    ),
    "win32": (
        "windows-x64",
        "x86_64-pc-windows-msvc",
        "8152ff5b6c6c044ddbbaa3531dda59cb9ce5bd6cb670d4c9ac2e3ab91afa8778",
        Path("python.exe"),
        "zip",
    ),
}


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(output: Path) -> Path:
    if sys.platform not in RUNTIMES or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise SystemExit("Portable preview packages build on x64 Linux or x64 Windows.")
    target, triple, digest, python_path, archive_format = RUNTIMES[sys.platform]
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("Install uv to build the portable app.")
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, encoding="ascii"
    ).strip()
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sarasec-build-", dir=output) as temp:
        staging = Path(temp)
        source = staging / "source"
        source.mkdir()
        source_archive = staging / "source.tar"
        subprocess.run(
            ["git", "archive", "--format=tar", "--output", source_archive, commit],
            cwd=ROOT,
            check=True,
        )
        with tarfile.open(source_archive, "r:") as snapshot:
            snapshot.extractall(source, filter="data")
        project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        version = project["version"]
        name = f"sarasec-{version}-{target}"

        def run_uv(*args: str | Path) -> None:
            subprocess.run([uv, *args], cwd=source, check=True)

        archive = staging / "python.tar.gz"
        filename = f"cpython-{PYTHON_VERSION}%2B{PYTHON_BUILD}-{triple}-install_only.tar.gz"
        url = f"{PYTHON_RELEASE}/{filename}"
        with urlopen(url, timeout=60) as response, archive.open("wb") as stream:
            shutil.copyfileobj(response, stream)
        if sha256(archive) != digest:
            raise SystemExit(f"Unexpected SHA-256 for the {target} Python runtime.")

        app = staging / name
        app.mkdir()
        with tarfile.open(archive, "r:gz") as runtime:
            runtime.extractall(staging, filter="data")
        runtime_path = app / "runtime"
        (staging / "python").rename(runtime_path)
        if sys.platform == "win32":
            for symbols in runtime_path.rglob("*.pdb"):
                symbols.unlink()
        python = runtime_path / python_path

        requirements = staging / "runtime-requirements.txt"
        wheels = staging / "wheels"
        run_uv("export", "--locked", "--no-default-groups", "--no-emit-project", "-o", requirements)
        run_uv("build", "--wheel", "--out-dir", wheels)
        install = ("pip", "install", "--python", python, "--break-system-packages", "--no-deps")
        run_uv(*install, "--only-binary", ":all:", "--require-hashes", "-r", requirements)
        (wheel,) = wheels.glob("*.whl")
        run_uv(*install, wheel)

        launcher = "sarasec.cmd" if sys.platform == "win32" else "sarasec"
        launcher_path = app / launcher
        shutil.copyfile(source / "distribution" / launcher, launcher_path)
        launcher_path.chmod(0o755)
        shutil.copytree(source / "examples" / "targets" / "artifact-demo", app / "demo")
        shutil.copyfile(source / "LICENSE", app / "LICENSE")
        shutil.copyfile(source / "docs" / "INSTALL_APP.md", app / "README.md")
        info = {
            "version": version,
            "platform": target,
            "source_commit": commit,
            "python_version": PYTHON_VERSION,
            "python_build": PYTHON_BUILD,
            "python_archive_sha256": digest,
        }
        (app / "BUILD-INFO.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
        packed = Path(shutil.make_archive(str(staging / name), archive_format, staging, name))
        result = output / packed.name
        packed.replace(result)
        result.with_name(result.name + ".sha256").write_text(
            f"{sha256(result)}  {result.name}\n", encoding="utf-8"
        )
        return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python distribution/build.py OUTPUT_DIRECTORY")
    print(build(Path(sys.argv[1])))
