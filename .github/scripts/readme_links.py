# /// script
# requires-python = ">=3.12"
# dependencies = ["markdown-it-py==4.2.0", "mdurl==0.1.2"]
# ///
"""Verify local Markdown link destinations in the README and documentation index."""

import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt


def readme_link_errors(root: Path) -> list[str]:
    errors: list[str] = []
    root = root.resolve()
    parser = MarkdownIt()
    for relative in (Path("README.md"), Path("docs/README.md")):
        readme = root / relative
        try:
            if readme.is_symlink() or not readme.resolve().is_relative_to(root):
                raise ValueError("README must be a regular file in the checkout")
            tokens = parser.parse(readme.read_text(encoding="utf-8"))
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"Cannot check links in {relative.as_posix()}: {exc}")
            continue
        for token in tokens:
            for child in token.children or ():
                destination = child.attrGet("href") if child.type == "link_open" else None
                if destination is None:
                    continue
                try:
                    url = urlsplit(destination)
                    if url.scheme or url.netloc or not url.path:
                        continue
                    path = unquote(url.path)
                    raw = root / path.lstrip("/") if path.startswith("/") else readme.parent / path
                    target = raw.resolve()
                    if not target.is_relative_to(root) or not target.exists():
                        raise ValueError("missing path in the checkout")
                except (OSError, ValueError, RuntimeError) as exc:
                    errors.append(
                        f"Invalid local link in {relative.as_posix()}: {destination!r} ({exc})"
                    )
    return errors


def main() -> int:
    errors = readme_link_errors(Path.cwd())
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
