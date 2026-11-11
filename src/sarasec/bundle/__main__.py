"""Maintainer command: ``python -m sarasec.bundle [--write]`` prints or rewrites the lock."""

from __future__ import annotations

import sys

from sarasec.bundle import BUNDLE_DIR, LOCK_NAME, compute, lock_text


def main(argv: list[str]) -> int:
    text = lock_text(compute())
    if argv == ["--write"]:
        (BUNDLE_DIR / LOCK_NAME).write_text(text, encoding="utf-8")
        print(f"wrote {BUNDLE_DIR / LOCK_NAME}")
        return 0
    if argv:
        print("usage: python -m sarasec.bundle [--write]", file=sys.stderr)
        return 2
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
