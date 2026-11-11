"""Helpers for writing untrusted text to a terminal."""

from __future__ import annotations


def safe_text(value: str) -> str:
    """Replace everything that is not printable (escape sequences, newlines, bidi overrides).

    Plugin descriptors, settings files and stored registry rows are untrusted: printing them
    raw would let them rewrite or spoof terminal output.
    """
    return "".join(c if c.isprintable() else "�" for c in value)
