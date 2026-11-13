"""Helpers for writing untrusted text to a terminal."""

from __future__ import annotations


def safe_text(value: str) -> str:
    """Replace everything that is not printable (escape sequences, newlines, bidi overrides).

    Plugin descriptors, settings files and stored registry rows are untrusted: printing them
    raw would let them rewrite or spoof terminal output.
    """
    return "".join(c if c.isprintable() else "�" for c in value)


def tab_row(*fields: str, note: str = "") -> str:
    """Join fields with tabs the command itself writes, sanitising each field on its own.

    Sanitising the finished line would turn the separators into replacement characters; joining
    first would let a field smuggle a tab in and shift the columns. ``note`` is appended as is
    after the last field (it carries its own leading spacing).
    """
    return "\t".join(safe_text(f) for f in fields) + safe_text(note)
