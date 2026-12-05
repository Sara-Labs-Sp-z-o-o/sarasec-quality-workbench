from __future__ import annotations

from sarasec.core.text import safe_text, tab_row


def test_safe_text_replaces_control_and_bidi_characters() -> None:
    assert safe_text("a\x1b[2Jb\nc‮d") == "a�[2Jb�c�d"
    assert safe_text("plain text — ünïcode") == "plain text — ünïcode"


def test_tab_row_sanitises_each_field_and_keeps_its_own_separators() -> None:
    row = tab_row("id\x1b[31m", "1.0\t0", "ok", note="  (a\nb)")
    assert row == "id�[31m\t1.0�0\tok  (a�b)"
    assert row.count("\t") == 2


def test_tab_row_with_one_field_has_no_separator() -> None:
    assert tab_row("only") == "only"
