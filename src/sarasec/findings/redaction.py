"""Privacy redaction for anything that could be persisted, logged or exported."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"
DEFAULT_MAX_LEN = 240

_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S
    ),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{12,}"),
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
)

_AUTHORIZATION = re.compile(
    r"""(?i)(\bauthorization["']?[ \t]*[:=][ \t]*)"""
    r"(?:(?:aws4-[a-z0-9-]+|digest|oauth|signature)[ \t]+[^\r\n]+"
    r"|(?:apikey|basic|bearer|dpop|negotiate|ntlm|token)[ \t]+[^\s,;]+"
    r"|[a-z][a-z0-9_.+-]*[ \t]+[a-z0-9._~+/=-]{8,}(?=$|[\s,;]))"
)
# Old reports could redact the authorization scheme and retain the credentials.
_LEGACY_AUTHORIZATION = re.compile(
    r"""(?i)(\bauthorization["']?[ \t]*[:=][ \t]*\[REDACTED\])[ \t]+[^\r\n]+"""
)
_KEY_VALUE = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|authorization|"
    r"credential|private[_-]?key)[A-Za-z0-9_.-]*)"
    r"""((?:\\*["'])?\s*[:=]\s*)"""
    r"""(\[REDACTED\]|\\+["'][^\r\n]*|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;]+)"""
)

_HOME_POSIX = re.compile(r"/(?:Users|home)/[^/\s:\"']+")
_HOME_WIN = re.compile(r"[A-Za-z]:\\Users\\[^\\\s:\"']+")


def strip_control(text: str) -> str:
    return _CONTROL.sub("", _ANSI.sub("", text))


def redact(
    text: str, max_len: int | None = DEFAULT_MAX_LEN, *, legacy_authorization: bool = False
) -> str:
    """Remove terminal escapes, secrets, emails and home paths; bound the length.

    Idempotent: redacting already-redacted text returns it unchanged. Archived fields
    can opt into masking ambiguous authorization tails left by older releases.
    """
    out = strip_control(text)
    out = _AUTHORIZATION.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    for pattern in _PATTERNS:
        out = pattern.sub(REDACTED, out)
    out = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)
    if legacy_authorization:
        out = _LEGACY_AUTHORIZATION.sub(r"\1", out)
    out = _HOME_POSIX.sub("~", out)
    out = _HOME_WIN.sub("~", out)
    if max_len is not None and len(out) > max_len:
        out = out[: max(0, max_len - 1)] + "…"
    return out
