from __future__ import annotations

import pytest

from sarasec.findings.redaction import REDACTED, redact

SECRETS = [
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_" + "a" * 36,
    "github_pat_" + "B" * 30,
    "xoxb-1234567890-abcdefghij",
    "sk_live_" + "c" * 20,
    "sk-" + "d" * 30,
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123",
    "Bearer abcdefghijklmnop123456",
    "https://user:hunter2pass@example.com/path",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY-----",
]


@pytest.mark.parametrize("secret", SECRETS)
def test_secret_shapes_are_removed(secret: str) -> None:
    out = redact(f"found {secret} in file")
    assert REDACTED in out
    core = secret.split("\n")[1] if "\n" in secret else secret
    assert core not in out and "hunter2pass" not in out


@pytest.mark.parametrize("text", ["password = 'letmein99'", "API_KEY=abc123xyz", 'token: "t0k3n"'])
def test_key_value_secrets_are_removed(text: str) -> None:
    out = redact(text)
    assert REDACTED in out
    for leaked in ("letmein99", "abc123xyz", "t0k3n"):
        assert leaked not in out


@pytest.mark.parametrize(
    "text",
    [
        '{"access_token":"opaque value"}',
        r'{"API_KEY":"opaque\" value"}',
        r'{"body":"{\"access_token\":\"opaque value\"}"}',
        "Authorization: Token opaque_value\nNext log entry",
        "Authorization: ApiKey opaque_value",
        "Authorization: DPoP opaque_value",
        'Authorization: Digest username="opaque", response="opaque_value"',
        "Authorization: AWS4-ECDSA-P256-SHA256 Credential=opaque, Signature=opaque_value",
    ],
)
def test_quoted_fields_and_authentication_headers_are_redacted(text: str) -> None:
    out = redact(text)
    assert REDACTED in out and "opaque" not in out
    assert redact(out) == out
    if "\n" in text:
        assert out.endswith("\nNext log entry")


def test_authorization_prose_keeps_the_diagnostic_outcome() -> None:
    out = redact("broken authorization: incorrect access policy · request returned 403")
    assert "request returned 403" in out
    assert redact(out) == out
    assert redact("broken authorization: got 403").endswith("403")


def test_email_home_path_ansi_and_control_chars() -> None:
    out = redact(
        "\x1b[31mjane.doe@example.com\x1b[0m at /Users/jane/proj\x07 C:\\Users\\Jane\\x\x00"
    )
    assert "jane.doe" not in out and "/Users/jane" not in out and "Jane" not in out
    assert "\x1b" not in out and "\x07" not in out and "\x00" not in out


def test_truncation_and_idempotence() -> None:
    long = "x" * 1000
    assert len(redact(long, 50)) == 50
    once = redact("token=abc12345 jane@example.com")
    assert redact(once) == once


def test_unterminated_private_key_is_redacted() -> None:
    out = redact("-----BEGIN PRIVATE KEY-----\nMIIsecretmaterial")
    assert "secretmaterial" not in out
