"""End-to-end tests."""

from __future__ import annotations

import pytest
from secretsniff import Finding, Scanner, SecretsniffError, __version__


def test_version_present() -> None:
    assert isinstance(__version__, str) and __version__ != ""


def test_aws_key_detected() -> None:
    s = Scanner()
    r = s.scan("aws = AKIAIOSFODNN7EXAMPLE\n")
    kinds = [f.kind for f in r]
    assert "AWS_ACCESS_KEY" in kinds


def test_github_token_detected() -> None:
    s = Scanner()
    r = s.scan("token = ghp_abcdefghijklmnopqrstuvwxyz0123456789\n")
    kinds = [f.kind for f in r]
    assert "GITHUB_TOKEN" in kinds


def test_slack_token_detected() -> None:
    s = Scanner()
    r = s.scan("slack = xoxb-1234567890-abcdef\n")
    assert any(f.kind == "SLACK_TOKEN" for f in r)


def test_stripe_key_detected() -> None:
    s = Scanner()
    r = s.scan("STRIPE = sk_live_abcdefghij1234567890\n")
    assert any(f.kind == "STRIPE_KEY" for f in r)


def test_jwt_detected() -> None:
    s = Scanner()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.signature_part_long_enough"
    r = s.scan(f"auth = '{jwt}'")
    assert any(f.kind == "JWT" for f in r)


def test_rsa_marker_detected() -> None:
    s = Scanner()
    r = s.scan("-----BEGIN RSA PRIVATE KEY-----\nMII...\n")
    assert any(f.kind == "RSA_PRIVATE_KEY" for f in r)


def test_ssh_marker_detected() -> None:
    s = Scanner()
    r = s.scan("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...\n")
    assert any(f.kind == "SSH_PRIVATE_KEY" for f in r)


def test_generic_api_key_detected() -> None:
    s = Scanner()
    r = s.scan('api_key = "abcdefghijklmnopqrst"')
    assert any(f.kind == "GENERIC_API_KEY" for f in r)


def test_high_entropy_detected() -> None:
    s = Scanner()
    blob = "K3s9Q2pXq9ZTm4Lp2Vw7Yc1RnFb5Xh6N"
    r = s.scan(f"token = '{blob}'")
    assert any(f.kind == "HIGH_ENTROPY" for f in r)


def test_low_entropy_skipped() -> None:
    s = Scanner()
    blob = "a" * 32
    r = s.scan(f"v = '{blob}'")
    assert not any(f.kind == "HIGH_ENTROPY" for f in r)


def test_clean_source_no_findings() -> None:
    s = Scanner()
    src = "def add(a: int, b: int) -> int:\n    return a + b\n"
    assert s.scan(src) == []


def test_line_column_correct() -> None:
    s = Scanner()
    src = "line1\nline2 AKIAIOSFODNN7EXAMPLE\nline3\n"
    r = s.scan(src)
    assert len(r) == 1
    assert r[0].line == 2
    assert r[0].column == 7


def test_findings_sorted_by_position() -> None:
    s = Scanner()
    src = "ghp_abcdefghijklmnopqrstuvwxyz0123456789 then AKIAIOSFODNN7EXAMPLE"
    r = s.scan(src)
    assert len(r) >= 2
    # Windowed pairing has one fewer element than the source by design.
    for a, b in zip(r, r[1:]):
        assert a.start <= b.start


def test_high_entropy_disabled() -> None:
    s = Scanner(include_high_entropy=False)
    blob = "K3s9Q2pXq9ZTm4Lp2Vw7Yc1RnFb5Xh6N"
    r = s.scan(f"token = '{blob}'")
    assert not any(f.kind == "HIGH_ENTROPY" for f in r)


def test_invalid_min_entropy_rejected() -> None:
    with pytest.raises(ValueError):
        Scanner(min_entropy=100.0)


def test_scan_many_serial_and_parallel_match() -> None:
    s = Scanner()
    sources = ["aws = AKIAIOSFODNN7EXAMPLE", "no secret here"]
    a = s.scan_many(sources)
    b = s.scan_many(sources, parallel=True)
    assert len(a) == 2 and len(b) == 2
    assert [f.kind for f in a[0]] == [f.kind for f in b[0]]
    assert a[1] == [] and b[1] == []


def test_finding_immutable() -> None:
    s = Scanner()
    f = s.scan("aws = AKIAIOSFODNN7EXAMPLE")[0]
    assert isinstance(f, Finding)
    with pytest.raises((AttributeError, Exception)):
        f.kind = "OTHER"  # type: ignore[misc]


def test_native_error_class_exposed() -> None:
    assert issubclass(SecretsniffError, Exception)
