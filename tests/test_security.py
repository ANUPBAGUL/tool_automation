"""Unit tests for Slice 2 SSRF/allowlist validation and secret redaction."""

from __future__ import annotations

import socket

import pytest
from pydantic import ValidationError

from tool_engine.contracts import ErrorCode
from tool_engine.security import (
    REDACTED_MARKER,
    UrlPolicy,
    redact_headers,
    redact_mapping,
    redact_url,
    validate_outbound_url,
    validate_redirect_hop,
)

PROD_POLICY = UrlPolicy(allowed_hosts=("example.com",), allow_subdomains=True)
LOCAL_POLICY = UrlPolicy(
    allowed_hosts=("127.0.0.1", "localhost"),
    allow_http_localhost=True,
    max_redirects=2,
)


def test_url_policy_rejects_bad_hosts_and_schemes() -> None:
    for bad_host in (
        "*.example.com",
        "example.com:443",
        "user@example.com",
        "example.com\\evil",
        ".example.com",
        "[::1]",
        "example.com?q=1",
        "fe80::1%eth0",
    ):
        with pytest.raises(ValidationError):
            UrlPolicy(allowed_hosts=(bad_host,))
    with pytest.raises(ValidationError):
        UrlPolicy(allowed_hosts=("example.com",), allowed_schemes=("file",))


def test_validate_outbound_url_allows_valid_and_blocks_bypass_attempts() -> None:
    ok = validate_outbound_url("https://api.example.com/v1/ratios", PROD_POLICY)
    assert ok.error_code == ErrorCode.OK
    assert ok.data == "https://api.example.com/v1/ratios"

    ok_dot = validate_outbound_url("https://example.com./company/TCS/", PROD_POLICY)
    assert ok_dot.error_code == ErrorCode.OK

    blocked_urls = [
        "",
        "   ",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://example.com/insecure",
        "https://example.com.evil.com/phish",
        "https://notexample.com/",
        "https://example.com../company/",
        "https://user:secret@example.com/",
        "https://example.com\\@evil.com/",
        "https://example.com/\r\nX-Injected: 1",
        "https://ex\tample.com/path",
        "https://example.com:abc/",
        "https://example.com:99999/",
        "https://example.com:0/",
        "http://[2606:2800:220:1:248:1893:25c8:1946%25eth0]/",
    ]
    for bad in blocked_urls:
        res = validate_outbound_url(bad, PROD_POLICY)
        assert res.error_code == ErrorCode.SCOPE_VIOLATION, f"Expected block for {bad!r}"

    # Invalid port must also return SCOPE_VIOLATION (not crash) when resolve_dns=True.
    bad_port_dns = validate_outbound_url("https://example.com:abc/", PROD_POLICY, resolve_dns=True)
    assert bad_port_dns.error_code == ErrorCode.SCOPE_VIOLATION


def test_ssrf_blocks_private_cgnat_metadata_mapped_ipv6_and_numeric_ipv4() -> None:
    blocked_hosts = (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.100.100.200",
        "169.254.169.254",
        "0.0.0.0",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "0",
        "::1",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
    )
    ip_policy = UrlPolicy(allowed_hosts=blocked_hosts, allowed_schemes=("http", "https"))
    for host in blocked_hosts:
        url = f"http://[{host}]/" if ":" in host else f"http://{host}/"
        res = validate_outbound_url(url, ip_policy)
        assert res.error_code == ErrorCode.SCOPE_VIOLATION, f"Expected SSRF block for {url}"

    ok_local = validate_outbound_url("http://127.0.0.1:8000/company/TCS/", LOCAL_POLICY)
    assert ok_local.error_code == ErrorCode.OK
    meta_local = validate_outbound_url("http://169.254.169.254/latest/meta-data/", LOCAL_POLICY)
    assert meta_local.error_code == ErrorCode.SCOPE_VIOLATION


def test_validate_outbound_url_dns_rebinding_check(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(
        host: str, port: int, type: int = 0
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.100.100.200", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    res = validate_outbound_url("https://example.com/data", PROD_POLICY, resolve_dns=True)
    assert res.error_code == ErrorCode.SCOPE_VIOLATION


def test_validate_outbound_url_dns_failure_returns_transient_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fail_getaddrinfo(
        host: str, port: int, type: int = 0
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        raise socket.gaierror("temporary failure")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_getaddrinfo)
    res = validate_outbound_url("https://example.com/data", PROD_POLICY, resolve_dns=True)
    assert res.error_code == ErrorCode.TRANSIENT_NETWORK_ERROR


def test_validate_redirect_hop_enforces_limit_allowlist_and_smuggling() -> None:
    ok_rel = validate_redirect_hop(
        "https://example.com/start",
        "/next",
        PROD_POLICY,
        hop_index=0,
    )
    assert ok_rel.error_code == ErrorCode.OK
    assert ok_rel.data == "https://example.com/next"

    for bad_loc in (
        "https://evil.com/steal",
        "/\\evil.com",
        "\\\\evil.com",
        "/ok\r\n",
        "http://169.254.169.254/latest/meta-data/",
    ):
        res = validate_redirect_hop(
            "https://example.com/start",
            bad_loc,
            PROD_POLICY,
            hop_index=0,
        )
        assert res.error_code == ErrorCode.SCOPE_VIOLATION, f"Expected block for {bad_loc!r}"

    capped = validate_redirect_hop(
        "http://127.0.0.1:8000/a",
        "/b",
        LOCAL_POLICY,
        hop_index=2,
    )
    assert capped.error_code == ErrorCode.SCOPE_VIOLATION


def test_redaction_helpers_strip_secrets_without_false_positives() -> None:
    headers = {
        "Accept": "application/json",
        "X-Author": "Jane",
        "Authorization": "Bearer super-secret",
        "Cookie": "sessionid=xyz",
        "Set-Cookie": "sessionid=abc; HttpOnly",
        "X-CSRF-Token": "csrf-val",
        "X-API-Key": "k-123",
        "X-Signature": "sig-val",
        "X-JWT": "jwt-val",
        "X-SID": "sid-val",
    }
    redacted_h = redact_headers(headers)
    assert redacted_h["Accept"] == "application/json"
    assert redacted_h["X-Author"] == "Jane"
    for key in (
        "Authorization",
        "Cookie",
        "Set-Cookie",
        "X-CSRF-Token",
        "X-API-Key",
        "X-Signature",
        "X-JWT",
        "X-SID",
    ):
        assert redacted_h[key] == REDACTED_MARKER

    # Fragment without query, path params, `;`-delimited tokens, nested URL tokens.
    assert "SECRET" not in redact_url("https://example.com/cb#access_token=SECRET")
    assert "SECRET" not in redact_url("https://example.com/users;session_id=SECRET/profile")
    assert "SECRET" not in redact_url("https://example.com/api?ticker=TCS;token=SECRET")
    nested = redact_url("https://example.com/login?next=https%3A%2F%2Fexample.com%2F%3Ftoken%3DSEC")
    assert "SEC" not in nested
    assert REDACTED_MARKER in nested

    redacted_u = redact_url(
        "https://user:pw@example.com/api?ticker=TCS&api_key=secret&session_id=abc&signal=buy#frag"
    )
    assert "pw" not in redacted_u
    assert "secret" not in redacted_u
    assert "abc" not in redacted_u
    assert "ticker=TCS" in redacted_u
    assert "signal=buy" in redacted_u
    assert f"api_key={REDACTED_MARKER}" in redacted_u
    assert "#frag" not in redacted_u

    payload: dict[str, object] = {
        "ticker": "TCS",
        "author": "analyst",
        "design": "compact",
        "headers": [{"name": "Authorization", "value": "Bearer SECRET"}],
        "nested": {"pwd": "p1", "items": [{"access_token": "t1", "pe": 28.4}]},
    }
    redacted_m = redact_mapping(payload)
    assert redacted_m["author"] == "analyst"
    assert redacted_m["design"] == "compact"
    assert redacted_m["headers"] == [{"name": "Authorization", "value": REDACTED_MARKER}]
    assert redacted_m["nested"] == {
        "pwd": REDACTED_MARKER,
        "items": [{"access_token": REDACTED_MARKER, "pe": 28.4}],
    }


def test_redact_mapping_handles_cycles_and_bounds_depth() -> None:
    cyclic: dict[str, object] = {"ticker": "TCS"}
    cyclic["self"] = cyclic
    cyclic["branch"] = cyclic
    redacted = redact_mapping(cyclic)
    assert redacted["ticker"] == "TCS"
    assert redacted["self"] == REDACTED_MARKER
    assert redacted["branch"] == REDACTED_MARKER

    with pytest.raises(ValueError, match="max_depth"):
        redact_mapping({"a": 1}, max_depth=0)
    with pytest.raises(ValueError, match="max_depth"):
        redact_mapping({"a": 1}, max_depth=2000)
