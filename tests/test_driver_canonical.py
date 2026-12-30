"""Unit tests for pure Layer 1 canonicalization, action policy, and CDP sniffer logic."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest

from tool_engine.contracts import ActionClass
from tool_engine.driver.canonical import (
    canonicalize_route,
    classify_action,
    compute_structural_hash,
)
from tool_engine.driver.session import CdpNetworkSniffer, _is_login_path, _parse_retry_after
from tool_engine.security import REDACTED_MARKER, UrlPolicy


class _FakeCdp:
    def __init__(self, body: str, *, base64_encoded: bool = False, delay: float = 0.0) -> None:
        self.handlers: dict[str, Callable[[dict[str, object]], None]] = {}
        self.body = body
        self.base64_encoded = base64_encoded
        self.delay = delay
        self.sent: list[str] = []

    def on(self, event: str, f: Callable[[dict[str, object]], None]) -> None:
        self.handlers[event] = f

    async def send(self, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
        self.sent.append(method)
        if method == "Network.getResponseBody":
            if self.delay > 0:
                await asyncio.sleep(self.delay)
            return {"body": self.body, "base64Encoded": self.base64_encoded}
        return {}


def test_canonicalize_route_handles_entities_tokens_and_static_routes() -> None:
    assert (
        canonicalize_route("http://127.0.0.1:8000/company/TCS/?mode=consolidated")
        == "/company/{param_1}/"
    )
    assert (
        canonicalize_route("http://127.0.0.1:8000/company/INFY/?mode=standalone")
        == "/company/{param_1}/"
    )
    assert canonicalize_route("https://example.com/company/F/") == "/company/{param_1}/"
    assert canonicalize_route("https://example.com/company/BRK.B/") == "/company/{param_1}/"
    assert (
        canonicalize_route("https://example.com/api/v1/company/HDFCBANK/ratios")
        == "/api/v1/company/{param_1}/ratios"
    )
    assert canonicalize_route("https://example.com/ADMIN/LOGIN") == "/admin/login"
    assert canonicalize_route("https://example.com/orders/12345") == "/orders/{param_1}"
    assert (
        canonicalize_route("https://example.com/users/550e8400-e29b-41d4-a716-446655440000")
        == "/users/{param_1}"
    )
    assert (
        canonicalize_route("https://example.com/docs/507f1f77bcf86cd799439011") == "/docs/{param_1}"
    )
    assert (
        canonicalize_route("https://example.com/users;jsessionid=SECRET/profile")
        == "/users/profile"
    )
    assert canonicalize_route("https://example.com/company/%54%43%53/") == "/company/{param_1}/"
    assert canonicalize_route("https://example.com/a/../company/TCS/") == "/company/{param_1}/"
    assert canonicalize_route("http://127.0.0.1:8000/") == "/"
    assert canonicalize_route("http://[::invalid") == "/{invalid}"


def test_structural_hash_is_deterministic_and_case_normalized() -> None:
    a = compute_structural_hash([("table", "ratios-table"), ("tr", "pe_ratio")])
    b = compute_structural_hash([("TABLE", "RATIOS-TABLE"), ("TR", "PE_RATIO")])
    c = compute_structural_hash([("table", "ratios-table"), ("tr", "roe")])
    assert a == b
    assert a != c
    assert len(a) == 16


def test_classify_action_enforces_3_class_policy_and_resists_bypasses() -> None:
    for label in (
        "Delete Account",
        "delete_account",
        "btn_delete",
        "submitOrder",
        "Del\u200bete",
        "Deactivate",
        "Cancel Order",
        "Signout",
        "Upgrade Plan",
        "Logout",
    ):
        assert classify_action(label, role="button") == ActionClass.PERSISTENT_SIDE_EFFECT, label

    assert classify_action("Go", role="button", element_type="submit") == (
        ActionClass.PERSISTENT_SIDE_EFFECT
    )
    assert classify_action("Search", method="POST") == ActionClass.PERSISTENT_SIDE_EFFECT
    assert classify_action("Probe", method="CUSTOM_VERB") == ActionClass.PERSISTENT_SIDE_EFFECT
    assert classify_action("Sort by P/E", role="button") == ActionClass.REVERSIBLE_UI
    assert classify_action("View Standalone", role="link") == ActionClass.READ


def test_parse_retry_after_and_login_path_helpers() -> None:
    assert _parse_retry_after("5") == 5.0
    assert _parse_retry_after("inf") is None
    assert _parse_retry_after("nan") is None
    assert _parse_retry_after("-3") is None
    future = format_datetime(datetime.now(tz=UTC) + timedelta(seconds=30), usegmt=True)
    parsed = _parse_retry_after(future)
    assert parsed is not None
    assert 0.0 <= parsed <= 35.0

    assert _is_login_path("http://127.0.0.1:8000/login") is True
    assert _is_login_path("http://127.0.0.1:8000/auth/login/?next=/") is True
    assert _is_login_path("http://127.0.0.1:8000/company/TCS/?next=/login") is False
    assert _is_login_path("http://127.0.0.1:8000/docs/login-guide") is False


@pytest.mark.asyncio
async def test_cdp_sniffer_filters_hosts_redacts_json_and_blocks_redirect_poisoning() -> None:
    policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)
    fake_cdp = _FakeCdp(')]}\'\n[{"ticker":"TCS","api_key":"SECRET_VALUE","pe_ratio":29.0}]')
    sniffer = CdpNetworkSniffer(fake_cdp, policy)
    await sniffer.attach()

    # Allowed request redirected to disallowed host must be dropped completely.
    fake_cdp.handlers["Network.requestWillBeSent"](
        {
            "requestId": "req-redir",
            "type": "XHR",
            "request": {
                "url": "http://127.0.0.1:8000/start",
                "method": "GET",
                "headers": {},
            },
        }
    )
    fake_cdp.handlers["Network.requestWillBeSent"](
        {
            "requestId": "req-redir",
            "type": "XHR",
            "redirectResponse": {"status": 302},
            "request": {
                "url": "https://evil.example.org/collect",
                "method": "GET",
                "headers": {"Cookie": "a=b"},
            },
        }
    )
    fake_cdp.handlers["Network.responseReceived"](
        {
            "requestId": "req-redir",
            "response": {"url": "https://evil.example.org/collect", "status": 200, "headers": {}},
        }
    )
    fake_cdp.handlers["Network.loadingFinished"]({"requestId": "req-redir"})

    # Allowed XHR with XSSI prefix and top-level JSON array containing a secret.
    fake_cdp.handlers["Network.requestWillBeSent"](
        {
            "requestId": "req-1",
            "type": "Fetch",
            "request": {
                "url": "http://127.0.0.1:8000/api/company/TCS/ratios?token=RAW_TOKEN",
                "method": "GET",
                "headers": {
                    "Accept": "application/json",
                    "Authorization": "Bearer SUPER_SECRET",
                    "X-CSRF-Token": "CSRF_SECRET",
                },
            },
        }
    )
    fake_cdp.handlers["Network.responseReceived"](
        {
            "requestId": "req-1",
            "response": {
                "url": "http://127.0.0.1:8000/api/company/TCS/ratios?token=RAW_TOKEN",
                "status": 200,
                "headers": {"Content-Type": "application/json; charset=utf-8"},
            },
        }
    )
    fake_cdp.handlers["Network.loadingFinished"]({"requestId": "req-1"})
    await sniffer.drain_tasks(timeout=2.0)

    events = sniffer.events()
    assert len(events) == 1
    ev = events[0]
    assert ev.url_template == "/api/company/{param_1}/ratios"
    assert "SUPER_SECRET" not in str(ev.model_dump())
    assert "CSRF_SECRET" not in str(ev.model_dump())
    assert "RAW_TOKEN" not in str(ev.model_dump())
    assert "SECRET_VALUE" not in (ev.body_sample or "")
    assert REDACTED_MARKER in (ev.body_sample or "")
    assert "TCS" in (ev.body_sample or "")
    assert "Authorization" in ev.header_names
    assert "X-CSRF-Token" in ev.header_names


@pytest.mark.asyncio
async def test_cdp_sniffer_non_json_omits_body_and_clear_invalidates_stale_tasks() -> None:
    policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)
    html_cdp = _FakeCdp('<input name="csrf" value="LEAK_ME">')
    sniffer = CdpNetworkSniffer(html_cdp, policy)
    await sniffer.attach()

    html_cdp.handlers["Network.requestWillBeSent"](
        {
            "requestId": "req-html",
            "type": "XHR",
            "request": {"url": "http://127.0.0.1:8000/frag", "method": "GET", "headers": {}},
        }
    )
    html_cdp.handlers["Network.responseReceived"](
        {
            "requestId": "req-html",
            "response": {
                "url": "http://127.0.0.1:8000/frag",
                "status": 200,
                "headers": {"Content-Type": "text/html"},
            },
        }
    )
    html_cdp.handlers["Network.loadingFinished"]({"requestId": "req-html"})
    await sniffer.drain_tasks(timeout=2.0)
    assert len(sniffer.events()) == 1
    assert sniffer.events()[0].body_sample is None

    # Stale body task started before clear() must not contaminate the next navigation.
    slow_cdp = _FakeCdp('{"old":"nav"}', delay=0.1)
    slow_sniffer = CdpNetworkSniffer(slow_cdp, policy)
    await slow_sniffer.attach()
    slow_cdp.handlers["Network.requestWillBeSent"](
        {
            "requestId": "req-old",
            "type": "Fetch",
            "request": {"url": "http://127.0.0.1:8000/old", "method": "GET", "headers": {}},
        }
    )
    slow_cdp.handlers["Network.responseReceived"](
        {
            "requestId": "req-old",
            "response": {
                "url": "http://127.0.0.1:8000/old",
                "status": 200,
                "headers": {"Content-Type": "application/json"},
            },
        }
    )
    slow_cdp.handlers["Network.loadingFinished"]({"requestId": "req-old"})
    slow_sniffer.clear()
    await asyncio.sleep(0.15)
    assert slow_sniffer.events() == ()
