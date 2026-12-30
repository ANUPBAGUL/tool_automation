"""Unit and headless Playwright E2E tests for Slice 10 SessionLeasePool & BYO CDP attach."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest
from fastapi.responses import RedirectResponse
from pydantic import ValidationError

from tests.mock_app import create_mock_app, running_mock_server
from tool_engine.contracts import ErrorCode
from tool_engine.driver import (
    ByoBrowserCdpProvider,
    CdpAttachConfig,
    LeasePoolConfig,
    ManagedSession,
    SessionLeasePool,
    is_tab_url_allowed,
)
from tool_engine.security import UrlPolicy

LOCAL_POLICY = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)


@dataclass
class _FakeManagedSession:
    session_id: int
    reset_calls: int = 0
    closed: bool = False
    reset_ok: bool = True
    session: object = field(default=None)

    async def reset(self, reset_url: str) -> bool:
        self.reset_calls += 1
        return self.reset_ok

    async def close(self) -> None:
        self.closed = True


class _FakeFactory:
    def __init__(self) -> None:
        self.created: list[_FakeManagedSession] = []

    async def create(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        timeout_ms: int = 10_000,
    ) -> ManagedSession:
        ms = _FakeManagedSession(session_id=len(self.created) + 1)
        self.created.append(ms)
        return ms  # type: ignore[return-value]


def test_byo_cdp_attach_config_and_tab_allowlist_guards() -> None:
    for bad_endpoint in (
        "https://remote.example.com:9222",
        "ws://192.168.1.5:9222/devtools/browser/abc",
        "http://user:pass@127.0.0.1:9222",
        "http://evil.com:80@127.0.0.1:9222",
        "http://127.0.0.1:9222\\@evil.com",
        "http://127.0.0.1:9222\r\n",
        "file:///tmp/sock",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
    ):
        with pytest.raises(ValidationError):
            CdpAttachConfig(
                cdp_endpoint=bad_endpoint,
                profile_marker="dedicated-auto-profile",
                url_policy=LOCAL_POLICY,
            )

    with pytest.raises(ValidationError):
        CdpAttachConfig(
            cdp_endpoint="http://127.0.0.1:9222",
            profile_marker="   ",
            url_policy=LOCAL_POLICY,
        )

    cfg = CdpAttachConfig(
        cdp_endpoint="http://127.0.0.1:9222",
        profile_marker="tool-automation-profile",
        url_policy=LOCAL_POLICY,
    )
    provider = ByoBrowserCdpProvider(cfg)
    assert is_tab_url_allowed("about:blank", LOCAL_POLICY) is True
    assert is_tab_url_allowed("http://127.0.0.1:8000/company/TCS/", LOCAL_POLICY) is True
    assert is_tab_url_allowed("https://bank.example.com/accounts", LOCAL_POLICY) is False
    filtered = provider.allowed_existing_tabs(
        [
            "https://mail.example.com/inbox",
            "http://127.0.0.1:8000/company/TCS/",
            "about:blank",
        ]
    )
    assert filtered == ("http://127.0.0.1:8000/company/TCS/", "about:blank")


@pytest.mark.asyncio
async def test_session_lease_pool_isolation_rotation_taint_and_pinned() -> None:
    factory = _FakeFactory()
    pool = SessionLeasePool(
        LeasePoolConfig(max_size=1, acquire_timeout_s=0.15, max_uses_per_session=5),
        factory=factory,
    )

    overlap = 0
    max_overlap = 0

    async def _worker() -> None:
        nonlocal overlap, max_overlap
        async with pool.acquire("mock", LOCAL_POLICY, timeout_s=1.0) as lease:
            overlap += 1
            max_overlap = max(max_overlap, overlap)
            assert lease.app_id == "mock"
            await asyncio.sleep(0.01)
            overlap -= 1

    # 6 uses with max_uses_per_session=5 MUST rotate to a second fresh session.
    await asyncio.gather(*[_worker() for _ in range(6)])
    assert max_overlap == 1
    assert len(factory.created) == 2
    assert factory.created[0].closed is True

    # Taint eviction on AUTH_EXPIRED must close the old session and increment counter.
    prev_evictions = pool.stats().tainted_evictions
    async with pool.acquire("mock", LOCAL_POLICY) as lease:
        lease.mark_tainted(ErrorCode.AUTH_EXPIRED)
    assert factory.created[1].closed is True
    assert pool.stats().tainted_evictions == prev_evictions + 1

    # Pinned lease_id enforces exclusive ownership and url_policy matching.
    pinned_res = await pool.checkout_pinned("mock", LOCAL_POLICY)
    assert pinned_res.error_code == ErrorCode.OK and pinned_res.lease is not None
    lid = pinned_res.lease.lease_id

    # Concurrent resume while still in use must be rejected.
    contended = await pool.checkout_pinned("mock", LOCAL_POLICY, lease_id=lid)
    assert contended.error_code == ErrorCode.RATE_LIMITED

    await pool.checkin_pinned(lid)
    wrong_policy = UrlPolicy(allowed_hosts=("example.com",))
    mismatch = await pool.checkout_pinned("mock", wrong_policy, lease_id=lid)
    assert mismatch.error_code == ErrorCode.SCOPE_VIOLATION

    resumed = await pool.checkout_pinned("mock", LOCAL_POLICY, lease_id=lid)
    assert resumed.error_code == ErrorCode.OK and resumed.lease is not None
    assert resumed.lease.use_count == 2

    with pytest.raises(TimeoutError):
        async with pool.acquire("mock", LOCAL_POLICY, timeout_s=0.05):
            pass

    assert await pool.release_pinned(lid) is True
    assert await pool.release_pinned("missing") is False
    assert pool.stats().active_leases == 0
    await pool.close_all()
    assert pool.stats().idle_sessions == 0


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_session_lease_pool_playwright_parallel_routing_ssrf_and_teardown() -> None:
    app = create_mock_app()

    @app.get("/redir-evil")
    async def redir_evil() -> RedirectResponse:
        return RedirectResponse(url="https://evil.example.org/steal", status_code=302)

    with running_mock_server(app) as base_url:
        pool = SessionLeasePool(LeasePoolConfig(max_size=2, acquire_timeout_s=10.0))
        try:

            async def _visit(ticker: str) -> str:
                async with pool.acquire("mock-screener", LOCAL_POLICY) as lease:
                    nav = await lease.route_to(f"{base_url}/company/{ticker}/")
                    assert nav.error_code == ErrorCode.OK and nav.data is not None
                    same = await lease.route_to(nav.data)
                    assert same.error_code == ErrorCode.OK
                    title = await lease.session.page.title()
                    assert ticker in title
                    return title

            titles = await asyncio.gather(_visit("TCS"), _visit("INFY"), _visit("HDFCBANK"))
            assert len(titles) == 3
            assert pool.stats().active_leases == 0
            assert pool.stats().idle_sessions <= 2

            # Pooled sessions MUST enforce SSRF/redirect route guards.
            async with pool.acquire("mock-screener", LOCAL_POLICY) as lease:
                blocked = await lease.route_to(f"{base_url}/redir-evil")
                assert blocked.error_code == ErrorCode.SCOPE_VIOLATION
        finally:
            await pool.close_all()


def test_filter_allowlisted_cookies_strict_domain_matching() -> None:
    from tool_engine.driver.pool import filter_allowlisted_cookies

    policy = UrlPolicy(allowed_hosts=("trendlyne.com",), allow_subdomains=True)
    raw = [
        {"name": "session", "value": "x", "domain": ".trendlyne.com"},
        {"name": "csrf", "value": "y", "domain": "trendlyne.com"},
        {"name": "sub", "value": "z", "domain": "data.trendlyne.com"},
        {"name": "evil1", "value": "e", "domain": "trendlyne.com.evil.com"},
        {"name": "evil2", "value": "e", "domain": "nottrendlyne.com"},
        {"name": "other", "value": "o", "domain": "google.com"},
    ]
    scoped = filter_allowlisted_cookies(raw, policy)  # type: ignore[arg-type]
    assert [c["name"] for c in scoped] == ["session", "csrf", "sub"]
    cfg = CdpAttachConfig(
        cdp_endpoint="http://127.0.0.1:9222",
        profile_marker="dedicated",
        url_policy=policy,
    )
    assert cfg.copy_allowlisted_cookies is False
