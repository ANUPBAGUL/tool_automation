"""Headless Playwright E2E tests against the local Slice 3 mock target app."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.responses import HTMLResponse, RedirectResponse
from playwright.async_api import expect

from tests.mock_app import create_mock_app, running_mock_server
from tests.mock_app.app import CSRF_COOKIE_NAME
from tool_engine.contracts import ActionClass, ErrorCode
from tool_engine.driver import (
    HeadlessPlaywrightSessionProvider,
    capture_trace_event,
    safe_navigate,
)
from tool_engine.security import UrlPolicy

pytestmark = pytest.mark.e2e


@pytest.mark.asyncio
async def test_playwright_canonicalization_cdp_capture_iframe_shadow_modal_and_lazy() -> None:
    with running_mock_server() as base_url:
        policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)
        provider = HeadlessPlaywrightSessionProvider()
        async with provider.acquire(policy, timeout_ms=8000) as session:
            nav_tcs = await safe_navigate(session, f"{base_url}/company/TCS/")
            assert nav_tcs.error_code == ErrorCode.OK

            await expect(session.page.locator("#xhr-ratios")).to_have_attribute(
                "data-loaded", "true"
            )
            trace_tcs = await capture_trace_event(
                session, trace_id="e2e-1", step_index=0, action_class=ActionClass.READ
            )

            # Assert real CSRF cookie value is NEVER leaked while header name IS recorded.
            cookies = await session.context.cookies()
            csrf_val = next(c["value"] for c in cookies if c["name"] == CSRF_COOKIE_NAME)
            assert csrf_val not in trace_tcs.model_dump_json()

            ratios_events = [
                e
                for e in trace_tcs.network_events
                if e.url_template == "/api/company/{param_1}/ratios"
            ]
            assert len(ratios_events) >= 1
            assert ratios_events[0].status_code == 200
            assert "x-csrf-token" in {h.lower() for h in ratios_events[0].header_names}
            assert ratios_events[0].body_sample is not None
            assert "TCS" in ratios_events[0].body_sample

            # Verify iframe content.
            frame_summary = session.page.frame_locator(
                'iframe[title="Summary Frame"]'
            ).get_by_test_id("iframe-summary")
            await expect(frame_summary).to_contain_text("TCS")

            # Verify open Shadow DOM control interaction.
            pin_btn = session.page.get_by_role("button", name="Pin TCS")
            await pin_btn.click()
            await expect(session.page.get_by_role("button", name="Pinned")).to_be_visible()

            # Verify modal dialog open/close.
            await session.page.get_by_role("button", name="Open Methodology").click()
            await expect(session.page.locator("#methodology-modal")).to_be_visible()
            await session.page.get_by_role("button", name="Close").click()
            await expect(session.page.locator("#methodology-modal")).to_be_hidden()

            # Verify lazy-loaded peers XHR fires and is captured.
            await session.page.get_by_role("button", name="Load Peers").click()
            await expect(session.page.locator("#peers-list li")).to_have_count(2)
            trace_peers = await capture_trace_event(
                session,
                trace_id="e2e-1",
                step_index=1,
                action_class=ActionClass.REVERSIBLE_UI,
            )
            assert any(
                e.url_template == "/api/company/{param_1}/peers" for e in trace_peers.network_events
            )

            # Verify INFY shares identical canonical route & structural hash with TCS.
            nav_infy = await safe_navigate(session, f"{base_url}/company/INFY/")
            assert nav_infy.error_code == ErrorCode.OK
            await expect(session.page.locator("#xhr-ratios")).to_have_attribute(
                "data-loaded", "true"
            )
            trace_infy = await capture_trace_event(
                session, trace_id="e2e-1", step_index=2, action_class=ActionClass.READ
            )
            assert trace_infy.canonical_route == trace_tcs.canonical_route == "/company/{param_1}/"
            assert trace_infy.structural_hash == trace_tcs.structural_hash


@pytest.mark.asyncio
async def test_playwright_faults_ssrf_redirect_block_and_cancellation_cleanup() -> None:
    app = create_mock_app()

    @app.get("/redir-evil")
    async def redir_evil() -> RedirectResponse:
        return RedirectResponse(url="https://evil.example.org/steal", status_code=302)

    @app.get("/boom")
    async def boom() -> HTMLResponse:
        return HTMLResponse(content="<h1>Error</h1>", status_code=503)

    with running_mock_server(app) as base_url:
        policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)
        provider = HeadlessPlaywrightSessionProvider()
        async with provider.acquire(policy, timeout_ms=5000) as session:
            blocked = await safe_navigate(session, "https://evil.example.org/tracker")
            assert blocked.error_code == ErrorCode.SCOPE_VIOLATION

            redir_blocked = await safe_navigate(session, f"{base_url}/redir-evil")
            assert redir_blocked.error_code == ErrorCode.SCOPE_VIOLATION
            assert "evil.example.org" not in session.page.url

            expired = await safe_navigate(session, f"{base_url}/company/TCS/?auth=expired")
            assert expired.error_code == ErrorCode.AUTH_EXPIRED

            limited = await safe_navigate(session, f"{base_url}/company/TCS/?rate_limit=true")
            assert limited.error_code == ErrorCode.RATE_LIMITED
            assert limited.retry_after_seconds == 5.0

            server_err = await safe_navigate(session, f"{base_url}/boom")
            assert server_err.error_code == ErrorCode.TRANSIENT_NETWORK_ERROR

            timed_out = await safe_navigate(
                session, f"{base_url}/company/TCS/?slow_ms=1500", timeout_ms=250
            )
            assert timed_out.error_code == ErrorCode.TIMEOUT

        # Cancelling mid-session must unwind cleanly without hanging.
        async def _cancelled_run() -> None:
            async with provider.acquire(policy, timeout_ms=5000) as session:
                await safe_navigate(session, f"{base_url}/company/TCS/")
                await asyncio.sleep(10)

        task = asyncio.create_task(_cancelled_run())
        await asyncio.sleep(0.2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
