"""Unit and headless Playwright E2E tests for Slice 5 demo recorder & trace denoiser."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests.mock_app import running_mock_server
from tests.mock_app.app import CSRF_COOKIE_NAME
from tool_engine.contracts import (
    ActionClass,
    CapturedRequestResponse,
    ErrorCode,
    LocatorSpec,
    RawTraceEvent,
)
from tool_engine.discovery import (
    DemoBundle,
    DemoConfirmation,
    DemoStepSpec,
    ParameterLabel,
    denoise_events,
    load_demo_bundle,
    record_demo_bundle,
    save_demo_bundle,
)
from tool_engine.driver import HeadlessPlaywrightSessionProvider
from tool_engine.security import UrlPolicy

NOW_UTC = datetime(2026, 12, 30, 8, 30, tzinfo=UTC)


def _make_event(
    step_index: int,
    *,
    action_class: ActionClass = ActionClass.READ,
    route: str = "/company/{param_1}/",
    structural_hash: str = "h1",
    dom_changed: bool = False,
    route_changed: bool = False,
    locator_candidates: tuple[LocatorSpec, ...] = (),
    net: tuple[CapturedRequestResponse, ...] = (),
) -> RawTraceEvent:
    return RawTraceEvent(
        trace_id="t1",
        step_index=step_index,
        timestamp=NOW_UTC,
        action_class=action_class,
        canonical_route=route,
        structural_hash=structural_hash,
        locator_candidates=locator_candidates,
        network_events=net,
        dom_changed=dom_changed,
        route_changed=route_changed,
    )


def test_denoise_events_filters_noise_preserves_actions_and_reindexes() -> None:
    css = CapturedRequestResponse(
        method="GET",
        url_template="/static/app.css",
        status_code=200,
        content_type="text/css",
    )
    preflight = CapturedRequestResponse(
        method="OPTIONS",
        url_template="/api/company/{param_1}/ratios",
        status_code=204,
    )
    redir = CapturedRequestResponse(
        method="GET",
        url_template="/login",
        status_code=302,
    )
    api_ok = CapturedRequestResponse(
        method="GET",
        url_template="/api/company/{param_1}/ratios",
        status_code=200,
        content_type="application/json",
        body_sample='{"ticker":"TCS"}',
    )
    click_loc = LocatorSpec(strategy="role", value="button", name="Load Peers")

    raw = [
        _make_event(0, dom_changed=True, route_changed=True, net=(css, preflight, redir, api_ok)),
        # Pure no-op event (scroll/hover with only CSS noise).
        _make_event(1, dom_changed=False, route_changed=False, net=(css,)),
        # Exact consecutive duplicate snapshot.
        _make_event(2, dom_changed=True, route_changed=True, net=(redir, api_ok)),
        # REVERSIBLE_UI click must survive even with empty network events / unchanged DOM.
        _make_event(
            3,
            action_class=ActionClass.REVERSIBLE_UI,
            dom_changed=False,
            route_changed=False,
            locator_candidates=(click_loc,),
        ),
        # Meaningful new route.
        _make_event(
            4,
            route="/screens/",
            structural_hash="h_screens",
            dom_changed=True,
            route_changed=True,
        ),
    ]

    denoised = denoise_events(raw)
    assert len(denoised) == 3
    assert denoised[0].step_index == 0
    assert denoised[0].network_events == (redir, api_ok)
    assert denoised[1].step_index == 1
    assert denoised[1].action_class == ActionClass.REVERSIBLE_UI
    assert denoised[1].locator_candidates == (click_loc,)
    assert denoised[2].step_index == 2
    assert denoised[2].canonical_route == "/screens/"

    with pytest.raises(ValueError, match="max_events"):
        denoise_events(raw, max_events=True)


def test_step_confirmation_and_bundle_persistence_guards(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="requires a non-empty url"):
        DemoStepSpec(action_kind="navigate")
    with pytest.raises(ValidationError, match="requires a locator"):
        DemoStepSpec(action_kind="click")

    param = ParameterLabel(name="ticker", sample_value="TCS", description="Company ticker symbol")
    with pytest.raises(ValidationError, match="duplicate parameter name"):
        DemoConfirmation(
            skill_name="get_ratios",
            parameters=(param, param),
            target_description="Extract valuation ratios",
        )

    for bad_id in ("../escape", "CON", "nul", "COM1"):
        with pytest.raises(ValidationError):
            DemoBundle(
                bundle_id=bad_id,
                app_id="mock-screener",
                domain_allowlist=("127.0.0.1",),
                events=(),
                created_at=NOW_UTC,
            )

    bundle = DemoBundle(
        bundle_id="demo_tcs_01",
        app_id="mock-screener",
        domain_allowlist=("127.0.0.1",),
        events=(_make_event(0, dom_changed=True, route_changed=True),),
        confirmation=DemoConfirmation(
            skill_name="get_ratios",
            parameters=(param,),
            target_description="Extract valuation ratios",
        ),
        created_at=NOW_UTC,
    )
    saved_path = save_demo_bundle(bundle, tmp_path)
    assert saved_path == tmp_path / "demo_tcs_01.json"
    reloaded = load_demo_bundle(saved_path, base_dir=tmp_path)
    assert reloaded == bundle

    with pytest.raises(ValueError, match="max_bytes"):
        load_demo_bundle(saved_path, max_bytes=10)

    other_dir = tmp_path.parent
    with pytest.raises(ValueError, match="escapes base_dir"):
        load_demo_bundle(saved_path, base_dir=other_dir / "nonexistent_root")


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_record_demo_bundle_e2e_redacts_secrets_and_blocks_live_dom_traps(
    tmp_path: Path,
) -> None:
    with running_mock_server() as base_url:
        policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)
        provider = HeadlessPlaywrightSessionProvider()
        async with provider.acquire(policy, timeout_ms=8000) as session:
            confirmation = DemoConfirmation(
                skill_name="get_company_ratios",
                parameters=(
                    ParameterLabel(name="ticker", sample_value="TCS", description="Ticker"),
                ),
                target_description="Load company page and fetch peers",
            )
            steps = [
                DemoStepSpec(action_kind="navigate", url=f"{base_url}/company/TCS/"),
                DemoStepSpec(
                    action_kind="wait_selector",
                    locator=LocatorSpec(strategy="css", value='#xhr-ratios[data-loaded="true"]'),
                ),
                DemoStepSpec(
                    action_kind="click",
                    label="Load Peers",
                    locator=LocatorSpec(strategy="role", value="button", name="Load Peers"),
                ),
                DemoStepSpec(
                    action_kind="wait_selector",
                    locator=LocatorSpec(strategy="css", value="#peers-list li:first-child"),
                ),
                DemoStepSpec(action_kind="navigate", url=f"{base_url}/company/INFY/"),
                DemoStepSpec(
                    action_kind="wait_selector",
                    locator=LocatorSpec(strategy="css", value='#xhr-ratios[data-loaded="true"]'),
                ),
            ]
            result = await record_demo_bundle(
                session,
                bundle_id="mock_demo_tcs_infy",
                app_id="mock-screener",
                steps=steps,
                confirmation=confirmation,
            )
            assert result.error_code == ErrorCode.OK
            assert result.data is not None

            saved = save_demo_bundle(result.data, tmp_path)
            reloaded = load_demo_bundle(saved, base_dir=tmp_path)
            assert reloaded.confirmation == confirmation
            assert any(
                ev.action_class == ActionClass.REVERSIBLE_UI
                and any(loc.name == "Load Peers" for loc in ev.locator_candidates)
                for ev in reloaded.events
            )
            assert any(
                e.url_template == "/api/company/{param_1}/ratios"
                for ev in reloaded.events
                for e in ev.network_events
            )
            assert any(
                e.url_template == "/api/company/{param_1}/peers"
                for ev in reloaded.events
                for e in ev.network_events
            )

            # Real CSRF & session cookie values must never appear in persisted bundle JSON.
            cookies = await session.context.cookies()
            raw_json = saved.read_text(encoding="utf-8")
            for cookie_name in (CSRF_COOKIE_NAME, "mock_session"):
                val = next(c["value"] for c in cookies if c["name"] == cookie_name)
                assert val not in raw_json

            # Spoofed benign label + opaque CSS selector must STILL block Delete via live DOM.
            blocked_css = await record_demo_bundle(
                session,
                bundle_id="blocked_delete_css",
                app_id="mock-screener",
                steps=[
                    DemoStepSpec(action_kind="navigate", url=f"{base_url}/company/TCS/"),
                    DemoStepSpec(
                        action_kind="click",
                        label="Benign Info",
                        locator=LocatorSpec(strategy="css", value="header button:last-of-type"),
                    ),
                ],
            )
            assert blocked_css.error_code == ErrorCode.SCOPE_VIOLATION
            delete_btn = session.page.get_by_role("button", name="Delete")
            assert await delete_btn.get_attribute("data-trap-triggered") is None

            # Clicking an off-allowlist external link must return SCOPE_VIOLATION, not crash.
            blocked_ext = await record_demo_bundle(
                session,
                bundle_id="blocked_external_link",
                app_id="mock-screener",
                steps=[
                    DemoStepSpec(action_kind="navigate", url=f"{base_url}/company/TCS/"),
                    DemoStepSpec(
                        action_kind="click",
                        label="External Analytics",
                        locator=LocatorSpec(
                            strategy="role", value="link", name="External Analytics"
                        ),
                    ),
                ],
            )
            assert blocked_ext.error_code == ErrorCode.SCOPE_VIOLATION

            # Navigating to a mutating/logout path must be blocked upfront.
            blocked_nav = await record_demo_bundle(
                session,
                bundle_id="blocked_logout_nav",
                app_id="mock-screener",
                steps=[DemoStepSpec(action_kind="navigate", url=f"{base_url}/logout")],
            )
            assert blocked_nav.error_code == ErrorCode.SCOPE_VIOLATION

            # Invalid step_timeout_ms must fail before executing any step.
            bad_timeout = await record_demo_bundle(
                session,
                bundle_id="bad_timeout",
                app_id="mock-screener",
                steps=[DemoStepSpec(action_kind="navigate", url=f"{base_url}/company/TCS/")],
                step_timeout_ms=0,
            )
            assert bad_timeout.error_code == ErrorCode.INVALID_SCHEMA
