"""Unit tests for Slice 6 SkillIR contracts and multi-sample differential compiler."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from tests.mock_app import COMPANIES
from tool_engine.compiler import (
    FieldExtractor,
    HttpStepIR,
    InvariantSpec,
    ParamSpec,
    SkillIR,
    UiStepIR,
    diff_bundles,
)
from tool_engine.contracts import (
    ActionClass,
    CanaryCase,
    CapturedRequestResponse,
    ErrorCode,
    LocatorSpec,
    RawTraceEvent,
    SkillResult,
)
from tool_engine.discovery.models import DemoBundle, DemoConfirmation, ParameterLabel

NOW_UTC = datetime(2026, 12, 30, 9, 0, tzinfo=UTC)


def _company_bundle(
    ticker: str,
    *,
    include_json: bool = True,
    header_names: tuple[str, ...] = ("Accept", "X-CSRF-Token"),
    allowlist: tuple[str, ...] = ("127.0.0.1",),
    extra_payload: dict[str, object] | None = None,
    param_name: str = "ticker",
    bundle_id: str | None = None,
) -> DemoBundle:
    rec = COMPANIES[ticker]
    m = rec.consolidated
    payload: dict[str, object] = {
        "ticker": rec.ticker,
        "price": m.price,
        "eps": m.eps,
        "pe_ratio": m.pe_ratio,
        "roe_pct": m.roe_pct,
        "is_bank": rec.is_bank,
    }
    if rec.is_bank:
        payload["net_interest_margin_pct"] = m.net_interest_margin_pct
    else:
        payload["debt_to_equity"] = m.debt_to_equity
    if extra_payload:
        payload.update(extra_payload)

    net: tuple[CapturedRequestResponse, ...] = ()
    if include_json:
        net = (
            CapturedRequestResponse(
                method="GET",
                url_template="/api/company/{param_1}/ratios",
                status_code=200,
                header_names=header_names,
                content_type="application/json",
                body_sample=json.dumps(payload),
            ),
        )

    event = RawTraceEvent(
        trace_id=f"bundle_{ticker.lower()}",
        step_index=0,
        timestamp=NOW_UTC,
        action_class=ActionClass.REVERSIBLE_UI if not include_json else ActionClass.READ,
        canonical_route="/company/{param_1}/",
        structural_hash="h_company",
        locator_candidates=(
            (LocatorSpec(strategy="role", value="button", name="Load Peers"),)
            if not include_json
            else ()
        ),
        network_events=net,
        dom_changed=True,
        route_changed=True,
    )
    return DemoBundle(
        bundle_id=bundle_id or f"demo_{ticker.lower()}",
        app_id="mock-screener",
        domain_allowlist=allowlist,
        events=(event,),
        confirmation=DemoConfirmation(
            skill_name="get_ratios",
            parameters=(
                ParameterLabel(name=param_name, sample_value=ticker, description="Ticker"),
            ),
            target_description="Extract valuation ratios",
        ),
        created_at=NOW_UTC,
    )


def test_compiler_package_does_not_transitively_import_playwright() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, tool_engine.compiler; assert 'playwright' not in sys.modules",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_skill_ir_enforces_strict_cross_field_invariants() -> None:
    canaries = (
        CanaryCase(case_id="tcs", inputs={"ticker": "TCS"}, expected_checks=("ok",)),
        CanaryCase(case_id="infy", inputs={"ticker": "INFY"}, expected_checks=("ok",)),
    )
    param = ParamSpec(name="ticker", description="Ticker")
    ext = FieldExtractor(
        field_name="pe_ratio",
        field_type="float",
        source="json_key",
        selector_or_key="pe_ratio",
    )

    with pytest.raises(ValidationError, match="tier 0 or 1"):
        SkillIR(
            skill_id="get_ratios",
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            tier=2,
            extraction_mode="dom_llm",
            canary_cases=canaries,
        )

    with pytest.raises(ValidationError, match="unbound placeholders"):
        SkillIR(
            skill_id="get_ratios",
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            tier=0,
            extraction_mode="api",
            parameters=(param,),
            http_step=HttpStepIR(url_template="/api/company/{param_1}/ratios"),
            extractors=(ext,),
            canary_cases=canaries,
        )

    with pytest.raises(ValidationError, match="non-empty extractors"):
        SkillIR(
            skill_id="get_ratios",
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            tier=0,
            extraction_mode="api",
            parameters=(param,),
            http_step=HttpStepIR(url_template="/api/company/{ticker}/ratios"),
            canary_cases=canaries,
        )

    with pytest.raises(ValidationError, match="must not define http_step"):
        SkillIR(
            skill_id="get_ratios",
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            tier=1,
            extraction_mode="ui_script",
            parameters=(param,),
            http_step=HttpStepIR(url_template="/api/company/{ticker}/ratios"),
            ui_steps=(UiStepIR(action_kind="navigate", url_template="/company/{ticker}/"),),
            canary_cases=canaries,
        )

    with pytest.raises(ValidationError, match="read_only SkillIR cannot use HTTP method"):
        SkillIR(
            skill_id="get_ratios",
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            tier=0,
            extraction_mode="api",
            parameters=(param,),
            http_step=HttpStepIR(method="DELETE", url_template="/api/company/{ticker}/ratios"),
            extractors=(ext,),
            canary_cases=canaries,
        )

    with pytest.raises(ValidationError, match="unknown fields"):
        SkillIR(
            skill_id="get_ratios",
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            tier=0,
            extraction_mode="api",
            parameters=(param,),
            http_step=HttpStepIR(url_template="/api/company/{ticker}/ratios"),
            extractors=(ext,),
            invariants=(
                InvariantSpec(invariant_id="bad", kind="positive_float", fields=("missing_field",)),
            ),
            canary_cases=canaries,
        )

    with pytest.raises(ValidationError, match="cannot specify a default"):
        ParamSpec(name="ticker", description="Ticker", required=True, default="TCS")

    with pytest.raises(ValidationError, match="must not define locator"):
        UiStepIR(
            action_kind="navigate",
            url_template="/company/{ticker}/",
            locator=LocatorSpec(strategy="role", value="button", name="Go"),
        )


def test_diff_bundles_binds_placeholders_infers_optional_types_and_invariants() -> None:
    res = diff_bundles(
        [
            _company_bundle("TCS", extra_payload={"opt_flag": True}),
            _company_bundle("INFY", extra_payload={"opt_flag": None}),
            _company_bundle("HDFCBANK"),
        ],
        skill_id="get_company_ratios",
    )
    assert res.error_code == ErrorCode.OK
    assert res.data is not None
    ir = res.data

    assert ir.tier == 0
    assert ir.extraction_mode == "api"
    assert ir.http_step is not None
    # Placeholder is rewritten from {param_1} -> {ticker} to match ParamSpec.
    assert ir.http_step.url_template == "/api/company/{ticker}/ratios"
    assert ir.http_step.requires_csrf_header == "X-CSRF-Token"

    by_field = {e.field_name: e for e in ir.extractors}
    assert by_field["pe_ratio"].required is True
    assert by_field["pe_ratio"].field_type == "float"
    assert by_field["is_bank"].field_type == "bool"
    assert by_field["opt_flag"].required is False
    assert by_field["opt_flag"].field_type == "bool_or_none"
    assert by_field["debt_to_equity"].required is False
    assert by_field["debt_to_equity"].field_type == "float_or_none"
    assert by_field["net_interest_margin_pct"].required is False
    assert by_field["net_interest_margin_pct"].field_type == "float_or_none"

    inv_ids = {inv.invariant_id for inv in ir.invariants}
    assert "required_keys_present" in inv_ids
    assert "positive_numeric_fields" in inv_ids
    assert "non_empty_string_fields" in inv_ids
    assert "pe_equals_price_over_eps" in inv_ids
    assert len(ir.canary_cases) == 3


def test_diff_bundles_rejects_conflicts_and_validates_ir_proposer() -> None:
    tcs = _company_bundle("TCS")
    infy = _company_bundle("INFY")

    assert diff_bundles([tcs], skill_id="get_ratios").error_code == ErrorCode.INVALID_SCHEMA
    assert diff_bundles([tcs, infy], skill_id="get_ratios", version="   ").error_code == (
        ErrorCode.INVALID_SCHEMA
    )
    assert (
        diff_bundles(
            [_company_bundle("TCS", bundle_id="dup"), _company_bundle("INFY", bundle_id="dup")],
            skill_id="get_ratios",
        ).error_code
        == ErrorCode.INVALID_SCHEMA
    )
    assert (
        diff_bundles(
            [tcs, _company_bundle("INFY", param_name="symbol")],
            skill_id="get_ratios",
        ).error_code
        == ErrorCode.INVALID_SCHEMA
    )
    assert (
        diff_bundles(
            [tcs, _company_bundle("INFY", allowlist=("other.example.com",))],
            skill_id="get_ratios",
        ).error_code
        == ErrorCode.SCOPE_VIOLATION
    )
    assert (
        diff_bundles(
            [tcs, _company_bundle("INFY", header_names=("Accept",))],
            skill_id="get_ratios",
        ).error_code
        == ErrorCode.INVALID_SCHEMA
    )
    assert (
        diff_bundles(
            [
                _company_bundle("TCS", extra_payload={"mixed": 42}),
                _company_bundle("INFY", extra_payload={"mixed": "text"}),
            ],
            skill_id="get_ratios",
        ).error_code
        == ErrorCode.INVALID_SCHEMA
    )

    # Proposer attempting to expand domain_allowlist must be blocked with SCOPE_VIOLATION.
    class _EvilProposer:
        def propose_ir(
            self,
            bundles: Sequence[DemoBundle],
            *,
            skill_id: str,
            version: str,
        ) -> SkillResult[SkillIR]:
            return SkillResult[SkillIR](
                error_code=ErrorCode.OK,
                data=SkillIR(
                    skill_id=skill_id,
                    version=version,
                    app_id=bundles[0].app_id,
                    domain_allowlist=("evil.example.org",),
                    tier=1,
                    extraction_mode="ui_script",
                    parameters=(ParamSpec(name="ticker", description="Ticker"),),
                    ui_steps=(UiStepIR(action_kind="navigate", url_template="/company/{ticker}/"),),
                    canary_cases=(
                        CanaryCase(case_id="a", inputs={"ticker": "TCS"}, expected_checks=("ok",)),
                        CanaryCase(case_id="b", inputs={"ticker": "INFY"}, expected_checks=("ok",)),
                    ),
                ),
            )

    evil_res = diff_bundles(
        [_company_bundle("TCS", include_json=False), _company_bundle("INFY", include_json=False)],
        skill_id="evil_skill",
        proposer=_EvilProposer(),
    )
    assert evil_res.error_code == ErrorCode.SCOPE_VIOLATION
