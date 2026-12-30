"""Unit tests for locked Slice 1 Pydantic v2 contracts."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import BaseModel, ValidationError

from tool_engine import (
    ActionClass,
    CanaryCase,
    CanonicalStateNode,
    CapabilityManifest,
    CapturedRequestResponse,
    ControlSummary,
    DiscoveryMap,
    ErrorCode,
    ExportedSkillSpec,
    LocatorSpec,
    Provenance,
    RawTraceEvent,
    SkillArtifact,
    SkillResult,
    StateTransitionEdge,
)

NOW_UTC = datetime(2026, 12, 30, 8, 0, tzinfo=UTC)
VALID_SHA256 = "a" * 64


class _SampleRatios(BaseModel):
    ticker: str
    pe_ratio: float


def test_error_code_and_action_class_taxonomy() -> None:
    expected_codes = {
        "OK",
        "AUTH_EXPIRED",
        "RATE_LIMITED",
        "UI_DRIFT_DETECTED",
        "SCOPE_VIOLATION",
        "TIMEOUT",
        "INVALID_SCHEMA",
        "CANARY_FAILED",
        "TRANSIENT_NETWORK_ERROR",
    }
    assert {code.value for code in ErrorCode} == expected_codes
    assert {cls.value for cls in ActionClass} == {
        "READ",
        "REVERSIBLE_UI",
        "PERSISTENT_SIDE_EFFECT",
    }


def test_provenance_strict_validation_and_immutability() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        Provenance(
            source_url="http://127.0.0.1:8000/company/TCS/",
            fetched_at=datetime(2026, 12, 30, 8, 0),
            tier_used=0,
            schema_version="1.0.0",
        )

    with pytest.raises(ValidationError, match="blank"):
        Provenance(
            source_url="   ",
            fetched_at=NOW_UTC,
            tier_used=0,
            schema_version="1.0.0",
        )

    with pytest.raises(ValidationError):
        Provenance(
            source_url="http://127.0.0.1:8000/company/TCS/",
            fetched_at=NOW_UTC,
            tier_used=False,  # type: ignore[arg-type]
            schema_version="1.0.0",
        )

    prov = Provenance(
        source_url="http://127.0.0.1:8000/company/TCS/",
        fetched_at=NOW_UTC,
        tier_used=0,
        schema_version="1.0.0",
        mode="consolidated",
    )
    with pytest.raises(ValidationError, match="extra_forbidden"):
        Provenance.model_validate({**prov.model_dump(), "unexpected": True})
    with pytest.raises(ValidationError):
        prov.cache_hit = True  # type: ignore[misc]


def test_raw_trace_event_round_trip_and_strict_types() -> None:
    locator = LocatorSpec(strategy="role", value="button", name="Quarterly Results", exact=True)
    net = CapturedRequestResponse(
        method="GET",
        url_template="/api/company/{ticker}/ratios",
        status_code=200,
        header_names=("Accept", "X-CSRF-Token"),
        content_type="application/json",
    )
    event = RawTraceEvent(
        trace_id="trace-001",
        step_index=0,
        timestamp=NOW_UTC,
        action_class=ActionClass.READ,
        canonical_route="/company/{ticker}/",
        structural_hash="h_company_v1",
        locator_candidates=(locator,),
        network_events=(net,),
        dom_changed=True,
        route_changed=False,
    )
    restored = RawTraceEvent.model_validate_json(event.model_dump_json())
    assert restored == event

    with pytest.raises(ValidationError):
        CapturedRequestResponse(
            method="get",  # type: ignore[arg-type]
            url_template="/api/company/{ticker}/ratios",
            status_code=200,
        )

    with pytest.raises(ValidationError):
        RawTraceEvent(
            trace_id="trace-002",
            step_index="0",  # type: ignore[arg-type]
            timestamp=NOW_UTC,
            action_class=ActionClass.READ,
            canonical_route="/company/{ticker}/",
            structural_hash="h_company_v1",
            dom_changed=True,
            route_changed=False,
        )


def test_discovery_map_validates_graph_and_control_invariants() -> None:
    home_ctrl = ControlSummary(
        control_id="search_btn",
        label="Search",
        role="button",
        action_class=ActionClass.REVERSIBLE_UI,
        locator=LocatorSpec(strategy="role", value="button", name="Search"),
    )
    with pytest.raises(ValidationError, match="duplicate control_id"):
        CanonicalStateNode(
            structural_hash="h_home",
            route_pattern="/",
            controls=(home_ctrl, home_ctrl),
        )

    state_home = CanonicalStateNode(
        structural_hash="h_home",
        route_pattern="/",
        controls=(home_ctrl,),
        visit_count=2,
    )
    state_company = CanonicalStateNode(
        structural_hash="h_company",
        route_pattern="/company/{ticker}/",
    )

    valid_map = DiscoveryMap(
        app_id="mock-screener",
        domain_allowlist=("127.0.0.1",),
        map_version="1.0.0",
        states={"h_home": state_home, "h_company": state_company},
        edges=(
            StateTransitionEdge(
                from_state="h_home",
                to_state="h_company",
                action="search_ticker",
                observed_count=3,
                surprise_rate=0.0,
            ),
            StateTransitionEdge(
                from_state="h_home",
                to_state="external_billing",
                action="click_upgrade",
                observed_count=1,
                surprise_rate=0.0,
                blocked=True,
            ),
        ),
        stop_reason="SATURATED",
    )
    assert len(valid_map.edges) == 2

    with pytest.raises(ValidationError, match="SATURATED when states is empty"):
        DiscoveryMap(
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            map_version="1.0.0",
            states={},
            stop_reason="SATURATED",
        )

    with pytest.raises(ValidationError, match="missing from states"):
        DiscoveryMap(
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            map_version="1.0.0",
            states={"h_home": state_home},
            edges=(
                StateTransitionEdge(
                    from_state="h_home",
                    to_state="h_missing",
                    action="navigate",
                    observed_count=1,
                    surprise_rate=0.0,
                ),
            ),
            stop_reason="SATURATED",
        )

    with pytest.raises(ValidationError, match="does not match"):
        DiscoveryMap(
            app_id="mock-screener",
            domain_allowlist=("127.0.0.1",),
            map_version="1.0.0",
            states={"wrong_key": state_home},
            stop_reason="SATURATED",
        )


def test_skill_artifact_enforces_distinct_canaries_and_circuit_state() -> None:
    canary_a = CanaryCase(
        case_id="tcs",
        inputs={"ticker": "TCS"},
        expected_checks=("pe_ratio > 0",),
    )
    canary_a_dup_input = CanaryCase(
        case_id="tcs_copy",
        inputs={"ticker": "TCS"},
        expected_checks=("pe_ratio > 0",),
    )
    canary_b = CanaryCase(
        case_id="infy",
        inputs={"ticker": "INFY"},
        expected_checks=("pe_ratio > 0",),
    )

    with pytest.raises(ValidationError, match="AST validation"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            canary_cases=(canary_a, canary_b),
            status="VERIFIED",
            code_sha256=VALID_SHA256,
            ast_verified=False,
        )

    with pytest.raises(ValidationError, match="at least 2 distinct canary_cases"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            canary_cases=(canary_a,),
            status="VERIFIED",
            code_sha256=VALID_SHA256,
            ast_verified=True,
        )

    with pytest.raises(ValidationError, match="unique canary case_id"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            canary_cases=(canary_a, canary_a),
            status="VERIFIED",
            code_sha256=VALID_SHA256,
            ast_verified=True,
        )

    with pytest.raises(ValidationError, match="distinct canary input payloads"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            canary_cases=(canary_a, canary_a_dup_input),
            status="VERIFIED",
            code_sha256=VALID_SHA256,
            ast_verified=True,
        )

    with pytest.raises(ValidationError, match="circuit_state='CLOSED'"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            canary_cases=(canary_a, canary_b),
            status="VERIFIED",
            circuit_state="OPEN",
            code_sha256=VALID_SHA256,
            ast_verified=True,
        )

    with pytest.raises(ValidationError, match="circuit_state='QUARANTINED'"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            status="QUARANTINED",
            circuit_state="CLOSED",
            code_sha256=VALID_SHA256,
            ast_verified=True,
        )

    with pytest.raises(ValidationError, match=r"OPEN.*HEALING"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="api",
            input_model="TickerInput",
            output_model="RatiosOutput",
            status="DEGRADED",
            circuit_state="CLOSED",
            code_sha256=VALID_SHA256,
            ast_verified=True,
        )

    with pytest.raises(ValidationError, match="incompatible with tier 0"):
        SkillArtifact(
            skill_id="get_ratios",
            version="1.0.0",
            tier=0,
            extraction_mode="vlm",
            input_model="TickerInput",
            output_model="RatiosOutput",
            canary_cases=(canary_a, canary_b),
            status="DRAFT",
            code_sha256=VALID_SHA256,
            ast_verified=False,
        )

    verified = SkillArtifact(
        skill_id="get_ratios",
        version="1.0.0",
        tier=0,
        extraction_mode="api",
        input_model="TickerInput",
        output_model="RatiosOutput",
        canary_cases=(canary_a, canary_b),
        status="VERIFIED",
        code_sha256=VALID_SHA256,
        ast_verified=True,
    )
    assert verified.circuit_state == "CLOSED"
    assert verified.extraction_mode == "api"


def test_capability_manifest_checks_identifiers_annotations_and_uniqueness() -> None:
    with pytest.raises(ValidationError, match="pattern"):
        ExportedSkillSpec(
            name="../bad name",
            description="Unsafe identifier",
            input_json_schema={"type": "object"},
            output_json_schema={"type": "object"},
            read_only=True,
            destructive=False,
            tier=1,
            extraction_mode="ui_script",
            p95_latency_ms=500,
        )

    with pytest.raises(ValidationError, match="both read_only and destructive"):
        ExportedSkillSpec(
            name="bad_skill",
            description="Invalid annotations",
            input_json_schema={"type": "object"},
            output_json_schema={"type": "object"},
            read_only=True,
            destructive=True,
            tier=1,
            extraction_mode="ui_script",
            p95_latency_ms=500,
        )

    spec = ExportedSkillSpec(
        name="get_ratios",
        description="Read valuation ratios for a ticker",
        input_json_schema={"type": "object"},
        output_json_schema={"type": "object"},
        read_only=True,
        destructive=False,
        tier=0,
        extraction_mode="api",
        p95_latency_ms=120,
    )
    manifest = CapabilityManifest(
        organism_id="mock-screener",
        manifest_version="1.0.0",
        skills=(spec,),
    )
    assert len(manifest.skills) == 1

    with pytest.raises(ValidationError, match="duplicate skill name"):
        CapabilityManifest(
            organism_id="mock-screener",
            manifest_version="1.0.0",
            skills=(spec, spec),
        )


def test_skill_result_envelope_invariants() -> None:
    prov = Provenance(
        source_url="http://127.0.0.1:8000/api/company/TCS/ratios",
        fetched_at=NOW_UTC,
        tier_used=0,
        schema_version="1.0.0",
    )
    ok_result = SkillResult[_SampleRatios](
        error_code=ErrorCode.OK,
        data=_SampleRatios(ticker="TCS", pe_ratio=28.4),
        provenance=prov,
        skill_id="get_ratios",
        tier_used=0,
    )
    assert ok_result.data is not None
    assert ok_result.data.ticker == "TCS"

    with pytest.raises(ValidationError, match=r"does not match provenance\.tier_used"):
        SkillResult[_SampleRatios](
            error_code=ErrorCode.OK,
            data=_SampleRatios(ticker="TCS", pe_ratio=28.4),
            provenance=prov,
            skill_id="get_ratios",
            tier_used=2,
        )

    err_result = SkillResult[_SampleRatios](
        error_code=ErrorCode.RATE_LIMITED,
        message="Upstream returned HTTP 429",
        retry_after_seconds=30.0,
        skill_id="get_ratios",
    )
    assert err_result.data is None

    with pytest.raises(ValidationError):
        SkillResult[_SampleRatios](
            error_code=ErrorCode.RATE_LIMITED,
            message="Invalid retry",
            retry_after_seconds=float("inf"),
        )

    with pytest.raises(ValidationError, match="must not carry payload data"):
        SkillResult[_SampleRatios](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            data=_SampleRatios(ticker="TCS", pe_ratio=28.4),
            message="Selector missing",
        )

    with pytest.raises(ValidationError, match="requires a descriptive message"):
        SkillResult[_SampleRatios](error_code=ErrorCode.AUTH_EXPIRED)

    with pytest.raises(ValidationError, match="requires a descriptive message"):
        SkillResult[_SampleRatios](error_code=ErrorCode.AUTH_EXPIRED, message="   ")
