"""Unit and integration tests for Slice 8 canary gate, invariants, and dual-witness checks."""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from tests.mock_app import COMPANIES, running_mock_server
from tool_engine.compiler import (
    CanaryCaseOutcome,
    CanaryReport,
    InvariantSpec,
    apply_canary_verdict,
    compare_witness,
    diff_bundles,
    emit_skill_source,
    evaluate_invariants,
    load_active_skill,
    promote_skill,
    publish_skill,
    record_canary_verdict,
    run_canary_gate,
    validate_skill_source,
)
from tool_engine.contracts import (
    ActionClass,
    CanaryCase,
    CapturedRequestResponse,
    ErrorCode,
    RawTraceEvent,
    SkillArtifact,
    SkillResult,
)
from tool_engine.discovery.models import DemoBundle, DemoConfirmation, ParameterLabel

NOW_UTC = datetime(2026, 12, 30, 10, 0, tzinfo=UTC)


def _bundle(ticker: str) -> DemoBundle:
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
    ev = RawTraceEvent(
        trace_id=f"tr_{ticker.lower()}",
        step_index=0,
        timestamp=NOW_UTC,
        action_class=ActionClass.READ,
        canonical_route="/company/{param_1}/",
        structural_hash="h_company",
        network_events=(
            CapturedRequestResponse(
                method="GET",
                url_template="/api/company/{param_1}/ratios",
                status_code=200,
                header_names=("Accept",),
                content_type="application/json",
                body_sample=json.dumps(payload),
            ),
        ),
        dom_changed=True,
        route_changed=True,
    )
    return DemoBundle(
        bundle_id=f"bundle_{ticker.lower()}",
        app_id="mock-screener",
        domain_allowlist=("127.0.0.1",),
        events=(ev,),
        confirmation=DemoConfirmation(
            skill_name="get_company_ratios",
            parameters=(ParameterLabel(name="ticker", sample_value=ticker, description="Ticker"),),
            target_description="Extract valuation ratios",
        ),
        created_at=NOW_UTC,
    )


class _CsvExportWitness:
    def __init__(self, base_url: str) -> None:
        self._base_url = base_url

    def fetch_witness(self, case: CanaryCase) -> SkillResult[dict[str, object]]:
        ticker = str(case.inputs["ticker"])
        with httpx.Client(trust_env=False, timeout=5.0) as http:
            resp = http.get(f"{self._base_url}/api/company/{ticker}/export.csv")
            resp.raise_for_status()
        parsed: dict[str, object] = {}
        for row in csv.reader(io.StringIO(resp.text)):
            if not row or row[0] == "metric":
                continue
            parsed[row[0]] = float(row[1])
        return SkillResult[dict[str, object]](error_code=ErrorCode.OK, data=parsed)


def _extract_ssr_metric(html_text: str, metric_key: str) -> float:
    match = re.search(
        rf'<tr data-metric="{re.escape(metric_key)}">.*?<td class="num">([0-9.]+)</td>',
        html_text,
        re.DOTALL,
    )
    assert match is not None
    return float(match.group(1))


def test_invariants_witness_and_report_consistency_edge_cases() -> None:
    invariants = (
        InvariantSpec(invariant_id="req", kind="required_keys", fields=("ticker", "pe_ratio")),
        InvariantSpec(invariant_id="pos", kind="positive_float", fields=("pe_ratio", "price")),
        InvariantSpec(invariant_id="ne", kind="non_empty", fields=("ticker",)),
        InvariantSpec(
            invariant_id="pe_check",
            kind="ratio_matches",
            fields=("pe_ratio", "price", "eps"),
            tolerance=0.05,
        ),
    )
    good = {"ticker": "TCS", "price": 4000.0, "eps": 137.93, "pe_ratio": 29.0}
    assert evaluate_invariants(good, invariants) == ()

    # Swapped P/E and ROE, overflow, huge int, bool, NaN, blank str.
    assert any(
        "pe_check" in msg for msg in evaluate_invariants({**good, "pe_ratio": 51.2}, invariants)
    )
    assert evaluate_invariants({**good, "price": 1e308, "eps": 1e-10}, invariants) != ()
    assert evaluate_invariants({**good, "pe_ratio": 10**400}, invariants) != ()
    assert evaluate_invariants({**good, "pe_ratio": True}, invariants) != ()
    assert evaluate_invariants({**good, "pe_ratio": float("nan")}, invariants) != ()
    assert evaluate_invariants({**good, "ticker": "   "}, invariants) != ()

    # compare_witness: empty fields, union on None, non-finite floats, bool mismatch.
    assert compare_witness(good, good, fields=())[0].reason == "empty_comparison_fields"
    disjoint = compare_witness({"a": 1}, {"b": 1})
    assert {m.field_name for m in disjoint} == {"a", "b"}
    assert compare_witness({"x": float("inf")}, {"x": float("inf")})[0].reason == "non_finite_value"

    mismatches = compare_witness(
        {"pe_ratio": 51.2, "flag": True},
        {"pe_ratio": 29.0, "flag": 1},
        fields=("pe_ratio", "flag", "missing_col"),
    )
    reasons = {m.field_name: m.reason for m in mismatches}
    assert "numeric_mismatch" in reasons["pe_ratio"]
    assert reasons["flag"] == "bool_type_mismatch"
    assert reasons["missing_col"] == "missing_field"

    # CanaryReport must reject contradictory verdict/status fields.
    with pytest.raises(ValidationError, match="contradicts"):
        CanaryReport(
            skill_id="s",
            code_sha256="a" * 64,
            passed=False,
            recommended_status="VERIFIED",
            recommended_circuit_state="CLOSED",
            cases=(
                CanaryCaseOutcome(
                    case_id="a", error_code=ErrorCode.CANARY_FAILED, passed=False, message="fail"
                ),
            ),
        )


@pytest.mark.asyncio
async def test_canary_gate_single_registry_50x_zero_token_and_quarantines_column_swap(
    tmp_path: Path,
) -> None:
    ir_res = diff_bundles(
        [_bundle("TCS"), _bundle("INFY"), _bundle("HDFCBANK")],
        skill_id="get_company_ratios",
    )
    assert ir_res.error_code == ErrorCode.OK and ir_res.data is not None
    ir = ir_res.data

    src_res = emit_skill_source(ir)
    assert src_res.error_code == ErrorCode.OK and src_res.data is not None
    source = src_res.data
    ast_rep = validate_skill_source(source, tier=0, expected_func=ir.skill_id)
    assert ast_rep.ok

    draft = SkillArtifact(
        skill_id=ir.skill_id,
        version=ir.version,
        tier=0,
        extraction_mode="api",
        input_model="RatiosInput",
        output_model="GetCompanyRatiosOutput",
        canary_cases=ir.canary_cases,
        status="DRAFT",
        code_sha256=ast_rep.code_sha256,
        ast_verified=True,
    )
    ver_dir = publish_skill(tmp_path, app_id=ir.app_id, artifact=draft, source=source)
    skill_path = ver_dir / "skill.py"

    # Fail closed when invariants are empty and no witness is supplied.
    empty_ir = ir.model_copy(update={"invariants": ()})
    assert run_canary_gate(skill_path, draft, empty_ir).passed is False

    # Fail closed when witness raises an exception.
    class _ExplodingWitness:
        def fetch_witness(self, case: CanaryCase) -> SkillResult[dict[str, object]]:
            raise RuntimeError("witness outage")

    with running_mock_server() as base_url:
        witness = _CsvExportWitness(base_url)

        exploded = run_canary_gate(
            skill_path,
            draft,
            ir,
            static_kwargs={"base_url": base_url},
            witness_provider=_ExplodingWitness(),
        )
        assert exploded.passed is False
        assert exploded.recommended_status == "QUARANTINED"

        # 1) Clean v1 passes canary + CSV dual-witness -> single-root DRAFT -> VERIFIED -> promote!
        report = run_canary_gate(
            skill_path,
            draft,
            ir,
            static_kwargs={"base_url": base_url},
            witness_provider=witness,
            witness_fields=("price", "eps", "pe_ratio", "roe_pct"),
        )
        assert report.passed is True
        assert report.llm_tokens_used == 0
        assert report.recommended_status == "VERIFIED"

        verified = apply_canary_verdict(draft, report)
        assert record_canary_verdict(tmp_path, app_id=ir.app_id, artifact=verified).error_code == (
            ErrorCode.OK
        )
        promoted = promote_skill(
            tmp_path,
            app_id=ir.app_id,
            skill_id=verified.skill_id,
            code_sha256=verified.code_sha256,
        )
        assert promoted.error_code == ErrorCode.OK

        # 2) Execute the active promoted skill 50x consecutively with 0 LLM tokens!
        loaded = load_active_skill(tmp_path, app_id=ir.app_id, skill_id=verified.skill_id)
        assert loaded is not None
        _, active_path = loaded
        spec = importlib.util.spec_from_file_location("active_ratios_skill", active_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = mod.get_company_ratios

        tickers = ("TCS", "INFY", "HDFCBANK")
        for i in range(50):
            ticker = tickers[i % len(tickers)]
            res = await fn(base_url=base_url, ticker=ticker)
            assert res.error_code == ErrorCode.OK
            assert res.data is not None
            assert res.data.pe_ratio == COMPANIES[ticker].consolidated.pe_ratio
            assert evaluate_invariants(res.data.model_dump(), ir.invariants) == ()

        # 3) Simulate silent column_swap drift on SSR HTML -> MUST fail canary & quarantine!
        def _swapped_runner(
            path: Path,
            func_name: str,
            kwargs: Mapping[str, object],
            *,
            timeout_s: float = 15.0,
            expected_sha256: str | None = None,
        ) -> SkillResult[dict[str, object]]:
            ticker = str(kwargs["ticker"])
            with httpx.Client(trust_env=False, timeout=5.0) as http:
                html_text = http.get(f"{base_url}/company/{ticker}/?drift=column_swap").text
                api_json = http.get(f"{base_url}/api/company/{ticker}/ratios").json()
            api_json["pe_ratio"] = _extract_ssr_metric(html_text, "pe_ratio")
            api_json["roe_pct"] = _extract_ssr_metric(html_text, "roe")
            return SkillResult[dict[str, object]](error_code=ErrorCode.OK, data=api_json)

        swap_report = run_canary_gate(
            skill_path,
            draft,
            ir,
            static_kwargs={"base_url": base_url},
            primary_runner=_swapped_runner,
            witness_provider=witness,
            witness_fields=("price", "eps", "pe_ratio", "roe_pct"),
        )
        assert swap_report.passed is False
        assert swap_report.recommended_status == "QUARANTINED"
        assert swap_report.recommended_circuit_state == "QUARANTINED"
        assert all(c.error_code == ErrorCode.CANARY_FAILED for c in swap_report.cases)
        assert all(c.invariant_failures and c.witness_mismatches for c in swap_report.cases)

        quarantined = apply_canary_verdict(draft, swap_report)
        q_root = tmp_path / "_quarantined_reg"
        publish_skill(q_root, app_id=ir.app_id, artifact=draft, source=source)
        assert record_canary_verdict(q_root, app_id=ir.app_id, artifact=quarantined).error_code == (
            ErrorCode.OK
        )
        assert (
            promote_skill(
                q_root,
                app_id=ir.app_id,
                skill_id=quarantined.skill_id,
                code_sha256=quarantined.code_sha256,
            ).error_code
            == ErrorCode.CANARY_FAILED
        )
