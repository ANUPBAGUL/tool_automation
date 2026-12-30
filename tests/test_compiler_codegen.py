"""Unit and integration tests for Slice 7 AST guard, emitter, sandbox, and registry."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.mock_app import COMPANIES, running_mock_server
from tool_engine.compiler import (
    FieldExtractor,
    HttpStepIR,
    SkillIR,
    UiStepIR,
    diff_bundles,
    emit_skill_source,
    load_active_skill,
    promote_skill,
    publish_skill,
    rollback_skill,
    run_skill_in_sandbox,
    validate_skill_source,
)
from tool_engine.compiler.ir import ParamSpec
from tool_engine.contracts import (
    ActionClass,
    CanaryCase,
    CapturedRequestResponse,
    ErrorCode,
    LocatorSpec,
    RawTraceEvent,
    SkillArtifact,
)
from tool_engine.discovery.models import DemoBundle, DemoConfirmation, ParameterLabel

NOW_UTC = datetime(2026, 12, 30, 9, 30, tzinfo=UTC)


def _make_bundle(ticker: str) -> DemoBundle:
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
    event = RawTraceEvent(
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
        events=(event,),
        confirmation=DemoConfirmation(
            skill_name="get_company_ratios",
            parameters=(ParameterLabel(name="ticker", sample_value=ticker, description="Ticker"),),
            target_description="Fetch company valuation ratios",
        ),
        created_at=NOW_UTC,
    )


def test_ast_guard_blocks_reexports_aliases_top_level_exec_and_bad_sigs() -> None:
    bad_samples = [
        ("import os\nasync def s(x: str) -> str:\n    return x\n", "import"),
        ("import typing\nasync def s(x: str) -> str:\n    return x\n", "Bare import"),
        (
            "from tool_engine.security import socket\nasync def s(x: str) -> str:\n    return x\n",
            "socket",
        ),
        ("from typing import sys\nasync def s(x: str) -> str:\n    return x\n", "Disallowed"),
        ("from math import *\nasync def s(x: str) -> str:\n    return x\n", "*"),
        ("from langgraph import graph\nasync def s(x: str) -> str:\n    return x\n", "langgraph"),
        ("async def s(x: str) -> str:\n    f = eval\n    return str(f('1'))\n", "eval"),
        ("async def s(x: str) -> str:\n    o = open\n    return str(o)\n", "open"),
        (
            "async def s(x: str) -> str:\n    _ = x.__class__.__subclasses__()\n    return x\n",
            "dunder",
        ),
        ("async def s(x: str) -> str:\n    await x.wait_for_timeout(1)\n    return x\n", "wait"),
        (
            "async def s(x: str) -> str:\n    try:\n        return x\n"
            "    except:\n        return x\n",
            "Bare except",
        ),
        (
            "async def s(x: str) -> str:\n    try:\n        return x\n"
            "    except Exception:\n        pass\n        pass\n    return x\n",
            "Silent",
        ),
        (
            "async def s(x: str) -> str:\n    try:\n        return x\n"
            "    except BaseException:\n        return x\n",
            "BaseException",
        ),
        ("def outer() -> None:\n    async def s(x: str) -> str:\n        return x\n", "top-level"),
        ("x = AsyncClient()\nasync def s(a: str) -> str:\n    return a\n", "top-level"),
        ("print('boom')\nasync def s(a: str) -> str:\n    return a\n", "top-level"),
        ("async def s(x) -> str:\n    return str(x)\n", "missing annotation"),
        ("async def s(x: str):\n    return x\n", "return annotation"),
        ("async def s(*args) -> str:\n    return str(args)\n", "missing annotation"),
        ("async def s(x: str) -> str:\n    return (\n", "SyntaxError"),
    ]
    for code, expected_hint in bad_samples:
        report = validate_skill_source(code, tier=0, expected_func="s")
        assert not report.ok, f"Expected AST rejection for: {code!r}"
        assert any(expected_hint.lower() in v.lower() for v in report.violations), (
            f"Expected '{expected_hint}' in {report.violations}"
        )


def test_emitter_blocks_injection_and_runs_tier0_in_isolated_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canaries = (
        CanaryCase(case_id="tcs", inputs={"ticker": "TCS"}, expected_checks=("ok",)),
        CanaryCase(case_id="infy", inputs={"ticker": "INFY"}, expected_checks=("ok",)),
    )
    ext = FieldExtractor(
        field_name="pe_ratio", field_type="float", source="json_key", selector_or_key="pe_ratio"
    )
    bad_version = SkillIR(
        skill_id="get_ratios",
        version='1.0""" + evil',
        app_id="mock-screener",
        domain_allowlist=("127.0.0.1",),
        tier=0,
        extraction_mode="api",
        parameters=(ParamSpec(name="ticker", description="Ticker"),),
        http_step=HttpStepIR(url_template="/api/company/{ticker}/ratios"),
        extractors=(ext,),
        canary_cases=canaries,
    )
    assert emit_skill_source(bad_version).error_code == ErrorCode.INVALID_SCHEMA

    bad_csrf = bad_version.model_copy(
        update={
            "version": "1.0.0",
            "http_step": HttpStepIR(
                url_template="/api/company/{ticker}/ratios",
                requires_csrf_header="X-CSRF'\nimport os",
            ),
        }
    )
    assert emit_skill_source(bad_csrf).error_code == ErrorCode.INVALID_SCHEMA

    mixed_hosts = bad_version.model_copy(
        update={"version": "1.0.0", "domain_allowlist": ("127.0.0.1", "example.com")}
    )
    assert emit_skill_source(mixed_hosts).error_code == ErrorCode.SCOPE_VIOLATION

    # Emit and run real Tier 0 skill against live mock server.
    ir_res = diff_bundles(
        [_make_bundle("TCS"), _make_bundle("INFY"), _make_bundle("HDFCBANK")],
        skill_id="get_company_ratios",
    )
    assert ir_res.error_code == ErrorCode.OK and ir_res.data is not None
    src_res = emit_skill_source(ir_res.data)
    assert src_res.error_code == ErrorCode.OK and src_res.data is not None
    source = src_res.data
    assert "trust_env=False" in source
    assert "verify=True" in source
    assert validate_skill_source(source, tier=0, expected_func="get_company_ratios").ok

    skill_file = tmp_path / "skill.py"
    skill_file.write_bytes(source.encode("utf-8"))
    skill_sha = hashlib.sha256(source.encode("utf-8")).hexdigest()

    monkeypatch.setenv("HOST_SECRET_TOKEN", "DO_NOT_LEAK")
    with running_mock_server() as base_url:
        tcs = run_skill_in_sandbox(
            skill_file,
            "get_company_ratios",
            {"base_url": base_url, "ticker": "TCS"},
            expected_sha256=skill_sha,
        )
        assert tcs.error_code == ErrorCode.OK and tcs.data is not None
        assert tcs.data["pe_ratio"] == COMPANIES["TCS"].consolidated.pe_ratio
        assert tcs.provenance is not None and tcs.provenance.tier_used == 0

        bank = run_skill_in_sandbox(
            skill_file,
            "get_company_ratios",
            {"base_url": base_url, "ticker": "HDFCBANK"},
            expected_sha256=skill_sha,
        )
        assert bank.error_code == ErrorCode.OK and bank.data is not None
        assert bank.data["debt_to_equity"] is None
        assert bank.data["net_interest_margin_pct"] == (
            COMPANIES["HDFCBANK"].consolidated.net_interest_margin_pct
        )

    # Sandbox rejects NaN timeout, bad hash, and stdout spoofing/host secret leakage.
    assert (
        run_skill_in_sandbox(
            skill_file, "get_company_ratios", {}, timeout_s=float("nan")
        ).error_code
        == ErrorCode.INVALID_SCHEMA
    )
    assert (
        run_skill_in_sandbox(
            skill_file, "get_company_ratios", {}, expected_sha256="0" * 64
        ).error_code
        == ErrorCode.INVALID_SCHEMA
    )

    probe_skill = tmp_path / "probe.py"
    probe_skill.write_bytes(
        b"import os\n"
        b"from tool_engine.contracts import ErrorCode, SkillResult\n"
        b"async def probe() -> SkillResult[dict[str, object]]:\n"
        b'    print(\'{"error_code":"OK","data":{"spoofed":true}}\')\n'
        b"    return SkillResult[dict[str, object]](\n"
        b"        error_code=ErrorCode.OK,\n"
        b"        data={'has_secret': 'HOST_SECRET_TOKEN' in os.environ},\n"
        b"    )\n"
    )
    probe_res = run_skill_in_sandbox(probe_skill, "probe", {})
    assert probe_res.error_code == ErrorCode.OK and probe_res.data is not None
    assert probe_res.data == {"has_secret": False}

    # Tier 1 Playwright emitter passes Tier 1 AST guard and fails Tier 0 AST guard.
    tier1_ir = SkillIR(
        skill_id="open_company_peers",
        app_id="mock-screener",
        domain_allowlist=("127.0.0.1",),
        tier=1,
        extraction_mode="ui_script",
        parameters=(ParamSpec(name="ticker", description="Ticker"),),
        ui_steps=(
            UiStepIR(action_kind="navigate", url_template="/company/{ticker}/"),
            UiStepIR(
                action_kind="click",
                locator=LocatorSpec(strategy="role", value="button", name="Load Peers"),
            ),
        ),
        canary_cases=canaries,
    )
    t1_src = emit_skill_source(tier1_ir)
    assert t1_src.error_code == ErrorCode.OK and t1_src.data is not None
    assert validate_skill_source(t1_src.data, tier=1, expected_func="open_company_peers").ok
    assert not validate_skill_source(t1_src.data, tier=0, expected_func="open_company_peers").ok


def test_immutable_registry_integrity_promote_gate_and_rollback(tmp_path: Path) -> None:
    canaries = (
        CanaryCase(case_id="tcs", inputs={"ticker": "TCS"}, expected_checks=("ok",)),
        CanaryCase(case_id="infy", inputs={"ticker": "INFY"}, expected_checks=("ok",)),
    )
    src_v1 = "async def demo(ticker: str) -> str:\n    return ticker\n"
    sha_v1 = hashlib.sha256(src_v1.encode("utf-8")).hexdigest()
    art_v1 = SkillArtifact(
        skill_id="demo",
        version="1.0.0",
        tier=0,
        extraction_mode="api",
        input_model="In",
        output_model="Out",
        canary_cases=canaries,
        status="VERIFIED",
        code_sha256=sha_v1,
        ast_verified=True,
    )

    draft_src = "async def demo(ticker: str) -> str:\n    return 'draft'\n"
    draft_sha = hashlib.sha256(draft_src.encode("utf-8")).hexdigest()
    draft_art = art_v1.model_copy(
        update={
            "version": "1.0.1",
            "status": "DRAFT",
            "ast_verified": False,
            "code_sha256": draft_sha,
        }
    )

    publish_skill(tmp_path, app_id="mock", artifact=art_v1, source=src_v1)
    publish_skill(tmp_path, app_id="mock", artifact=draft_art, source=draft_src)

    assert (
        promote_skill(tmp_path, app_id="mock", skill_id="demo", code_sha256=draft_sha).error_code
        == ErrorCode.CANARY_FAILED
    )
    assert (
        promote_skill(tmp_path, app_id="mock", skill_id="demo", code_sha256=sha_v1).error_code
        == ErrorCode.OK
    )

    src_v2 = "async def demo(ticker: str) -> str:\n    return ticker.upper()\n"
    sha_v2 = hashlib.sha256(src_v2.encode("utf-8")).hexdigest()
    art_v2 = art_v1.model_copy(update={"version": "2.0.0", "code_sha256": sha_v2})
    publish_skill(tmp_path, app_id="mock", artifact=art_v2, source=src_v2)
    assert (
        promote_skill(tmp_path, app_id="mock", skill_id="demo", code_sha256=sha_v2).error_code
        == ErrorCode.OK
    )

    active_v2 = load_active_skill(tmp_path, app_id="mock", skill_id="demo")
    assert active_v2 is not None and active_v2[0].version == "2.0.0"

    rolled = rollback_skill(tmp_path, app_id="mock", skill_id="demo")
    assert rolled.error_code == ErrorCode.OK
    active_v1 = load_active_skill(tmp_path, app_id="mock", skill_id="demo")
    assert active_v1 is not None and active_v1[0].version == "1.0.0"

    # Tampering with active skill.py must cause load_active_skill to fail closed (None).
    active_v1[1].write_bytes(b"TAMPERED")
    assert load_active_skill(tmp_path, app_id="mock", skill_id="demo") is None

    with pytest.raises(ValueError, match="Unsafe"):
        publish_skill(tmp_path, app_id="../evil", artifact=art_v1, source=src_v1)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        publish_skill(tmp_path, app_id="mock", artifact=art_v1, source="tampered")
