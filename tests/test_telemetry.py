"""Tests for Slice 13 telemetry, correlation IDs, cost ledger, and audit export."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastmcp import Client
from pydantic import ValidationError

from tool_engine.connectors import (
    ConnectorRuntime,
    LeaseCheckoutResult,
    LeaseHandle,
    SkillSdkClient,
    build_fastapi_app,
    build_mcp_server,
)
from tool_engine.contracts import (
    ActionClass,
    CapabilityManifest,
    ErrorCode,
    ExportedSkillSpec,
    Provenance,
    SkillResult,
)
from tool_engine.telemetry import (
    SkillExecutionRecord,
    TelemetryLedger,
    correlation_scope,
    current_correlation,
    validate_correlation_id,
)


def _manifest() -> CapabilityManifest:
    return CapabilityManifest(
        organism_id="screener_mock",
        manifest_version="1.0.0",
        skills=(
            ExportedSkillSpec(
                name="get_quote",
                description="Fetch quote.",
                input_json_schema={
                    "type": "object",
                    "properties": {"ticker": {"type": "string", "minLength": 1}},
                    "required": ["ticker"],
                    "additionalProperties": False,
                },
                output_json_schema={
                    "type": "object",
                    "properties": {"price": {"type": "number"}},
                    "required": ["price"],
                    "additionalProperties": False,
                },
                read_only=True,
                destructive=False,
                tier=0,
                extraction_mode="api",
                p95_latency_ms=80,
            ),
        ),
    )


def test_telemetry_is_pure_leaf_module() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, tool_engine.telemetry; "
                "bad = [m for m in sys.modules if m.startswith(("
                "'playwright', 'langgraph', 'fastmcp', 'fastapi', 'httpx'))]; "
                "assert not bad, f'Leaked imports: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_zero_token_invariant_and_correlation_validation() -> None:
    now = datetime.now(UTC)
    with pytest.raises(ValidationError, match="0 LLM tokens"):
        SkillExecutionRecord(
            event_id="e1",
            timestamp=now,
            correlation_id="corr-1",
            surface="mcp",
            skill_id="get_quote",
            tier_used=0,
            extraction_mode="api",
            error_code=ErrorCode.OK,
            latency_ms=12.0,
            llm_tokens_in=5,
        )

    with pytest.raises(ValidationError, match="0 LLM tokens"):
        SkillExecutionRecord(
            event_id="e2",
            timestamp=now,
            correlation_id="corr-1",
            surface="mcp",
            skill_id="get_quote",
            tier_used=1,
            extraction_mode="ui_script",
            error_code=ErrorCode.OK,
            latency_ms=40.0,
            llm_tokens_out=1,
        )

    # Incompatible extraction_mode for tier rejected
    with pytest.raises(ValidationError, match="incompatible"):
        SkillExecutionRecord(
            event_id="e3",
            timestamp=now,
            correlation_id="corr-1",
            surface="sdk",
            skill_id="get_quote",
            tier_used=0,
            extraction_mode="dom_llm",
            error_code=ErrorCode.OK,
            latency_ms=10.0,
        )

    # Invalid / injected correlation IDs rejected (including trailing CRLF/whitespace)
    for bad in ("", "  ", "valid-id\r\n", " valid-id ", "bad\r\ninject", "../evil", "a" * 129):
        with pytest.raises(ValueError, match="correlation_id"):
            validate_correlation_id(bad)

    # max_records rejects bool
    with pytest.raises(ValueError, match="bool"):
        TelemetryLedger(max_records=True)

    # Empty ledger must NOT vacuously claim zero_token_replay_verified
    empty_snap = TelemetryLedger().snapshot()
    assert empty_snap.zero_token_replay_verified is False


def test_ledger_snapshot_redaction_ring_buffer_and_jsonl_export(tmp_path: Path) -> None:
    ledger = TelemetryLedger(max_records=4)
    with correlation_scope("trace_abc.1", surface="mcp", lease_id="lease-9"):
        ledger.record_execution(
            skill_id="get_quote",
            tier_used=0,
            extraction_mode="api",
            error_code=ErrorCode.OK,
            latency_ms=10.0,
        )
        ledger.record_execution(
            skill_id="get_quote",
            tier_used=0,
            extraction_mode="api",
            error_code=ErrorCode.OK,
            latency_ms=30.0,
        )
        ledger.record_execution(
            skill_id="get_quote",
            tier_used=1,
            extraction_mode="ui_script",
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            latency_ms=100.0,
        )
        ledger.record_execution(
            skill_id="get_quote",
            tier_used=2,
            extraction_mode="dom_llm",
            error_code=ErrorCode.OK,
            latency_ms=900.0,
            llm_tokens_in=150,
            llm_tokens_out=50,
        )
        # 5th execution evicts the oldest (ring buffer bound = 4)
        ledger.record_execution(
            skill_id="get_quote",
            tier_used=0,
            extraction_mode="api",
            error_code=ErrorCode.OK,
            latency_ms=20.0,
        )

        drift = ledger.record_drift_event(
            skill_id="get_quote",
            from_state="CLOSED",
            to_state="HEALING",
            reason_code=ErrorCode.UI_DRIFT_DETECTED,
            llm_tokens_used=320,
            detail=(
                'Authorization: Bearer supersecret999 {"access_token": "jsontok123", '
                '"token": "esc\\"SECRET_TAIL"} https://admin:hunter2@x.com/?sig=sig99'
            ),
        )
        blocked = ledger.record_blocked_action(
            source_state="h_home",
            control_id="delete_btn",
            action_class=ActionClass.PERSISTENT_SIDE_EFFECT,
            reason_code=ErrorCode.SCOPE_VIOLATION,
            detail='password="my_secret_pw" blocked Delete',
        )

    assert "supersecret999" not in drift.detail
    assert "jsontok123" not in drift.detail
    assert "SECRET_TAIL" not in drift.detail
    assert "hunter2" not in drift.detail
    assert "sig99" not in drift.detail
    assert "my_secret_pw" not in blocked.detail
    assert "[REDACTED]" in drift.detail
    assert "[REDACTED]" in blocked.detail

    snap = ledger.snapshot()
    assert snap.total_executions == 4
    assert snap.dropped_execution_count == 1
    assert snap.tier_0_1_replay_tokens == 0
    assert snap.zero_token_replay_verified is True
    assert snap.tier_2_3_tokens == 200
    assert snap.healing_tokens == 320
    assert snap.drift_event_count == 1
    assert snap.blocked_action_count == 1
    assert snap.tier_0_share_pct == pytest.approx(50.0)
    assert snap.tier_summaries[0].p50_latency_ms == pytest.approx(25.0)
    assert snap.error_counts["UI_DRIFT_DETECTED"] == 1

    trace = ledger.trace_by_correlation("trace_abc.1")
    assert len(trace.executions) == 4
    assert len(trace.drift_events) == 1
    assert len(trace.blocked_actions) == 1

    out_path = tmp_path / "ledger.jsonl"
    count = ledger.export_jsonl(out_path)
    assert count == 6
    rows = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()]
    assert {row["kind"] for row in rows} == {"execution", "drift", "blocked"}

    # Filtered snapshot returns blocked_action_count=None instead of misleading 0
    filtered = ledger.snapshot(skill_id="get_quote")
    assert filtered.blocked_action_count is None
    assert filtered.tier_summaries[0].p95_latency_ms >= filtered.tier_summaries[0].p50_latency_ms

    # Windows reserved name rejected by export_jsonl
    with pytest.raises(ValueError, match="reserved"):
        ledger.export_jsonl(tmp_path / "NUL.jsonl")


@pytest.mark.asyncio
async def test_connector_end_to_end_correlation_id_propagation() -> None:
    ledger = TelemetryLedger()
    seen_contexts: list[tuple[str, str, str | None]] = []

    class _StubLeaseManager:
        async def checkout(
            self,
            app_id: str,
            *,
            lease_id: str | None = None,
            timeout_s: float = 10.0,
        ) -> LeaseCheckoutResult:
            del app_id, timeout_s
            return LeaseCheckoutResult(
                error_code=ErrorCode.OK,
                lease=LeaseHandle(lease_id=lease_id or "lease-xyz"),
            )

        async def checkin(self, lease_id: str) -> None:
            del lease_id

        async def release(self, lease_id: str, *, taint: bool = False) -> bool:
            del lease_id, taint
            return True

    async def executor(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        del payload
        ctx = current_correlation()
        assert ctx is not None
        seen_contexts.append((ctx.correlation_id, ctx.surface, ctx.lease_id))
        return SkillResult(
            error_code=ErrorCode.OK,
            data={"price": 420.0},
            provenance=Provenance(
                source_url="http://127.0.0.1/api/quote",
                fetched_at=datetime.now(UTC),
                tier_used=0,
                extraction_mode="api",
                schema_version="1.0.0",
            ),
            skill_id=spec.name,
            tier_used=0,
        )

    runtime = ConnectorRuntime(
        _manifest(),
        executor,
        lease_manager=_StubLeaseManager(),
        ledger=ledger,
    )

    # 1. FastAPI propagates caller X-Correlation-ID -> lease -> skill -> ledger
    app = build_fastapi_app(runtime)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        resp = await client.post(
            "/skills/get_quote",
            json={"ticker": "TCS"},
            headers={"X-Correlation-ID": "req-fastapi-001"},
        )
        assert resp.status_code == 200
        assert resp.headers.get("x-correlation-id") == "req-fastapi-001"

    # 2. SDK call with explicit correlation_id
    sdk = SkillSdkClient(runtime)
    sdk_res = await sdk.invoke("get_quote", {"ticker": "INFY"}, correlation_id="req-sdk-002")
    assert sdk_res.error_code == ErrorCode.OK

    # 3. MCP 2026-07-28 call records surface="mcp"
    server = build_mcp_server(runtime)
    async with Client(server, mode="2026-07-28") as mcp_client:
        mcp_res = await mcp_client.call_tool("get_quote", {"ticker": "HDFCBANK"})
        assert mcp_res.is_error is False

    assert ("req-fastapi-001", "fastapi", "lease-xyz") in seen_contexts
    assert ("req-sdk-002", "sdk", "lease-xyz") in seen_contexts
    assert any(surface == "mcp" and lease == "lease-xyz" for _, surface, lease in seen_contexts)

    snap = ledger.snapshot()
    assert snap.total_executions == 3
    assert snap.tier_0_1_replay_tokens == 0
    assert snap.zero_token_replay_verified is True
    assert snap.tier_0_share_pct == pytest.approx(100.0)
    assert len(ledger.trace_by_correlation("req-fastapi-001").executions) == 1
    assert ledger.trace_by_correlation("req-fastapi-001").executions[0].lease_id == "lease-xyz"
