"""Unit and integration tests for Slice 9 self-healing circuit breaker & snapshot scrubbing."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.mock_app import running_mock_server
from tool_engine.compiler import (
    CircuitBreakerPolicy,
    ParamSpec,
    SkillCircuitBreaker,
    SkillIR,
    SnapshotRecord,
    UiStepIR,
    emit_skill_source,
    load_active_skill,
    promote_skill,
    publish_skill,
    record_canary_verdict,
    rollback_skill,
    save_snapshot,
    scrub_snapshot_text,
    validate_skill_source,
)
from tool_engine.contracts import (
    CanaryCase,
    ErrorCode,
    LocatorSpec,
    SkillArtifact,
    SkillResult,
)
from tool_engine.driver import HeadlessPlaywrightSessionProvider
from tool_engine.security import REDACTED_MARKER, UrlPolicy

NOW_UTC = datetime(2026, 12, 30, 10, 30, tzinfo=UTC)


def _toggle_ir(*, version: str, button_name: str) -> SkillIR:
    return SkillIR(
        skill_id="switch_company_mode",
        version=version,
        app_id="mock-screener",
        domain_allowlist=("127.0.0.1",),
        tier=1,
        extraction_mode="ui_script",
        parameters=(ParamSpec(name="ticker", description="Ticker"),),
        ui_steps=(
            UiStepIR(action_kind="navigate", url_template="/company/{ticker}/"),
            UiStepIR(
                action_kind="click",
                locator=LocatorSpec(strategy="role", value="button", name=button_name),
            ),
        ),
        canary_cases=(
            CanaryCase(
                case_id="tcs", inputs={"ticker": "TCS"}, expected_checks=("mode_standalone",)
            ),
            CanaryCase(
                case_id="infy", inputs={"ticker": "INFY"}, expected_checks=("mode_standalone",)
            ),
        ),
    )


def _make_active_v1(registry_root: Path, ir: SkillIR) -> str:
    emitted = emit_skill_source(ir)
    assert emitted.error_code == ErrorCode.OK and emitted.data is not None
    report = validate_skill_source(emitted.data, tier=1, expected_func=ir.skill_id)
    assert report.ok
    draft = SkillArtifact(
        skill_id=ir.skill_id,
        version=ir.version,
        tier=1,
        extraction_mode="ui_script",
        input_model="In",
        output_model="Out",
        canary_cases=ir.canary_cases,
        status="DRAFT",
        code_sha256=report.code_sha256,
        ast_verified=True,
    )
    publish_skill(registry_root, app_id=ir.app_id, artifact=draft, source=emitted.data)
    verified = draft.model_copy(update={"status": "VERIFIED", "circuit_state": "CLOSED"})
    assert record_canary_verdict(registry_root, app_id=ir.app_id, artifact=verified).error_code == (
        ErrorCode.OK
    )
    assert (
        promote_skill(
            registry_root,
            app_id=ir.app_id,
            skill_id=ir.skill_id,
            code_sha256=report.code_sha256,
        ).error_code
        == ErrorCode.OK
    )
    return report.code_sha256


def test_scrub_snapshot_and_retention_limit(tmp_path: Path) -> None:
    raw = (
        '{"email":"alice@example.com","api_key":"SECRET123",'
        '"redirect":"https://example.com/cb?access_token=URLTOK",'
        '"note":"Call (415) 555-1234 Authorization: Basic dXNlcjpwYXNz Bearer abcdefghij123456"}'
    )
    scrubbed = scrub_snapshot_text(raw, max_bytes=4096)
    assert "alice@example.com" not in scrubbed
    assert "SECRET123" not in scrubbed
    assert "URLTOK" not in scrubbed
    assert "555-1234" not in scrubbed
    assert "dXNlcjpwYXNz" not in scrubbed
    assert "abcdefghij123456" not in scrubbed
    assert REDACTED_MARKER in scrubbed

    html_raw = '<div>Cookie: session=abc123; password="pw_secret"</div>'
    html_scrubbed = scrub_snapshot_text(html_raw, max_bytes=4096)
    assert "abc123" not in html_scrubbed
    assert "pw_secret" not in html_scrubbed

    policy = CircuitBreakerPolicy(max_snapshots_per_skill=2)
    for i in range(4):
        save_snapshot(
            tmp_path,
            SnapshotRecord(
                snapshot_id=f"snap_{i}",
                skill_id="switch_company_mode",
                drift_kind="extractor",
                redacted_payload=raw,
                created_at=NOW_UTC,
            ),
            policy=policy,
        )
    remaining = sorted(p.name for p in (tmp_path / "switch_company_mode").glob("*.json"))
    assert len(remaining) == 2


@pytest.mark.asyncio
async def test_circuit_breaker_auth_block_budget_and_single_flight(tmp_path: Path) -> None:
    ir = _toggle_ir(version="1.0.0", button_name="View Standalone")
    _make_active_v1(tmp_path, ir)

    cb = SkillCircuitBreaker(
        ir.skill_id,
        CircuitBreakerPolicy(failure_threshold=2, max_heal_attempts=1),
    )

    # AUTH_EXPIRED trips immediately to OPEN and refuses to spend heal tokens.
    cb.record_outcome(ErrorCode.AUTH_EXPIRED)
    assert cb.status().state == "OPEN"
    assert cb.can_execute(now_monotonic=cb.status().opened_at_monotonic) is False

    class _CountingProposer:
        def __init__(self) -> None:
            self.calls = 0

        def propose_patch(
            self,
            current_ir: SkillIR,
            snapshot: SnapshotRecord | None,
            error_code: ErrorCode,
        ) -> SkillResult[SkillIR]:
            self.calls += 1
            return SkillResult[SkillIR](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="no patch available",
            )

    proposer = _CountingProposer()
    auth_heal = await cb.attempt_heal(
        registry_root=tmp_path,
        app_id=ir.app_id,
        current_ir=ir,
        proposer=proposer,
    )
    assert auth_heal.outcome == "SKIPPED_OPEN"
    assert proposer.calls == 0

    # Reset and fire two concurrent heal attempts -> single-flight + max_heal_attempts=1.
    cb.reset_after_operator_review()
    cb.record_outcome(ErrorCode.UI_DRIFT_DETECTED)
    cb.record_outcome(ErrorCode.UI_DRIFT_DETECTED)
    assert cb.status().state == "OPEN"

    res_a, res_b = await asyncio.gather(
        cb.attempt_heal(registry_root=tmp_path, app_id=ir.app_id, current_ir=ir, proposer=proposer),
        cb.attempt_heal(registry_root=tmp_path, app_id=ir.app_id, current_ir=ir, proposer=proposer),
    )
    assert proposer.calls == 1
    assert {res_a.outcome, res_b.outcome} == {"ERROR", "SKIPPED_BUDGET"}


@pytest.mark.e2e
@pytest.mark.asyncio
async def test_renamed_control_heals_promotes_and_bad_patch_quarantines(tmp_path: Path) -> None:
    ir_v1 = _toggle_ir(version="1.0.0", button_name="View Standalone")
    sha_v1 = _make_active_v1(tmp_path, ir_v1)

    with running_mock_server() as base_url:
        policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)

        # Executes emitted Tier 1 skill against real headless Chromium on ?drift=renamed_control.
        def _real_renamed_runner(
            skill_path: Path,
            func_name: str,
            kwargs: Mapping[str, object],
            *,
            timeout_s: float = 15.0,
            expected_sha256: str | None = None,
        ) -> SkillResult[dict[str, object]]:
            # Patch goto URL in memory to serve ?drift=renamed_control without altering skill.py.
            import re

            source = skill_path.read_text(encoding="utf-8")
            match = re.search(r"get_by_role\('button', name='([^']+)'", source)
            btn_name = match.group(1) if match else ""

            async def _inner() -> SkillResult[dict[str, object]]:
                async with HeadlessPlaywrightSessionProvider().acquire(policy) as session:
                    ticker = str(kwargs["ticker"])
                    await session.page.goto(
                        f"{base_url}/company/{ticker}/?drift=renamed_control",
                        wait_until="domcontentloaded",
                    )
                    try:
                        await session.page.get_by_role("button", name=btn_name).click(timeout=1500)
                    except Exception as exc:  # noqa: BLE001
                        return SkillResult[dict[str, object]](
                            error_code=ErrorCode.UI_DRIFT_DETECTED,
                            message=f"Button '{btn_name}' failed: {exc}",
                        )
                    await session.page.wait_for_url("**mode=standalone**", timeout=3000)
                    return SkillResult[dict[str, object]](
                        error_code=ErrorCode.OK,
                        data={"url": session.page.url},
                    )

            return asyncio.run(_inner())

        ir_v2 = _toggle_ir(version="2.0.0", button_name="Switch View")

        class _GoodPatchProposer:
            def propose_patch(
                self,
                current_ir: SkillIR,
                snapshot: SnapshotRecord | None,
                error_code: ErrorCode,
            ) -> SkillResult[SkillIR]:
                return SkillResult[SkillIR](error_code=ErrorCode.OK, data=ir_v2)

        cb = SkillCircuitBreaker(ir_v1.skill_id, CircuitBreakerPolicy(failure_threshold=1))
        cb.record_outcome(ErrorCode.UI_DRIFT_DETECTED)
        assert cb.status().state == "OPEN"

        # Verify v1 genuinely fails on drifted ?drift=renamed_control page!
        v1_active = load_active_skill(tmp_path, app_id=ir_v1.app_id, skill_id=ir_v1.skill_id)
        assert v1_active is not None
        v1_fail = await asyncio.to_thread(
            _real_renamed_runner, v1_active[1], ir_v1.skill_id, {"ticker": "TCS"}
        )
        assert v1_fail.error_code == ErrorCode.UI_DRIFT_DETECTED

        class _StandaloneWitness:
            def fetch_witness(self, case: CanaryCase) -> SkillResult[dict[str, object]]:
                ticker = str(case.inputs["ticker"])
                return SkillResult[dict[str, object]](
                    error_code=ErrorCode.OK,
                    data={
                        "url": f"{base_url}/company/{ticker}/?mode=standalone&drift=renamed_control"
                    },
                )

        heal_ok = await cb.attempt_heal(
            registry_root=tmp_path,
            app_id=ir_v1.app_id,
            current_ir=ir_v1,
            proposer=_GoodPatchProposer(),
            static_kwargs={"base_url": base_url},
            primary_runner=_real_renamed_runner,
            witness_provider=_StandaloneWitness(),
            witness_fields=("url",),
        )
        assert heal_ok.outcome == "PROMOTED"
        assert heal_ok.circuit_state == "CLOSED"
        assert heal_ok.previous_sha256 == sha_v1
        assert heal_ok.new_sha256 is not None and heal_ok.new_sha256 != sha_v1

        # Instant rollback restores v1.
        rolled = rollback_skill(tmp_path, app_id=ir_v1.app_id, skill_id=ir_v1.skill_id)
        assert rolled.error_code == ErrorCode.OK
        active = load_active_skill(tmp_path, app_id=ir_v1.app_id, skill_id=ir_v1.skill_id)
        assert active is not None and active[0].code_sha256 == sha_v1

        # Bad patch MUST quarantine and preserve active v1!
        class _BadPatchProposer:
            def propose_patch(
                self,
                current_ir: SkillIR,
                snapshot: SnapshotRecord | None,
                error_code: ErrorCode,
            ) -> SkillResult[SkillIR]:
                return SkillResult[SkillIR](
                    error_code=ErrorCode.OK,
                    data=_toggle_ir(version="2.0.1", button_name="Wrong Button"),
                )

        cb.record_outcome(ErrorCode.UI_DRIFT_DETECTED)
        heal_bad = await cb.attempt_heal(
            registry_root=tmp_path,
            app_id=ir_v1.app_id,
            current_ir=ir_v1,
            proposer=_BadPatchProposer(),
            static_kwargs={"base_url": base_url},
            primary_runner=_real_renamed_runner,
            witness_provider=_StandaloneWitness(),
            witness_fields=("url",),
        )
        assert heal_bad.outcome == "QUARANTINED"
        assert heal_bad.circuit_state == "QUARANTINED"
        still_v1 = load_active_skill(tmp_path, app_id=ir_v1.app_id, skill_id=ir_v1.skill_id)
        assert still_v1 is not None and still_v1[0].code_sha256 == sha_v1

        # Late AUTH_EXPIRED / OK events MUST NOT clear QUARANTINED without operator review.
        cb.record_outcome(ErrorCode.AUTH_EXPIRED)
        assert cb.status().state == "QUARANTINED"
        cb.record_outcome(ErrorCode.OK)
        assert cb.status().state == "QUARANTINED"

        # Proposer trying to expand domain_allowlist MUST be quarantined.
        cb.reset_after_operator_review()
        cb.record_outcome(ErrorCode.UI_DRIFT_DETECTED)

        class _EvilAllowlistProposer:
            def propose_patch(
                self,
                current_ir: SkillIR,
                snapshot: SnapshotRecord | None,
                error_code: ErrorCode,
            ) -> SkillResult[SkillIR]:
                return SkillResult[SkillIR](
                    error_code=ErrorCode.OK,
                    data=ir_v2.model_copy(update={"domain_allowlist": ("evil.example.org",)}),
                )

        evil_heal = await cb.attempt_heal(
            registry_root=tmp_path,
            app_id=ir_v1.app_id,
            current_ir=ir_v1,
            proposer=_EvilAllowlistProposer(),
            static_kwargs={"base_url": base_url},
            primary_runner=_real_renamed_runner,
            witness_provider=_StandaloneWitness(),
            witness_fields=("url",),
        )
        assert evil_heal.outcome == "QUARANTINED"
        assert evil_heal.circuit_state == "QUARANTINED"
