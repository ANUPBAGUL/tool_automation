"""Canary gate, zero-cost invariant checker, and dual-witness drift verification.

Hard boundary: Zero Playwright, LangGraph, FastAPI, MCP, or LLM imports.
Enforces plan.md Decision #8:
- Always-on zero-cost invariants run on every replay (types, non-nulls, positivity, math ratios).
- Dual-witness cross-checks run during compilation, canary gating, post-heal verification, and
  periodic audits — catching silent wrong-data drift like ``column_swap`` before promotion.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tool_engine.compiler.ir import InvariantSpec, SkillIR
from tool_engine.compiler.sandbox import run_skill_in_sandbox
from tool_engine.contracts import CanaryCase, ErrorCode, SkillArtifact, SkillResult

PrimaryRunner = Callable[
    ...,
    SkillResult[dict[str, object]],
]


class CanaryWitnessProvider(Protocol):
    """Independent source (e.g., SSR HTML table, CSV export, golden fixture) for canary checks."""

    def fetch_witness(self, case: CanaryCase) -> SkillResult[dict[str, object]]: ...


class _CanaryModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class WitnessMismatch(_CanaryModel):
    """Single field discrepancy between primary extraction and independent witness."""

    field_name: str
    primary_value: object
    witness_value: object
    reason: str


class CanaryCaseOutcome(_CanaryModel):
    """Execution and verification verdict for one canary case."""

    case_id: str
    error_code: ErrorCode
    passed: bool
    invariant_failures: tuple[str, ...] = ()
    witness_mismatches: tuple[WitnessMismatch, ...] = ()
    message: str | None = None


class CanaryReport(_CanaryModel):
    """Aggregate verdict gating promotion of a ``SkillArtifact`` into the active registry."""

    skill_id: str
    code_sha256: str
    passed: bool
    recommended_status: Literal["VERIFIED", "QUARANTINED"]
    recommended_circuit_state: Literal["CLOSED", "QUARANTINED"]
    cases: tuple[CanaryCaseOutcome, ...] = Field(min_length=1)
    llm_tokens_used: int = 0

    @model_validator(mode="after")
    def _validate_verdict_consistency(self) -> CanaryReport:
        case_ids = {c.case_id for c in self.cases}
        if len(case_ids) != len(self.cases):
            raise ValueError("CanaryReport cases must have unique case_id values")

        all_ok = (
            len(self.cases) >= 2
            and self.llm_tokens_used == 0
            and all(
                c.passed and c.error_code == ErrorCode.OK and c.case_id != "precheck"
                for c in self.cases
            )
        )
        if self.passed != all_ok:
            raise ValueError(
                f"CanaryReport.passed ({self.passed}) contradicts case outcomes/token purity"
            )
        expected_status: Literal["VERIFIED", "QUARANTINED"] = (
            "VERIFIED" if self.passed else "QUARANTINED"
        )
        expected_circuit: Literal["CLOSED", "QUARANTINED"] = (
            "CLOSED" if self.passed else "QUARANTINED"
        )
        if (
            self.recommended_status != expected_status
            or self.recommended_circuit_state != expected_circuit
        ):
            raise ValueError(
                "CanaryReport recommended_status/circuit_state contradicts passed verdict"
            )
        return self


def _as_finite_float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except OverflowError:
        return None
    return fval if math.isfinite(fval) else None


def evaluate_invariants(
    data: Mapping[str, object],
    invariants: Sequence[InvariantSpec],
) -> tuple[str, ...]:
    """Evaluate zero-cost structural and math invariants against extracted output data."""
    failures: list[str] = []
    for inv in invariants:
        if inv.kind == "required_keys":
            missing = [f for f in inv.fields if f not in data or data[f] is None]
            if missing:
                failures.append(f"{inv.invariant_id}: missing or null required fields {missing}")
        elif inv.kind == "positive_float":
            for field in inv.fields:
                num = _as_finite_float(data.get(field))
                if num is None or num <= 0.0:
                    failures.append(
                        f"{inv.invariant_id}: field '{field}' must be finite > 0 "
                        f"(got {data.get(field)!r})"
                    )
        elif inv.kind == "non_empty":
            for field in inv.fields:
                val = data.get(field)
                if not isinstance(val, str) or not val.strip():
                    failures.append(
                        f"{inv.invariant_id}: field '{field}' must be non-empty str (got {val!r})"
                    )
        elif inv.kind == "ratio_matches":
            res_name, num_name, den_name = inv.fields
            res_val = _as_finite_float(data.get(res_name))
            num_val = _as_finite_float(data.get(num_name))
            den_val = _as_finite_float(data.get(den_name))
            if res_val is None or num_val is None or den_val is None or den_val == 0.0:
                failures.append(
                    f"{inv.invariant_id}: non-numeric or zero denominator for "
                    f"({res_name}, {num_name}, {den_name})"
                )
                continue
            expected = num_val / den_val
            if not math.isfinite(expected):
                failures.append(
                    f"{inv.invariant_id}: ratio '{num_name}/{den_name}' overflowed to non-finite"
                )
                continue
            rel_err = abs(res_val - expected) / max(abs(expected), 1e-6)
            if not math.isfinite(rel_err) or rel_err > inv.tolerance:
                failures.append(
                    f"{inv.invariant_id}: '{res_name}'={res_val:.4f} != "
                    f"'{num_name}/{den_name}'={expected:.4f} "
                    f"(rel_err={rel_err:.4f} > {inv.tolerance})"
                )
        else:
            failures.append(f"{inv.invariant_id}: unsupported invariant kind '{inv.kind}'")
    return tuple(failures)


def compare_witness(
    primary: Mapping[str, object],
    witness: Mapping[str, object],
    *,
    fields: Sequence[str] | None = None,
    float_tolerance: float = 0.01,
) -> tuple[WitnessMismatch, ...]:
    """Cross-check primary output against an independent witness source."""
    if not math.isfinite(float_tolerance) or float_tolerance < 0.0:
        raise ValueError("float_tolerance must be finite and >= 0")

    target_fields = list(fields) if fields is not None else sorted(set(primary) | set(witness))
    if not target_fields:
        return (
            WitnessMismatch(
                field_name="*",
                primary_value=None,
                witness_value=None,
                reason="empty_comparison_fields",
            ),
        )

    mismatches: list[WitnessMismatch] = []
    for name in target_fields:
        if name not in primary or name not in witness:
            mismatches.append(
                WitnessMismatch(
                    field_name=name,
                    primary_value=primary.get(name),
                    witness_value=witness.get(name),
                    reason="missing_field",
                )
            )
            continue
        p_val = primary[name]
        w_val = witness[name]
        if isinstance(p_val, bool) != isinstance(w_val, bool):
            mismatches.append(
                WitnessMismatch(
                    field_name=name,
                    primary_value=p_val,
                    witness_value=w_val,
                    reason="bool_type_mismatch",
                )
            )
            continue
        if (isinstance(p_val, float) and not math.isfinite(p_val)) or (
            isinstance(w_val, float) and not math.isfinite(w_val)
        ):
            mismatches.append(
                WitnessMismatch(
                    field_name=name,
                    primary_value=p_val,
                    witness_value=w_val,
                    reason="non_finite_value",
                )
            )
            continue
        p_num = _as_finite_float(p_val)
        w_num = _as_finite_float(w_val)
        if p_num is not None and w_num is not None:
            denom = max(abs(w_num), 1e-6)
            rel_err = abs(p_num - w_num) / denom
            if not math.isfinite(rel_err) or rel_err > float_tolerance:
                mismatches.append(
                    WitnessMismatch(
                        field_name=name,
                        primary_value=p_val,
                        witness_value=w_val,
                        reason=f"numeric_mismatch (rel_err={rel_err:.4f} > {float_tolerance})",
                    )
                )
            continue
        if p_val != w_val:
            mismatches.append(
                WitnessMismatch(
                    field_name=name,
                    primary_value=p_val,
                    witness_value=w_val,
                    reason="value_mismatch",
                )
            )
    return tuple(mismatches)


def _precheck_failure(artifact: SkillArtifact, message: str) -> CanaryReport:
    return CanaryReport(
        skill_id=artifact.skill_id,
        code_sha256=artifact.code_sha256,
        passed=False,
        recommended_status="QUARANTINED",
        recommended_circuit_state="QUARANTINED",
        cases=(
            CanaryCaseOutcome(
                case_id="precheck",
                error_code=ErrorCode.CANARY_FAILED,
                passed=False,
                message=message,
            ),
        ),
        llm_tokens_used=0,
    )


def run_canary_gate(
    skill_path: Path,
    artifact: SkillArtifact,
    ir: SkillIR,
    *,
    static_kwargs: Mapping[str, object] | None = None,
    primary_runner: PrimaryRunner = run_skill_in_sandbox,
    witness_provider: CanaryWitnessProvider | None = None,
    witness_fields: Sequence[str] | None = None,
    float_tolerance: float = 0.01,
    timeout_s: float = 15.0,
) -> CanaryReport:
    """Execute canary cases and dual-witness checks; fail closed to ``QUARANTINED``."""
    if not artifact.ast_verified:
        return _precheck_failure(artifact, "Artifact must pass AST validation before canary gate")
    if (
        artifact.skill_id != ir.skill_id
        or artifact.tier != ir.tier
        or artifact.extraction_mode != ir.extraction_mode
        or artifact.tier not in {0, 1}
    ):
        return _precheck_failure(artifact, "Artifact metadata does not match compiled SkillIR")
    if not ir.invariants and witness_provider is None:
        return _precheck_failure(
            artifact, "Canary gate requires at least one invariant or an independent witness"
        )
    if len(ir.canary_cases) < 2:
        return _precheck_failure(artifact, "At least 2 distinct canary cases are required")
    ir_ids = {c.case_id for c in ir.canary_cases}
    if len(ir_ids) != len(ir.canary_cases):
        return _precheck_failure(artifact, "SkillIR canary_cases must have unique case_id values")
    distinct_inputs = {
        json.dumps(c.inputs, sort_keys=True, separators=(",", ":"), default=str)
        for c in ir.canary_cases
    }
    if len(distinct_inputs) < 2:
        return _precheck_failure(artifact, "At least 2 distinct canary input payloads required")
    if artifact.canary_cases != ir.canary_cases:
        return _precheck_failure(artifact, "Artifact canary_cases must match SkillIR canary_cases")
    if skill_path.is_symlink() or not skill_path.is_file():
        return _precheck_failure(artifact, f"Skill path is not a regular file: '{skill_path}'")
    actual_sha = hashlib.sha256(skill_path.read_bytes()).hexdigest()
    if actual_sha != artifact.code_sha256:
        return _precheck_failure(artifact, "Skill file SHA-256 does not match artifact.code_sha256")

    base_kwargs = dict(static_kwargs) if static_kwargs is not None else {}
    outcomes: list[CanaryCaseOutcome] = []

    for case in ir.canary_cases:
        call_kwargs: dict[str, object] = {**base_kwargs, **case.inputs}
        try:
            res = primary_runner(
                skill_path,
                artifact.skill_id,
                call_kwargs,
                timeout_s=timeout_s,
                expected_sha256=artifact.code_sha256,
            )
        except Exception as exc:  # noqa: BLE001 - canary runner must fail closed to QUARANTINED
            outcomes.append(
                CanaryCaseOutcome(
                    case_id=case.case_id,
                    error_code=ErrorCode.CANARY_FAILED,
                    passed=False,
                    message=f"Primary runner raised {type(exc).__name__}: {exc}",
                )
            )
            continue

        if res.error_code != ErrorCode.OK or res.data is None:
            outcomes.append(
                CanaryCaseOutcome(
                    case_id=case.case_id,
                    error_code=res.error_code,
                    passed=False,
                    message=res.message or "Primary canary execution failed",
                )
            )
            continue

        inv_failures = evaluate_invariants(res.data, ir.invariants)
        witness_mismatches: tuple[WitnessMismatch, ...] = ()
        witness_error: str | None = None
        if witness_provider is not None:
            try:
                w_res = witness_provider.fetch_witness(case)
            except Exception as exc:  # noqa: BLE001 - witness outage must fail closed
                witness_error = f"Witness raised {type(exc).__name__}: {exc}"
            else:
                if w_res.error_code != ErrorCode.OK or w_res.data is None:
                    witness_error = w_res.message or f"Witness failed: {w_res.error_code}"
                else:
                    witness_mismatches = compare_witness(
                        res.data,
                        w_res.data,
                        fields=witness_fields,
                        float_tolerance=float_tolerance,
                    )

        case_passed = not inv_failures and not witness_mismatches and witness_error is None
        outcomes.append(
            CanaryCaseOutcome(
                case_id=case.case_id,
                error_code=ErrorCode.OK if case_passed else ErrorCode.CANARY_FAILED,
                passed=case_passed,
                invariant_failures=inv_failures,
                witness_mismatches=witness_mismatches,
                message=(
                    witness_error
                    if witness_error is not None
                    else (None if case_passed else "Invariant or dual-witness check failed")
                ),
            )
        )

    all_passed = all(c.passed for c in outcomes)
    return CanaryReport(
        skill_id=artifact.skill_id,
        code_sha256=artifact.code_sha256,
        passed=all_passed,
        recommended_status="VERIFIED" if all_passed else "QUARANTINED",
        recommended_circuit_state="CLOSED" if all_passed else "QUARANTINED",
        cases=tuple(outcomes),
        llm_tokens_used=0,
    )


def apply_canary_verdict(artifact: SkillArtifact, report: CanaryReport) -> SkillArtifact:
    """Return a new ``SkillArtifact`` reflecting the validated canary gate verdict."""
    if report.skill_id != artifact.skill_id or report.code_sha256 != artifact.code_sha256:
        raise ValueError("CanaryReport does not match target SkillArtifact")
    if report.passed:
        expected_ids = {c.case_id for c in artifact.canary_cases}
        reported_ids = {c.case_id for c in report.cases}
        if reported_ids != expected_ids:
            raise ValueError("Passing CanaryReport must cover all artifact.canary_cases")

    status: Literal["VERIFIED", "QUARANTINED"] = "VERIFIED" if report.passed else "QUARANTINED"
    circuit_state: Literal["CLOSED", "QUARANTINED"] = "CLOSED" if report.passed else "QUARANTINED"
    return SkillArtifact(
        skill_id=artifact.skill_id,
        version=artifact.version,
        tier=artifact.tier,
        extraction_mode=artifact.extraction_mode,
        input_model=artifact.input_model,
        output_model=artifact.output_model,
        preconditions=artifact.preconditions,
        postconditions=artifact.postconditions,
        canary_cases=artifact.canary_cases,
        status=status,
        circuit_state=circuit_state,
        code_sha256=artifact.code_sha256,
        ast_verified=artifact.ast_verified,
    )
