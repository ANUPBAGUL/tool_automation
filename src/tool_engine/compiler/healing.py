"""Self-healing circuit breaker, PII-scrubbed snapshot retention, and canary-gated patching.

Hard boundary: Zero Playwright, LangGraph, FastAPI, MCP, or LLM imports.
Enforces plan.md Decision #9 and state-machine-resilience rules:
- Explicit states: ``CLOSED``, ``OPEN``, ``HEALING``, ``QUARANTINED``.
- Single-flight per-skill locking prevents duplicate concurrent heal calls.
- Strict healing budget (``max_heal_attempts``) and immediate ``OPEN`` on
  ``AUTH_EXPIRED`` / ``RATE_LIMITED`` (never burn heal tokens on auth/429 walls).
- Protects ``domain_allowlist``, ``read_only``, ``parameters``, ``invariants``,
  ``canary_cases``, and extractor output schema against proposer tampering.
- Every patch runs ``run_canary_gate`` off the event loop and promotes atomically
  only on full canary pass.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import stat
import tempfile
import time
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tool_engine.compiler.ast_guard import validate_skill_source
from tool_engine.compiler.canary import (
    CanaryReport,
    CanaryWitnessProvider,
    PrimaryRunner,
    apply_canary_verdict,
    run_canary_gate,
)
from tool_engine.compiler.emitter import emit_skill_source
from tool_engine.compiler.ir import SkillIR
from tool_engine.compiler.registry import (
    load_active_skill,
    promote_skill,
    publish_skill,
    record_canary_verdict,
)
from tool_engine.compiler.sandbox import run_skill_in_sandbox
from tool_engine.contracts import CircuitBreakerState, ErrorCode, SkillArtifact, SkillResult
from tool_engine.security import REDACTED_MARKER, redact_mapping, redact_url

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\(\d{3}\)[ \t\-]*|\+?\d[\d \t\-()]{7,})\d(?![A-Za-z0-9])"
)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_AUTH_SCHEME_RE = re.compile(r"((?:Bearer|Basic)[ \t]+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_HEADER_SECRET_RE = re.compile(
    r"((?:Cookie|Set-Cookie|X-CSRF-Token|X-API-Key|Authorization)[ \t]*:[ \t]*)[^\r\n]+",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"((?:api[-_]?key|access[-_]?token|password|passwd|secret|session[-_]?id|csrf)"
    r"""[\"' \t]*[:=][\"' \t]*)[^\"'&\r\n,;}{]+""",
    re.IGNORECASE,
)
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_DRIFT_ERROR_CODES = frozenset(
    {ErrorCode.UI_DRIFT_DETECTED, ErrorCode.INVALID_SCHEMA, ErrorCode.CANARY_FAILED}
)
_HARD_OPEN_CODES = frozenset({ErrorCode.AUTH_EXPIRED, ErrorCode.RATE_LIMITED})
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


class _HealModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class CircuitBreakerPolicy(_HealModel):
    """Budgets and retention limits controlling autonomous skill healing."""

    failure_threshold: int = Field(default=2, ge=1, le=20)
    cooldown_seconds: float = Field(default=30.0, gt=0.0, le=3600.0, allow_inf_nan=False)
    max_heal_attempts: int = Field(default=2, ge=0, le=10)
    max_snapshot_bytes: int = Field(default=512_000, ge=256, le=2_000_000)
    max_snapshots_per_skill: int = Field(default=10, ge=1, le=100)


class CircuitBreakerStatus(_HealModel):
    """Observable health snapshot for a single compiled skill."""

    skill_id: str
    state: CircuitBreakerState
    consecutive_failures: int = Field(ge=0)
    heal_attempts_used: int = Field(ge=0)
    last_error_code: ErrorCode | None = None
    opened_at_monotonic: float | None = None


class SnapshotRecord(_HealModel):
    """PII-scrubbed snapshot stored for offline extractor/parser drift patching."""

    snapshot_id: str
    skill_id: str
    drift_kind: Literal["extractor", "interaction"]
    redacted_payload: str
    created_at: datetime

    @field_validator("snapshot_id", "skill_id")
    @classmethod
    def _check_safe_id(cls, value: str) -> str:
        if not _SAFE_ID_RE.fullmatch(value) or value.upper() in _WINDOWS_RESERVED:
            raise ValueError(f"Unsafe identifier: '{value}'")
        return value

    @field_validator("created_at")
    @classmethod
    def _check_tz(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must be timezone-aware")
        return value


class HealResult(_HealModel):
    """Structured result of a single-flight self-healing attempt."""

    skill_id: str
    outcome: Literal["PROMOTED", "QUARANTINED", "SKIPPED_BUDGET", "SKIPPED_OPEN", "ERROR"]
    circuit_state: CircuitBreakerState
    new_sha256: str | None = None
    previous_sha256: str | None = None
    message: str
    canary_report: CanaryReport | None = None


class PatchProposer(Protocol):
    """Offline (extractor) or staged-replay (interaction) patch proposal hook."""

    def propose_patch(
        self,
        current_ir: SkillIR,
        snapshot: SnapshotRecord | None,
        error_code: ErrorCode,
    ) -> SkillResult[SkillIR]: ...


def _redact_urls_in_json(obj: object) -> object:
    if isinstance(obj, str) and obj.lower().startswith(("http://", "https://")):
        return redact_url(obj)
    if isinstance(obj, dict):
        return {str(k): _redact_urls_in_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_urls_in_json(v) for v in obj]
    return obj


def scrub_snapshot_text(raw_text: str, *, max_bytes: int = 512_000) -> str:
    """Scrub secrets and common PII before persisting snapshots or passing to Tier 2."""
    if isinstance(max_bytes, bool) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive int")

    # Pre-cap raw text before json.loads to bound memory/CPU on oversized inputs.
    encoded_raw = raw_text.encode("utf-8")
    text = (
        encoded_raw[:max_bytes].decode("utf-8", errors="ignore")
        if len(encoded_raw) > max_bytes
        else raw_text
    )

    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if parsed is not None:
        redacted_obj = redact_mapping({"_": _redact_urls_in_json(parsed)})["_"]
        text = json.dumps(redacted_obj, ensure_ascii=True)

    text = _AUTH_SCHEME_RE.sub(rf"\1{REDACTED_MARKER}", text)
    text = _HEADER_SECRET_RE.sub(rf"\1{REDACTED_MARKER}", text)
    text = _KV_SECRET_RE.sub(rf"\1{REDACTED_MARKER}", text)
    text = _JWT_RE.sub(REDACTED_MARKER, text)
    text = _EMAIL_RE.sub(REDACTED_MARKER, text)
    text = _PAN_RE.sub(REDACTED_MARKER, text)
    text = _PHONE_RE.sub(REDACTED_MARKER, text)

    encoded = text.encode("utf-8")
    if len(encoded) > max_bytes:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    return text


def save_snapshot(
    snapshot_root: Path,
    record: SnapshotRecord,
    *,
    policy: CircuitBreakerPolicy,
) -> Path:
    """Persist a scrubbed snapshot atomically and enforce per-skill retention limit."""
    scrubbed = scrub_snapshot_text(record.redacted_payload, max_bytes=policy.max_snapshot_bytes)
    clean_record = record.model_copy(update={"redacted_payload": scrubbed})

    root_resolved = snapshot_root.resolve()
    raw_skill_dir = snapshot_root / clean_record.skill_id
    if raw_skill_dir.is_symlink():
        raise ValueError(f"Refusing symlinked snapshot directory: '{raw_skill_dir}'")
    skill_dir = raw_skill_dir.resolve()
    if skill_dir.parent != root_resolved:
        raise ValueError("Snapshot directory escapes snapshot_root")
    skill_dir.mkdir(parents=True, exist_ok=True)

    raw_target = skill_dir / f"{clean_record.snapshot_id}.json"
    if raw_target.is_symlink():
        raise ValueError(f"Refusing symlinked snapshot target: '{raw_target}'")
    target = raw_target.resolve()
    if target.parent != skill_dir:
        raise ValueError("Snapshot file escapes skill directory")

    payload = clean_record.model_dump_json(indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=skill_dir, prefix=".snap_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(3):
            try:
                os.replace(tmp_path, target)
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.05)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    prune_snapshots(skill_dir, max_keep=policy.max_snapshots_per_skill)
    return target


def prune_snapshots(skill_dir: Path, *, max_keep: int) -> int:
    """Delete oldest snapshot JSON files beyond ``max_keep``; return count deleted."""
    if isinstance(max_keep, bool) or max_keep < 0:
        raise ValueError("max_keep must be a non-negative int")
    if skill_dir.is_symlink() or not skill_dir.is_dir():
        return 0

    candidates: list[tuple[int, str, Path]] = []
    for p in skill_dir.glob("*.json"):
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        candidates.append((st.st_mtime_ns, p.name, p))

    candidates.sort(key=lambda item: (item[0], item[1]))
    overflow = len(candidates) - max_keep
    if overflow <= 0:
        return 0
    removed = 0
    for _, _, old_file in candidates[:overflow]:
        try:
            old_file.unlink(missing_ok=True)
            removed += 1
        except OSError:
            continue
    return removed


def _validate_patch_preserves_contracts(current_ir: SkillIR, candidate_ir: SkillIR) -> str | None:
    if (
        candidate_ir.skill_id != current_ir.skill_id
        or candidate_ir.app_id != current_ir.app_id
        or candidate_ir.tier != current_ir.tier
        or candidate_ir.extraction_mode != current_ir.extraction_mode
    ):
        return "Candidate patch altered protected skill identity/tier metadata"

    curr_hosts = {h.strip().lower().removesuffix(".") for h in current_ir.domain_allowlist}
    cand_hosts = {h.strip().lower().removesuffix(".") for h in candidate_ir.domain_allowlist}
    if cand_hosts != curr_hosts:
        return "Candidate patch altered domain_allowlist"

    if current_ir.read_only and not candidate_ir.read_only:
        return "Candidate patch attempted to weaken read_only safety flag"

    if candidate_ir.parameters != current_ir.parameters:
        return "Candidate patch altered public parameter contract"

    if candidate_ir.invariants != current_ir.invariants:
        return "Candidate patch weakened or altered invariants"

    if candidate_ir.canary_cases != current_ir.canary_cases:
        return "Candidate patch altered canary_cases"

    curr_schema = [(e.field_name, e.field_type, e.required) for e in current_ir.extractors]
    cand_schema = [(e.field_name, e.field_type, e.required) for e in candidate_ir.extractors]
    if cand_schema != curr_schema:
        return "Candidate patch altered output extractor schema"
    return None


class SkillCircuitBreaker:
    """Single-flight per-skill state machine governing Tier 0/1 health and healing."""

    def __init__(self, skill_id: str, policy: CircuitBreakerPolicy | None = None) -> None:
        if not _SAFE_ID_RE.fullmatch(skill_id) or skill_id.upper() in _WINDOWS_RESERVED:
            raise ValueError(f"Unsafe skill_id: '{skill_id}'")
        self.skill_id = skill_id
        self.policy = policy if policy is not None else CircuitBreakerPolicy()
        self._state: CircuitBreakerState = "CLOSED"
        self._consecutive_failures = 0
        self._heal_attempts_used = 0
        self._last_error_code: ErrorCode | None = None
        self._opened_at: float | None = None
        self._pending_hard_open: ErrorCode | None = None
        self._lock = asyncio.Lock()

    def status(self) -> CircuitBreakerStatus:
        return CircuitBreakerStatus(
            skill_id=self.skill_id,
            state=self._state,
            consecutive_failures=self._consecutive_failures,
            heal_attempts_used=self._heal_attempts_used,
            last_error_code=self._last_error_code,
            opened_at_monotonic=self._opened_at,
        )

    def can_execute(self, *, now_monotonic: float | None = None) -> bool:
        """Return True when Tier 0/1 execution is allowed."""
        if self._state == "CLOSED":
            return True
        if self._state == "OPEN" and self._opened_at is not None:
            now = time.monotonic() if now_monotonic is None else now_monotonic
            if math.isfinite(now) and (now - self._opened_at) >= self.policy.cooldown_seconds:
                return True
        return False

    def record_outcome(self, error_code: ErrorCode, *, now_monotonic: float | None = None) -> None:
        """Update circuit breaker state from a skill execution error code."""
        if self._state == "QUARANTINED":
            # Never clear QUARANTINED without explicit operator review.
            return

        now = time.monotonic() if now_monotonic is None else now_monotonic
        if not math.isfinite(now):
            now = time.monotonic()

        if self._state == "HEALING":
            if error_code in _HARD_OPEN_CODES:
                self._pending_hard_open = error_code
            return

        if error_code == ErrorCode.OK:
            if self._state in {"CLOSED", "OPEN"}:
                self._state = "CLOSED"
                self._consecutive_failures = 0
                self._last_error_code = ErrorCode.OK
                self._opened_at = None
            return

        self._last_error_code = error_code
        if error_code in _HARD_OPEN_CODES:
            self._state = "OPEN"
            self._opened_at = now
            return

        if error_code in _DRIFT_ERROR_CODES:
            self._consecutive_failures += 1
            if (
                self._state == "CLOSED"
                and self._consecutive_failures >= self.policy.failure_threshold
            ):
                self._state = "OPEN"
                self._opened_at = now

    def reset_after_operator_review(self) -> None:
        """Explicit operator reset from ``QUARANTINED`` or ``OPEN`` back to ``CLOSED``."""
        self._state = "CLOSED"
        self._consecutive_failures = 0
        self._heal_attempts_used = 0
        self._last_error_code = None
        self._opened_at = None
        self._pending_hard_open = None

    async def attempt_heal(
        self,
        *,
        registry_root: Path,
        app_id: str,
        current_ir: SkillIR,
        proposer: PatchProposer,
        snapshot: SnapshotRecord | None = None,
        static_kwargs: Mapping[str, object] | None = None,
        primary_runner: PrimaryRunner = run_skill_in_sandbox,
        witness_provider: CanaryWitnessProvider | None = None,
        witness_fields: tuple[str, ...] | None = None,
        float_tolerance: float = 0.01,
        timeout_s: float = 15.0,
    ) -> HealResult:
        """Run a single-flight, budget-bounded, canary-gated self-healing attempt."""
        async with self._lock:
            if current_ir.skill_id != self.skill_id or current_ir.app_id != app_id:
                return HealResult(
                    skill_id=self.skill_id,
                    outcome="ERROR",
                    circuit_state=self._state,
                    message="current_ir does not match circuit breaker skill_id/app_id",
                )
            if self._state == "CLOSED":
                return HealResult(
                    skill_id=self.skill_id,
                    outcome="SKIPPED_OPEN",
                    circuit_state=self._state,
                    message="Circuit is CLOSED; refusing unnecessary heal attempt",
                )
            if self._state == "QUARANTINED":
                return HealResult(
                    skill_id=self.skill_id,
                    outcome="SKIPPED_OPEN",
                    circuit_state=self._state,
                    message="Skill is QUARANTINED; operator review required before retrying heal",
                )
            if self._last_error_code in _HARD_OPEN_CODES:
                return HealResult(
                    skill_id=self.skill_id,
                    outcome="SKIPPED_OPEN",
                    circuit_state=self._state,
                    message=(
                        f"Refusing to spend heal tokens on {self._last_error_code}; "
                        "resolve auth/rate-limit first"
                    ),
                )
            if self._heal_attempts_used >= self.policy.max_heal_attempts:
                return HealResult(
                    skill_id=self.skill_id,
                    outcome="SKIPPED_BUDGET",
                    circuit_state=self._state,
                    message=f"Heal budget exhausted ({self.policy.max_heal_attempts} attempts)",
                )

            previous = await asyncio.to_thread(
                load_active_skill, registry_root, app_id=app_id, skill_id=self.skill_id
            )
            previous_sha = previous[0].code_sha256 if previous is not None else None
            self._state = "HEALING"
            self._pending_hard_open = None
            self._heal_attempts_used += 1
            trigger_code = self._last_error_code or ErrorCode.UI_DRIFT_DETECTED

            try:
                try:
                    patch_res = await asyncio.to_thread(
                        proposer.propose_patch, current_ir, snapshot, trigger_code
                    )
                except Exception as exc:  # noqa: BLE001 - proposer failure must trip safely to OPEN
                    self._state = "OPEN"
                    self._opened_at = time.monotonic()
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="ERROR",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=f"Patch proposer raised {type(exc).__name__}: {exc}",
                    )

                if patch_res.error_code != ErrorCode.OK or patch_res.data is None:
                    self._state = "OPEN"
                    self._opened_at = time.monotonic()
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="ERROR",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=patch_res.message or "Patch proposer did not return a SkillIR",
                    )

                candidate_ir = patch_res.data
                tamper_err = _validate_patch_preserves_contracts(current_ir, candidate_ir)
                if tamper_err is not None:
                    self._state = "QUARANTINED"
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="QUARANTINED",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=tamper_err,
                    )

                emitted = emit_skill_source(candidate_ir)
                if emitted.error_code != ErrorCode.OK or emitted.data is None:
                    self._state = "QUARANTINED"
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="QUARANTINED",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=emitted.message
                        or "Candidate patch failed code emission / AST lint",
                    )

                ast_report = validate_skill_source(
                    emitted.data, tier=candidate_ir.tier, expected_func=candidate_ir.skill_id
                )
                if not ast_report.ok:
                    self._state = "QUARANTINED"
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="QUARANTINED",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=f"AST lint failed: {'; '.join(ast_report.violations)}",
                    )

                if previous_sha is not None and ast_report.code_sha256 == previous_sha:
                    self._state = "OPEN"
                    self._opened_at = time.monotonic()
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="ERROR",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message="Candidate patch is identical to currently active skill",
                    )

                draft_artifact = SkillArtifact(
                    skill_id=candidate_ir.skill_id,
                    version=candidate_ir.version,
                    tier=candidate_ir.tier,
                    extraction_mode=candidate_ir.extraction_mode,
                    input_model=previous[0].input_model if previous is not None else "SkillInput",
                    output_model=(
                        previous[0].output_model if previous is not None else "SkillOutput"
                    ),
                    canary_cases=candidate_ir.canary_cases,
                    status="DRAFT",
                    code_sha256=ast_report.code_sha256,
                    ast_verified=True,
                )
                ver_dir = await asyncio.to_thread(
                    publish_skill,
                    registry_root,
                    app_id=app_id,
                    artifact=draft_artifact,
                    source=emitted.data,
                )

                # Offload synchronous canary gate so the asyncio event loop never blocks.
                report = await asyncio.to_thread(
                    run_canary_gate,
                    ver_dir / "skill.py",
                    draft_artifact,
                    candidate_ir,
                    static_kwargs=static_kwargs,
                    primary_runner=primary_runner,
                    witness_provider=witness_provider,
                    witness_fields=witness_fields,
                    float_tolerance=float_tolerance,
                    timeout_s=timeout_s,
                )
                verdict_artifact = apply_canary_verdict(draft_artifact, report)
                record_res = await asyncio.to_thread(
                    record_canary_verdict,
                    registry_root,
                    app_id=app_id,
                    artifact=verdict_artifact,
                )
                if record_res.error_code != ErrorCode.OK:
                    self._state = "QUARANTINED"
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="ERROR",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=record_res.message or "Failed to persist canary verdict",
                        canary_report=report,
                    )

                if not report.passed:
                    self._state = "QUARANTINED"
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="QUARANTINED",
                        circuit_state=self._state,
                        new_sha256=ast_report.code_sha256,
                        previous_sha256=previous_sha,
                        message="Candidate patch failed canary gate; previous active skill kept",
                        canary_report=report,
                    )

                prom = await asyncio.to_thread(
                    promote_skill,
                    registry_root,
                    app_id=app_id,
                    skill_id=candidate_ir.skill_id,
                    code_sha256=ast_report.code_sha256,
                )
                if prom.error_code != ErrorCode.OK:
                    self._state = "QUARANTINED"
                    return HealResult(
                        skill_id=self.skill_id,
                        outcome="ERROR",
                        circuit_state=self._state,
                        previous_sha256=previous_sha,
                        message=prom.message or "Promotion failed after passing canary",
                        canary_report=report,
                    )

                if self._pending_hard_open is not None:
                    self._state = "OPEN"
                    self._last_error_code = self._pending_hard_open
                    self._opened_at = time.monotonic()
                    self._pending_hard_open = None
                else:
                    self._state = "CLOSED"
                    self._consecutive_failures = 0
                    self._last_error_code = ErrorCode.OK
                    self._opened_at = None

                return HealResult(
                    skill_id=self.skill_id,
                    outcome="PROMOTED",
                    circuit_state=self._state,
                    new_sha256=ast_report.code_sha256,
                    previous_sha256=previous_sha,
                    message="Candidate patch passed canary gate and was promoted atomically",
                    canary_report=report,
                )
            except BaseException:
                if self._state == "HEALING":
                    self._state = "OPEN"
                    self._opened_at = time.monotonic()
                raise
