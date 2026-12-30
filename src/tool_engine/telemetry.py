"""Correlation-tracked telemetry, per-tier cost ledger, and blocked-action audit log.

Pure leaf module (stdlib + ``pydantic`` + ``tool_engine.contracts`` +
``tool_engine.security`` only) so Layers 1-4 can record structured events without
circular imports or violating layer boundaries.

Enforces the ``plan.md`` §5 zero-token replay invariant: Tier 0/1 execution
records reject non-zero LLM token counts at validation time.
"""

from __future__ import annotations

import contextvars
import json
import math
import os
import re
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tool_engine.contracts import (
    TIER_EXTRACTION_MODES,
    ActionClass,
    CircuitBreakerState,
    ErrorCode,
    ExecutionTier,
    ExtractionMode,
    NonEmptyStr,
    Sha256Hex,
)
from tool_engine.security import redact_text

TelemetrySurface = Literal["mcp", "fastapi", "sdk", "explorer", "healing", "internal"]

_SAFE_CORRELATION_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_RESERVED_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_EXPORT_LOCK = threading.Lock()
_MAX_META_LEN = 128

_CORRELATION_VAR: contextvars.ContextVar[CorrelationContext | None] = contextvars.ContextVar(
    "tool_engine_correlation",
    default=None,
)


class _TelemetryModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def _require_tz_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value


def _sanitize_meta(value: str, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if _CTRL_CHARS_RE.search(value):
        raise ValueError(f"{field_name} must not contain control characters")
    stripped = value.strip()
    if not stripped or len(stripped) > _MAX_META_LEN:
        raise ValueError(f"{field_name} must be 1..{_MAX_META_LEN} characters")
    return stripped


def validate_correlation_id(value: str) -> str:
    """Validate an external or internal correlation ID (strict, rejects CRLF/whitespace)."""
    if not isinstance(value, str):
        raise ValueError("correlation_id must be a string")
    if not _SAFE_CORRELATION_ID_RE.fullmatch(value):
        raise ValueError("correlation_id must match ^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$")
    return value


def new_correlation_id() -> str:
    """Generate a fresh opaque correlation ID."""
    return uuid.uuid4().hex


def _check_safe_export_path(path: Path) -> None:
    if ":" in path.name:
        raise ValueError(f"Refusing NTFS alternate data stream path '{path}'")
    stem = path.name.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_STEMS:
        raise ValueError(f"Refusing Windows reserved device name '{path.name}'")
    if path.is_symlink():
        raise ValueError(f"Refusing to write to symlink '{path}'")
    if hasattr(path, "is_junction") and path.is_junction():
        raise ValueError(f"Refusing to write to junction '{path}'")
    if path.exists() and path.is_dir():
        raise ValueError(f"Refusing to overwrite directory '{path}'")
    for ancestor in path.parents:
        if ancestor.is_symlink():
            raise ValueError(f"Refusing to write beneath symlink '{ancestor}'")
        if hasattr(ancestor, "is_junction") and ancestor.is_junction():
            raise ValueError(f"Refusing to write beneath junction '{ancestor}'")


class CorrelationContext(_TelemetryModel):
    """Propagated trace context linking MCP -> Lease -> Skill -> Tier."""

    correlation_id: NonEmptyStr
    surface: TelemetrySurface = "internal"
    lease_id: str | None = None

    @field_validator("correlation_id")
    @classmethod
    def _check_corr_id(cls, value: str) -> str:
        return validate_correlation_id(value)

    @field_validator("lease_id")
    @classmethod
    def _check_lease_id(cls, value: str | None) -> str | None:
        return _sanitize_meta(value, field_name="lease_id") if value is not None else None


def current_correlation() -> CorrelationContext | None:
    """Return the active ``CorrelationContext`` for the current task, if any."""
    return _CORRELATION_VAR.get()


@contextmanager
def correlation_scope(
    correlation_id: str | None = None,
    *,
    surface: TelemetrySurface = "internal",
    lease_id: str | None = None,
) -> Iterator[CorrelationContext]:
    """Bind a correlation ID across nested async/sync calls."""
    resolved = (
        validate_correlation_id(correlation_id)
        if correlation_id is not None
        else new_correlation_id()
    )
    ctx = CorrelationContext(correlation_id=resolved, surface=surface, lease_id=lease_id)
    token = _CORRELATION_VAR.set(ctx)
    try:
        yield ctx
    finally:
        _CORRELATION_VAR.reset(token)


class SkillExecutionRecord(_TelemetryModel):
    """Single skill invocation telemetry entry proving zero-token Tier 0/1 replay."""

    event_id: NonEmptyStr
    timestamp: datetime
    correlation_id: NonEmptyStr
    surface: TelemetrySurface
    lease_id: str | None = None
    skill_id: NonEmptyStr
    tier_used: ExecutionTier
    extraction_mode: ExtractionMode | None = None
    error_code: ErrorCode
    latency_ms: float = Field(ge=0.0, allow_inf_nan=False)
    llm_tokens_in: int = Field(default=0, ge=0)
    llm_tokens_out: int = Field(default=0, ge=0)
    cache_hit: bool = False

    @field_validator("timestamp")
    @classmethod
    def _check_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value)

    @field_validator("correlation_id")
    @classmethod
    def _check_corr_id(cls, value: str) -> str:
        return validate_correlation_id(value)

    @field_validator("lease_id")
    @classmethod
    def _check_lease_id(cls, value: str | None) -> str | None:
        return _sanitize_meta(value, field_name="lease_id") if value is not None else None

    @model_validator(mode="after")
    def _enforce_tier_invariants(self) -> SkillExecutionRecord:
        if self.extraction_mode is not None:
            allowed = TIER_EXTRACTION_MODES[self.tier_used]
            if self.extraction_mode not in allowed:
                raise ValueError(
                    f"extraction_mode '{self.extraction_mode}' is incompatible with "
                    f"tier {self.tier_used}"
                )
        if self.tier_used in {0, 1} and (self.llm_tokens_in != 0 or self.llm_tokens_out != 0):
            raise ValueError(
                f"Tier {self.tier_used} replay must use 0 LLM tokens, got "
                f"in={self.llm_tokens_in}, out={self.llm_tokens_out}"
            )
        return self


class DriftHealingRecord(_TelemetryModel):
    """Audit entry for circuit-breaker transitions, drift detections, and heal attempts."""

    event_id: NonEmptyStr
    timestamp: datetime
    correlation_id: NonEmptyStr
    surface: TelemetrySurface = "healing"
    lease_id: str | None = None
    skill_id: NonEmptyStr
    from_state: CircuitBreakerState
    to_state: CircuitBreakerState
    reason_code: ErrorCode
    old_sha256: Sha256Hex | None = None
    new_sha256: Sha256Hex | None = None
    canary_passed: bool | None = None
    llm_tokens_used: int = Field(default=0, ge=0)
    detail: NonEmptyStr

    @field_validator("timestamp")
    @classmethod
    def _check_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value)

    @field_validator("correlation_id")
    @classmethod
    def _check_corr_id(cls, value: str) -> str:
        return validate_correlation_id(value)

    @field_validator("lease_id")
    @classmethod
    def _check_lease_id(cls, value: str | None) -> str | None:
        return _sanitize_meta(value, field_name="lease_id") if value is not None else None


class BlockedActionRecord(_TelemetryModel):
    """Audit entry for every hard-blocked ``PERSISTENT_SIDE_EFFECT`` or scope escape."""

    event_id: NonEmptyStr
    timestamp: datetime
    correlation_id: NonEmptyStr
    surface: TelemetrySurface
    source_state: NonEmptyStr
    control_id: NonEmptyStr
    action_class: ActionClass
    reason_code: ErrorCode
    detail: NonEmptyStr

    @field_validator("timestamp")
    @classmethod
    def _check_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value)

    @field_validator("correlation_id")
    @classmethod
    def _check_corr_id(cls, value: str) -> str:
        return validate_correlation_id(value)

    @field_validator("source_state")
    @classmethod
    def _check_source_state(cls, value: str) -> str:
        return _sanitize_meta(value, field_name="source_state")

    @field_validator("control_id")
    @classmethod
    def _check_control_id(cls, value: str) -> str:
        return _sanitize_meta(value, field_name="control_id")


class TierCostSummary(_TelemetryModel):
    """Aggregated call count, token cost, and latency percentiles for one tier."""

    tier: ExecutionTier
    call_count: int = Field(ge=0)
    ok_count: int = Field(ge=0)
    error_count: int = Field(ge=0)
    total_tokens_in: int = Field(ge=0)
    total_tokens_out: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    p50_latency_ms: float = Field(ge=0.0, allow_inf_nan=False)
    p95_latency_ms: float = Field(ge=0.0, allow_inf_nan=False)
    avg_latency_ms: float = Field(ge=0.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def _check_consistency(self) -> TierCostSummary:
        if self.call_count != self.ok_count + self.error_count:
            raise ValueError("call_count must equal ok_count + error_count")
        if self.total_tokens != self.total_tokens_in + self.total_tokens_out:
            raise ValueError("total_tokens must equal total_tokens_in + total_tokens_out")
        if self.p50_latency_ms > self.p95_latency_ms:
            raise ValueError("p50_latency_ms must not exceed p95_latency_ms")
        return self


class CostLedgerSnapshot(_TelemetryModel):
    """Point-in-time rollup of token costs, latency, drift, and blocked actions."""

    total_executions: int = Field(ge=0)
    tier_summaries: dict[int, TierCostSummary]
    tier_0_1_replay_tokens: int = Field(ge=0)
    tier_2_3_tokens: int = Field(ge=0)
    healing_tokens: int = Field(ge=0)
    drift_event_count: int = Field(ge=0)
    blocked_action_count: int | None = Field(default=None, ge=0)
    error_counts: dict[str, int]
    zero_token_replay_verified: bool
    tier_0_share_pct: float = Field(ge=0.0, le=100.0, allow_inf_nan=False)
    dropped_execution_count: int = Field(default=0, ge=0)
    dropped_drift_count: int = Field(default=0, ge=0)
    dropped_blocked_count: int = Field(default=0, ge=0)


class CorrelationTrace(_TelemetryModel):
    """All telemetry events sharing a single ``correlation_id``."""

    correlation_id: NonEmptyStr
    executions: tuple[SkillExecutionRecord, ...] = ()
    drift_events: tuple[DriftHealingRecord, ...] = ()
    blocked_actions: tuple[BlockedActionRecord, ...] = ()

    @field_validator("correlation_id")
    @classmethod
    def _check_corr_id(cls, value: str) -> str:
        return validate_correlation_id(value)


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_values[low]
    weight = rank - low
    return sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight


class TelemetryLedger:
    """Thread-safe, bounded in-memory telemetry store with atomic JSONL export."""

    def __init__(self, *, max_records: int = 10_000) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int):
            raise ValueError("max_records must be an integer, not bool")
        if max_records < 1 or max_records > 200_000:
            raise ValueError("max_records must be between 1 and 200_000")
        self.max_records = max_records
        self._lock = threading.Lock()
        self._executions: deque[SkillExecutionRecord] = deque(maxlen=max_records)
        self._drift_events: deque[DriftHealingRecord] = deque(maxlen=max_records)
        self._blocked_actions: deque[BlockedActionRecord] = deque(maxlen=max_records)
        self._dropped_executions = 0
        self._dropped_drift = 0
        self._dropped_blocked = 0

    def _resolve_corr(
        self,
        correlation_id: str | None,
        surface: TelemetrySurface | None,
        lease_id: str | None,
    ) -> tuple[str, TelemetrySurface, str | None]:
        active = current_correlation()
        resolved_id = (
            validate_correlation_id(correlation_id)
            if correlation_id is not None
            else (active.correlation_id if active is not None else new_correlation_id())
        )
        resolved_surface: TelemetrySurface = (
            surface
            if surface is not None
            else (active.surface if active is not None else "internal")
        )
        resolved_lease = (
            lease_id if lease_id is not None else (active.lease_id if active is not None else None)
        )
        return resolved_id, resolved_surface, resolved_lease

    def record_execution(
        self,
        *,
        skill_id: str,
        tier_used: ExecutionTier,
        error_code: ErrorCode,
        latency_ms: float,
        extraction_mode: ExtractionMode | None = None,
        llm_tokens_in: int = 0,
        llm_tokens_out: int = 0,
        cache_hit: bool = False,
        correlation_id: str | None = None,
        surface: TelemetrySurface | None = None,
        lease_id: str | None = None,
    ) -> SkillExecutionRecord:
        """Record a skill invocation (rejects non-zero LLM tokens on Tier 0/1)."""
        corr_id, resolved_surface, resolved_lease = self._resolve_corr(
            correlation_id, surface, lease_id
        )
        record = SkillExecutionRecord(
            event_id=uuid.uuid4().hex,
            timestamp=datetime.now(UTC),
            correlation_id=corr_id,
            surface=resolved_surface,
            lease_id=resolved_lease,
            skill_id=skill_id,
            tier_used=tier_used,
            extraction_mode=extraction_mode,
            error_code=error_code,
            latency_ms=latency_ms,
            llm_tokens_in=llm_tokens_in,
            llm_tokens_out=llm_tokens_out,
            cache_hit=cache_hit,
        )
        with self._lock:
            if len(self._executions) == self.max_records:
                self._dropped_executions += 1
            self._executions.append(record)
        return record

    def record_drift_event(
        self,
        *,
        skill_id: str,
        from_state: CircuitBreakerState,
        to_state: CircuitBreakerState,
        reason_code: ErrorCode,
        detail: str,
        old_sha256: str | None = None,
        new_sha256: str | None = None,
        canary_passed: bool | None = None,
        llm_tokens_used: int = 0,
        correlation_id: str | None = None,
        surface: TelemetrySurface | None = None,
        lease_id: str | None = None,
    ) -> DriftHealingRecord:
        """Record a redacted drift/circuit-breaker/healing transition."""
        corr_id, resolved_surface, resolved_lease = self._resolve_corr(
            correlation_id, surface or "healing", lease_id
        )
        record = DriftHealingRecord(
            event_id=uuid.uuid4().hex,
            timestamp=datetime.now(UTC),
            correlation_id=corr_id,
            surface=resolved_surface,
            lease_id=resolved_lease,
            skill_id=skill_id,
            from_state=from_state,
            to_state=to_state,
            reason_code=reason_code,
            old_sha256=old_sha256,
            new_sha256=new_sha256,
            canary_passed=canary_passed,
            llm_tokens_used=llm_tokens_used,
            detail=redact_text(detail),
        )
        with self._lock:
            if len(self._drift_events) == self.max_records:
                self._dropped_drift += 1
            self._drift_events.append(record)
        return record

    def record_blocked_action(
        self,
        *,
        source_state: str,
        control_id: str,
        action_class: ActionClass,
        reason_code: ErrorCode,
        detail: str,
        correlation_id: str | None = None,
        surface: TelemetrySurface | None = None,
    ) -> BlockedActionRecord:
        """Record a redacted audit entry for a hard-blocked action."""
        corr_id, resolved_surface, _ = self._resolve_corr(correlation_id, surface, None)
        record = BlockedActionRecord(
            event_id=uuid.uuid4().hex,
            timestamp=datetime.now(UTC),
            correlation_id=corr_id,
            surface=resolved_surface,
            source_state=source_state,
            control_id=control_id,
            action_class=action_class,
            reason_code=reason_code,
            detail=redact_text(detail),
        )
        with self._lock:
            if len(self._blocked_actions) == self.max_records:
                self._dropped_blocked += 1
            self._blocked_actions.append(record)
        return record

    def snapshot(self, *, skill_id: str | None = None) -> CostLedgerSnapshot:
        """Aggregate per-tier tokens, latency percentiles, drift, and blocked actions."""
        with self._lock:
            execs = [r for r in self._executions if skill_id is None or r.skill_id == skill_id]
            drifts = [r for r in self._drift_events if skill_id is None or r.skill_id == skill_id]
            blocked_count: int | None = len(self._blocked_actions) if skill_id is None else None
            dropped_exec = self._dropped_executions
            dropped_drift = self._dropped_drift
            dropped_blocked = self._dropped_blocked

        by_tier: dict[int, list[SkillExecutionRecord]] = {0: [], 1: [], 2: [], 3: []}
        error_counts: dict[str, int] = {}
        for rec in execs:
            by_tier[rec.tier_used].append(rec)
            key = rec.error_code.value
            error_counts[key] = error_counts.get(key, 0) + 1

        summaries: dict[int, TierCostSummary] = {}
        tier_0_1_tokens = 0
        tier_0_1_count = 0
        tier_2_3_tokens = 0
        for tier in (0, 1, 2, 3):
            items = by_tier[tier]
            latencies = sorted(item.latency_ms for item in items)
            ok_count = sum(1 for item in items if item.error_code == ErrorCode.OK)
            tokens_in = sum(item.llm_tokens_in for item in items)
            tokens_out = sum(item.llm_tokens_out for item in items)
            total_tokens = tokens_in + tokens_out
            if tier in (0, 1):
                tier_0_1_tokens += total_tokens
                tier_0_1_count += len(items)
            else:
                tier_2_3_tokens += total_tokens
            tier_literal: ExecutionTier = tier
            summaries[tier] = TierCostSummary(
                tier=tier_literal,
                call_count=len(items),
                ok_count=ok_count,
                error_count=len(items) - ok_count,
                total_tokens_in=tokens_in,
                total_tokens_out=tokens_out,
                total_tokens=total_tokens,
                p50_latency_ms=_percentile(latencies, 50.0),
                p95_latency_ms=_percentile(latencies, 95.0),
                avg_latency_ms=(sum(latencies) / len(latencies)) if latencies else 0.0,
            )

        total_execs = len(execs)
        tier_0_share = (len(by_tier[0]) / total_execs * 100.0) if total_execs else 0.0
        healing_tokens = sum(item.llm_tokens_used for item in drifts)
        return CostLedgerSnapshot(
            total_executions=total_execs,
            tier_summaries=summaries,
            tier_0_1_replay_tokens=tier_0_1_tokens,
            tier_2_3_tokens=tier_2_3_tokens,
            healing_tokens=healing_tokens,
            drift_event_count=len(drifts),
            blocked_action_count=blocked_count,
            error_counts=error_counts,
            zero_token_replay_verified=(tier_0_1_count > 0 and tier_0_1_tokens == 0),
            tier_0_share_pct=tier_0_share,
            dropped_execution_count=dropped_exec,
            dropped_drift_count=dropped_drift,
            dropped_blocked_count=dropped_blocked,
        )

    def trace_by_correlation(self, correlation_id: str) -> CorrelationTrace:
        """Return every execution, drift, and blocked record linked to ``correlation_id``."""
        valid_id = validate_correlation_id(correlation_id)
        with self._lock:
            execs = tuple(r for r in self._executions if r.correlation_id == valid_id)
            drifts = tuple(r for r in self._drift_events if r.correlation_id == valid_id)
            blocked = tuple(r for r in self._blocked_actions if r.correlation_id == valid_id)
        return CorrelationTrace(
            correlation_id=valid_id,
            executions=execs,
            drift_events=drifts,
            blocked_actions=blocked,
        )

    def export_jsonl(self, path: Path) -> int:
        """Atomically export all buffered records to a JSONL file (refuses symlinks/junctions)."""
        _check_safe_export_path(path)
        # Snapshot references under lock; serialize outside lock so writers aren't stalled.
        with self._lock:
            exec_snap = tuple(self._executions)
            drift_snap = tuple(self._drift_events)
            blocked_snap = tuple(self._blocked_actions)

        lines: list[str] = []
        for exec_rec in exec_snap:
            payload = {"kind": "execution", **exec_rec.model_dump(mode="json")}
            lines.append(
                json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
            )
        for drift_rec in drift_snap:
            payload = {"kind": "drift", **drift_rec.model_dump(mode="json")}
            lines.append(
                json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
            )
        for blocked_rec in blocked_snap:
            payload = {"kind": "blocked", **blocked_rec.model_dump(mode="json")}
            lines.append(
                json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
            )

        raw_bytes = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        with _EXPORT_LOCK:
            _check_safe_export_path(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".ledger-", suffix=".tmp", dir=path.parent)
            try:
                try:
                    handle = os.fdopen(fd, "wb")
                except BaseException:
                    with suppress(OSError):
                        os.close(fd)
                    raise
                with handle:
                    handle.write(raw_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
                for attempt in range(3):
                    try:
                        os.replace(tmp_name, path)
                        break
                    except PermissionError:
                        if attempt == 2:
                            raise
                        time.sleep(0.02 * (attempt + 1))
            except BaseException:
                with suppress(OSError):
                    os.unlink(tmp_name)
                raise
        return len(lines)


__all__ = [
    "BlockedActionRecord",
    "CorrelationContext",
    "CorrelationTrace",
    "CostLedgerSnapshot",
    "DriftHealingRecord",
    "SkillExecutionRecord",
    "TelemetryLedger",
    "TelemetrySurface",
    "TierCostSummary",
    "correlation_scope",
    "current_correlation",
    "new_correlation_id",
    "validate_correlation_id",
]
