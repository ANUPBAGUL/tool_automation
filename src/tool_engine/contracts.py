"""Locked Pydantic v2 inter-layer contracts and canonical error taxonomy.

This module is a pure leaf contract shared by Layers 1-4. It must only import
from the Python standard library and ``pydantic``.
"""

from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)


def _reject_bool_tier(value: object) -> object:
    if isinstance(value, bool):
        raise ValueError("tier must be an int (0, 1, 2, or 3), not bool")
    return value


ExecutionTier = Annotated[Literal[0, 1, 2, 3], BeforeValidator(_reject_bool_tier)]
ExtractionMode = Literal[
    "export",
    "api",
    "ssr_html",
    "hydration",
    "ui_script",
    "dom_llm",
    "vlm",
]

TIER_EXTRACTION_MODES: dict[int, frozenset[str]] = {
    0: frozenset({"export", "api", "ssr_html", "hydration"}),
    1: frozenset({"export", "ui_script"}),
    2: frozenset({"dom_llm"}),
    3: frozenset({"vlm"}),
}


def _validate_tier_extraction_mode(tier: int, mode: ExtractionMode) -> None:
    allowed = TIER_EXTRACTION_MODES[tier]
    if mode not in allowed:
        raise ValueError(
            f"extraction_mode '{mode}' is incompatible with tier {tier} "
            f"(allowed: {sorted(allowed)})"
        )


DiscoveryStopReason = Literal[
    "SATURATED",
    "STEP_BUDGET",
    "TOKEN_BUDGET",
    "MANUAL_STOP",
    "BLOCKED",
]
SkillStatus = Literal["DRAFT", "QUARANTINED", "VERIFIED", "DEGRADED"]
CircuitBreakerState = Literal["CLOSED", "OPEN", "HEALING", "QUARANTINED"]
LocatorStrategy = Literal["role", "label", "placeholder", "test_id", "text", "css"]
HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def _reject_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("value must not be blank or whitespace-only")
    return value


NonEmptyStr = Annotated[str, Field(min_length=1), AfterValidator(_reject_blank)]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
SkillIdentifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class ErrorCode(StrEnum):
    """Canonical error codes emitted across all layers."""

    OK = "OK"
    AUTH_EXPIRED = "AUTH_EXPIRED"
    RATE_LIMITED = "RATE_LIMITED"
    UI_DRIFT_DETECTED = "UI_DRIFT_DETECTED"
    SCOPE_VIOLATION = "SCOPE_VIOLATION"
    TIMEOUT = "TIMEOUT"
    INVALID_SCHEMA = "INVALID_SCHEMA"
    CANARY_FAILED = "CANARY_FAILED"
    TRANSIENT_NETWORK_ERROR = "TRANSIENT_NETWORK_ERROR"


class ActionClass(StrEnum):
    """3-class action safety classification."""

    READ = "READ"
    REVERSIBLE_UI = "REVERSIBLE_UI"
    PERSISTENT_SIDE_EFFECT = "PERSISTENT_SIDE_EFFECT"


class _ContractModel(BaseModel):
    """Base strict contract model (forbids extras, shallow-frozen fields).

    Note: ``frozen=True`` blocks attribute reassignment and sequences use
    ``tuple``; JSON-object ``dict`` fields remain shallow-copied containers for
    native Pydantic/JSON-Schema interoperability.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def _require_tz_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value


class Provenance(_ContractModel):
    """Origin and freshness metadata attached to every read/extract output."""

    source_url: NonEmptyStr
    fetched_at: datetime
    tier_used: ExecutionTier
    extraction_mode: ExtractionMode | None = None
    schema_version: NonEmptyStr
    cache_hit: bool = False
    mode: str | None = None  # App-specific data mode, e.g., "consolidated" vs "standalone".

    @field_validator("fetched_at")
    @classmethod
    def _check_fetched_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value)

    @model_validator(mode="after")
    def _check_tier_mode(self) -> Provenance:
        if self.extraction_mode is not None:
            _validate_tier_extraction_mode(self.tier_used, self.extraction_mode)
        return self


class LocatorSpec(_ContractModel):
    """Semantic, auto-waiting locator descriptor (no brittle absolute XPaths)."""

    strategy: LocatorStrategy
    value: NonEmptyStr
    name: str | None = None
    frame_chain: tuple[NonEmptyStr, ...] = ()
    in_shadow_dom: bool = False
    exact: bool = False


class CapturedRequestResponse(_ContractModel):
    """Redacted XHR/Fetch/SSR capture used for Tier 0 discovery."""

    method: HttpMethod
    url_template: NonEmptyStr
    status_code: int = Field(ge=100, le=599)
    header_names: tuple[NonEmptyStr, ...] = ()
    body_sample: str | None = None
    content_type: str | None = None


class RawTraceEvent(_ContractModel):
    """Layer 1 -> Layer 2/3 canonical trace event."""

    trace_id: NonEmptyStr
    step_index: int = Field(ge=0)
    timestamp: datetime
    action_class: ActionClass
    canonical_route: NonEmptyStr
    structural_hash: NonEmptyStr
    locator_candidates: tuple[LocatorSpec, ...] = ()
    network_events: tuple[CapturedRequestResponse, ...] = ()
    dom_changed: bool
    route_changed: bool

    @field_validator("timestamp")
    @classmethod
    def _check_timestamp_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value)


class ControlSummary(_ContractModel):
    """Discovered interactive element attached to a canonical UI state."""

    control_id: NonEmptyStr
    label: NonEmptyStr
    role: NonEmptyStr
    action_class: ActionClass
    locator: LocatorSpec


class CanonicalStateNode(_ContractModel):
    """Structurally deduplicated screen/state node in the Discovery Map."""

    structural_hash: NonEmptyStr
    route_pattern: NonEmptyStr
    controls: tuple[ControlSummary, ...] = ()
    visit_count: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _check_unique_controls(self) -> CanonicalStateNode:
        seen: set[str] = set()
        for control in self.controls:
            if control.control_id in seen:
                raise ValueError(f"duplicate control_id in state: '{control.control_id}'")
            seen.add(control.control_id)
        return self


class StateTransitionEdge(_ContractModel):
    """Directed transition between two canonical states."""

    from_state: NonEmptyStr
    to_state: NonEmptyStr
    action: NonEmptyStr
    observed_count: int = Field(ge=1)
    surprise_rate: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    blocked: bool = False


class DiscoveryMap(_ContractModel):
    """Layer 2 -> Layer 3 structural map of a scoped application."""

    app_id: NonEmptyStr
    domain_allowlist: tuple[NonEmptyStr, ...] = Field(min_length=1)
    map_version: NonEmptyStr
    states: dict[NonEmptyStr, CanonicalStateNode]
    edges: tuple[StateTransitionEdge, ...] = ()
    stop_reason: DiscoveryStopReason

    @model_validator(mode="after")
    def _validate_graph_references(self) -> DiscoveryMap:
        if self.stop_reason == "SATURATED" and not self.states:
            raise ValueError("DiscoveryMap cannot stop with SATURATED when states is empty")
        for state_key, node in self.states.items():
            if node.structural_hash != state_key:
                raise ValueError(
                    f"state key '{state_key}' does not match "
                    f"node.structural_hash '{node.structural_hash}'"
                )
        for edge in self.edges:
            if edge.from_state not in self.states:
                raise ValueError(f"edge.from_state '{edge.from_state}' missing from states")
            if not edge.blocked and edge.to_state not in self.states:
                raise ValueError(f"unblocked edge.to_state '{edge.to_state}' missing from states")
        return self


class CanaryCase(_ContractModel):
    """Golden/canary regression test specification for a compiled skill."""

    case_id: NonEmptyStr
    inputs: dict[str, object]
    expected_checks: tuple[NonEmptyStr, ...] = Field(min_length=1)


class SkillArtifact(_ContractModel):
    """Layer 3 registry entry for a compiled or candidate skill."""

    skill_id: NonEmptyStr
    version: NonEmptyStr
    tier: ExecutionTier
    extraction_mode: ExtractionMode
    input_model: NonEmptyStr
    output_model: NonEmptyStr
    preconditions: tuple[NonEmptyStr, ...] = ()
    postconditions: tuple[NonEmptyStr, ...] = ()
    canary_cases: tuple[CanaryCase, ...] = ()
    status: SkillStatus
    circuit_state: CircuitBreakerState = "CLOSED"
    code_sha256: Sha256Hex
    ast_verified: bool = False

    @model_validator(mode="after")
    def _enforce_canary_gate(self) -> SkillArtifact:
        _validate_tier_extraction_mode(self.tier, self.extraction_mode)
        if self.status == "VERIFIED":
            if self.circuit_state != "CLOSED":
                raise ValueError("VERIFIED skills must have circuit_state='CLOSED'")
            if not self.ast_verified:
                raise ValueError("VERIFIED skills must pass AST validation (ast_verified=True)")
            if len(self.canary_cases) < 2:
                raise ValueError("VERIFIED skills require at least 2 distinct canary_cases")
            case_ids = {case.case_id for case in self.canary_cases}
            if len(case_ids) < len(self.canary_cases):
                raise ValueError("VERIFIED skills require unique canary case_id values")
            canonical_inputs = {
                json.dumps(case.inputs, sort_keys=True, separators=(",", ":"), default=str)
                for case in self.canary_cases
            }
            if len(canonical_inputs) < 2:
                raise ValueError(
                    "VERIFIED skills require at least 2 distinct canary input payloads"
                )
        elif self.status == "QUARANTINED" and self.circuit_state != "QUARANTINED":
            raise ValueError("QUARANTINED skills must have circuit_state='QUARANTINED'")
        elif self.status == "DEGRADED" and self.circuit_state not in {"OPEN", "HEALING"}:
            raise ValueError("DEGRADED skills must have circuit_state in {'OPEN', 'HEALING'}")
        return self


class ExportedSkillSpec(_ContractModel):
    """Single skill descriptor published in the Capability Manifest."""

    name: SkillIdentifier
    description: NonEmptyStr
    input_json_schema: dict[str, object]
    output_json_schema: dict[str, object]
    read_only: bool
    destructive: bool
    tier: ExecutionTier
    extraction_mode: ExtractionMode
    p95_latency_ms: int = Field(ge=0)
    async_task: bool = False

    @model_validator(mode="after")
    def _check_annotations(self) -> ExportedSkillSpec:
        _validate_tier_extraction_mode(self.tier, self.extraction_mode)
        if self.read_only and self.destructive:
            raise ValueError("skill cannot be both read_only and destructive")
        return self


class CapabilityManifest(_ContractModel):
    """Layer 3 -> Layer 4 single source of truth for MCP, FastAPI, and SDK exports."""

    organism_id: NonEmptyStr
    manifest_version: NonEmptyStr
    skills: tuple[ExportedSkillSpec, ...] = ()

    @model_validator(mode="after")
    def _check_unique_skill_names(self) -> CapabilityManifest:
        seen: set[str] = set()
        for skill in self.skills:
            if skill.name in seen:
                raise ValueError(f"duplicate skill name in manifest: '{skill.name}'")
            seen.add(skill.name)
        return self


class SkillResult[T](_ContractModel):
    """Standardized result envelope returned across Layers 3 and 4.

    Read/extract skills attach ``provenance`` on ``OK``; action-only skills may
    omit it. When both ``tier_used`` and ``provenance`` are set, their tiers
    must match.
    """

    error_code: ErrorCode
    data: T | None = None
    message: str | None = None
    provenance: Provenance | None = None
    skill_id: str | None = None
    tier_used: ExecutionTier | None = None
    retry_after_seconds: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def _check_error_envelope(self) -> SkillResult[T]:
        if self.error_code != ErrorCode.OK:
            if self.data is not None:
                raise ValueError("non-OK SkillResult must not carry payload data")
            if not self.message or not self.message.strip():
                raise ValueError("non-OK SkillResult requires a descriptive message")
        if (
            self.provenance is not None
            and self.tier_used is not None
            and self.provenance.tier_used != self.tier_used
        ):
            raise ValueError(
                f"tier_used ({self.tier_used}) does not match "
                f"provenance.tier_used ({self.provenance.tier_used})"
            )
        return self
