"""Typed Intermediate Representation (``SkillIR``) for Layer 3 skill compilation."""

from __future__ import annotations

import json
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tool_engine.contracts import (
    TIER_EXTRACTION_MODES,
    CanaryCase,
    ExecutionTier,
    ExtractionMode,
    HttpMethod,
    LocatorSpec,
    NonEmptyStr,
    SkillIdentifier,
)

FieldType = Literal[
    "str",
    "int",
    "float",
    "bool",
    "str_or_none",
    "int_or_none",
    "float_or_none",
    "bool_or_none",
]
ParamType = Literal["str", "int", "float", "bool"]
_COMPILED_MODES = frozenset({"api", "ssr_html", "ui_script"})
_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")


def extract_template_placeholders(url_template: str) -> set[str]:
    """Extract ``{name}`` placeholder tokens from a route/URL template."""
    return set(_PLACEHOLDER_RE.findall(url_template))


class _CompilerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ParamSpec(_CompilerModel):
    """Typed parameter inferred from multi-sample demo confirmation."""

    name: SkillIdentifier
    param_type: ParamType = "str"
    description: NonEmptyStr
    required: bool = True
    default: str | int | float | bool | None = None

    @model_validator(mode="after")
    def _validate_default(self) -> ParamSpec:
        if self.required and self.default is not None:
            raise ValueError(f"required parameter '{self.name}' cannot specify a default")
        if self.default is not None:
            expected_ok = (
                (self.param_type == "str" and isinstance(self.default, str))
                or (self.param_type == "bool" and isinstance(self.default, bool))
                or (
                    self.param_type == "int"
                    and isinstance(self.default, int)
                    and not isinstance(self.default, bool)
                )
                or (
                    self.param_type == "float"
                    and isinstance(self.default, (int, float))
                    and not isinstance(self.default, bool)
                )
            )
            if not expected_ok:
                raise ValueError(
                    f"default value for parameter '{self.name}' does not match "
                    f"param_type='{self.param_type}'"
                )
        return self


class FieldExtractor(_CompilerModel):
    """Deterministic field extractor mapping a JSON key or CSS selector to a typed field."""

    field_name: SkillIdentifier
    field_type: FieldType
    source: Literal["json_key", "css_text"]
    selector_or_key: NonEmptyStr
    required: bool = True


class HttpStepIR(_CompilerModel):
    """Tier 0 HTTP request template (JSON API or SSR HTML)."""

    method: HttpMethod = "GET"
    url_template: NonEmptyStr
    requires_csrf_header: str | None = None
    expected_status: int = Field(default=200, ge=100, le=599)


class UiStepIR(_CompilerModel):
    """Tier 1 Playwright action/wait template."""

    action_kind: Literal["navigate", "click", "wait_selector"]
    url_template: str | None = None
    locator: LocatorSpec | None = None

    @model_validator(mode="after")
    def _validate_step(self) -> UiStepIR:
        if self.action_kind == "navigate":
            if not self.url_template or not self.url_template.strip():
                raise ValueError("navigate UiStepIR requires a non-empty url_template")
            if self.locator is not None:
                raise ValueError("navigate UiStepIR must not define locator")
        elif self.action_kind in {"click", "wait_selector"}:
            if self.locator is None:
                raise ValueError(f"{self.action_kind} UiStepIR requires a locator")
            if self.url_template is not None:
                raise ValueError(f"{self.action_kind} UiStepIR must not define url_template")
        return self


class InvariantSpec(_CompilerModel):
    """Zero-cost runtime/canary invariant guarding against silent wrong-data drift."""

    invariant_id: NonEmptyStr
    kind: Literal["required_keys", "positive_float", "ratio_matches", "non_empty"]
    fields: tuple[SkillIdentifier, ...] = Field(min_length=1)
    tolerance: float = Field(default=0.05, gt=0.0, le=1.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def _check_arity(self) -> InvariantSpec:
        if self.kind == "ratio_matches" and (len(self.fields) != 3 or len(set(self.fields)) != 3):
            raise ValueError(
                "ratio_matches invariant requires 3 distinct fields (result, num, denom)"
            )
        return self


class SkillIR(_CompilerModel):
    """Validated compilation blueprint handed to the AST-checked code emitter."""

    skill_id: SkillIdentifier
    version: NonEmptyStr = "1.0.0"
    app_id: NonEmptyStr
    domain_allowlist: tuple[NonEmptyStr, ...] = Field(min_length=1)
    tier: ExecutionTier
    extraction_mode: ExtractionMode
    parameters: tuple[ParamSpec, ...] = ()
    http_step: HttpStepIR | None = None
    ui_steps: tuple[UiStepIR, ...] = ()
    extractors: tuple[FieldExtractor, ...] = ()
    invariants: tuple[InvariantSpec, ...] = ()
    canary_cases: tuple[CanaryCase, ...] = Field(min_length=2)
    read_only: bool = True

    @model_validator(mode="after")
    def _validate_ir_invariants(self) -> SkillIR:
        if self.tier not in {0, 1}:
            raise ValueError("Compiled SkillIR v0.1 only supports tier 0 or 1")
        if self.extraction_mode not in _COMPILED_MODES:
            raise ValueError(
                f"extraction_mode '{self.extraction_mode}' is not supported "
                "by compiled SkillIR v0.1"
            )
        if self.extraction_mode not in TIER_EXTRACTION_MODES[self.tier]:
            raise ValueError(
                f"extraction_mode '{self.extraction_mode}' is incompatible with tier {self.tier}"
            )

        if self.tier == 0:
            if self.http_step is None:
                raise ValueError("tier 0 SkillIR requires http_step")
            if self.ui_steps:
                raise ValueError("tier 0 SkillIR must not define ui_steps")
            if not self.extractors:
                raise ValueError("tier 0 SkillIR requires non-empty extractors")
            if self.read_only and self.http_step.method not in _SAFE_HTTP_METHODS:
                raise ValueError(
                    f"read_only SkillIR cannot use HTTP method '{self.http_step.method}'"
                )
            expected_source = "json_key" if self.extraction_mode == "api" else "css_text"
            for ext in self.extractors:
                if ext.source != expected_source:
                    raise ValueError(
                        f"extraction_mode '{self.extraction_mode}' requires extractor source "
                        f"'{expected_source}', got '{ext.source}'"
                    )
        else:
            if not self.ui_steps:
                raise ValueError("tier 1 SkillIR requires non-empty ui_steps")
            if self.http_step is not None:
                raise ValueError("tier 1 SkillIR must not define http_step")

        param_names = {p.name for p in self.parameters}
        if len(param_names) != len(self.parameters):
            raise ValueError("SkillIR parameters must have unique names")

        # Every URL template placeholder must bind directly to a declared parameter name.
        if self.http_step is not None:
            missing = extract_template_placeholders(self.http_step.url_template) - param_names
            if missing:
                raise ValueError(
                    f"http_step.url_template has unbound placeholders: {sorted(missing)}"
                )
        for step in self.ui_steps:
            if step.url_template is not None:
                missing = extract_template_placeholders(step.url_template) - param_names
                if missing:
                    raise ValueError(
                        f"ui_step.url_template has unbound placeholders: {sorted(missing)}"
                    )

        field_names = {e.field_name for e in self.extractors}
        if len(field_names) != len(self.extractors):
            raise ValueError("SkillIR extractors must have unique field_name values")

        for inv in self.invariants:
            unknown_fields = set(inv.fields) - field_names
            if unknown_fields:
                raise ValueError(
                    f"invariant '{inv.invariant_id}' references unknown fields: "
                    f"{sorted(unknown_fields)}"
                )

        required_params = {p.name for p in self.parameters if p.required}
        case_ids = {c.case_id for c in self.canary_cases}
        if len(case_ids) != len(self.canary_cases):
            raise ValueError("SkillIR canary_cases must have unique case_id values")
        for canary in self.canary_cases:
            missing_params = required_params - set(canary.inputs.keys())
            if missing_params:
                raise ValueError(
                    f"canary '{canary.case_id}' missing required parameters: "
                    f"{sorted(missing_params)}"
                )
            extra_params = set(canary.inputs.keys()) - param_names
            if extra_params:
                raise ValueError(
                    f"canary '{canary.case_id}' has unknown parameters: {sorted(extra_params)}"
                )

        canonical_inputs = {
            json.dumps(c.inputs, sort_keys=True, separators=(",", ":"), default=str)
            for c in self.canary_cases
        }
        if len(canonical_inputs) < 2:
            raise ValueError("SkillIR requires at least 2 distinct canary input payloads")
        return self
