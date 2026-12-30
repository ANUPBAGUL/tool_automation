"""Pure Pydantic v2 discovery trace models (zero Playwright imports).

Kept separate from ``recorder.py`` so Layer 3 (``tool_engine.compiler``) can
consume ``DemoBundle`` without transitively importing Playwright.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tool_engine.contracts import (
    ActionClass,
    LocatorSpec,
    NonEmptyStr,
    RawTraceEvent,
    SkillIdentifier,
)

_SAFE_BUNDLE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_WINDOWS_RESERVED_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


class _DiscoveryModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def _require_tz_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value


def validate_bundle_id(bundle_id: str) -> str:
    """Validate a filesystem-safe, non-reserved bundle identifier."""
    if not _SAFE_BUNDLE_ID_RE.fullmatch(bundle_id):
        raise ValueError(f"bundle_id '{bundle_id}' does not match safe pattern")
    if bundle_id.upper() in _WINDOWS_RESERVED_STEMS:
        raise ValueError(f"bundle_id '{bundle_id}' is a reserved Windows device name")
    return bundle_id


class DemoStepSpec(_DiscoveryModel):
    """Single declarative action step executed during 1-shot demo recording."""

    action_kind: Literal["navigate", "click", "wait_selector"]
    url: str | None = None
    locator: LocatorSpec | None = None
    label: str = ""
    element_type: str = ""
    action_class: ActionClass = ActionClass.READ

    @model_validator(mode="after")
    def _validate_step_payload(self) -> DemoStepSpec:
        if self.action_kind == "navigate" and (not self.url or not self.url.strip()):
            raise ValueError("navigate step requires a non-empty url")
        if self.action_kind in {"click", "wait_selector"} and self.locator is None:
            raise ValueError(f"{self.action_kind} step requires a locator")
        return self


class ParameterLabel(_DiscoveryModel):
    """Human confirmation mapping a parameter name to an observed sample value."""

    name: SkillIdentifier
    sample_value: NonEmptyStr
    description: NonEmptyStr


class DemoConfirmation(_DiscoveryModel):
    """Short human confirmation attached to a recorded demo bundle."""

    skill_name: SkillIdentifier
    parameters: tuple[ParameterLabel, ...] = ()
    target_description: NonEmptyStr

    @model_validator(mode="after")
    def _check_unique_params(self) -> DemoConfirmation:
        seen: set[str] = set()
        for param in self.parameters:
            if param.name in seen:
                raise ValueError(f"duplicate parameter name: '{param.name}'")
            seen.add(param.name)
        return self


class DemoBundle(_DiscoveryModel):
    """Immutable, redacted, denoised trace bundle ready for Stage 2 compilation."""

    bundle_id: NonEmptyStr
    app_id: NonEmptyStr
    domain_allowlist: tuple[NonEmptyStr, ...] = Field(min_length=1)
    events: tuple[RawTraceEvent, ...]
    confirmation: DemoConfirmation | None = None
    created_at: datetime

    @field_validator("bundle_id")
    @classmethod
    def _check_bundle_id(cls, value: str) -> str:
        return validate_bundle_id(value)

    @field_validator("created_at")
    @classmethod
    def _check_created_at_tz(cls, value: datetime) -> datetime:
        return _require_tz_aware(value)
