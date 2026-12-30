"""Layer 4 shared connector runtime, schemas, HTTP status map, and lease protocol.

Hard boundary: Layer 4 only — must NOT import Playwright, CDP sessions,
LangGraph, or Layer 2/3 compiler internals. All three export surfaces (MCP
``2026-07-28``, FastAPI/OpenAPI, Python SDK) share this single runtime built
from one ``CapabilityManifest``.

Trust boundary note: opaque ``lease_id`` tokens are scoped for single-tenant
callers; multi-tenant deployments must bind leases to an authenticated caller
principal at the host/gateway layer before calling ``ConnectorRuntime.invoke``.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import math
import time
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from jsonschema import Draft202012Validator, SchemaError, ValidationError
from pydantic import BaseModel, ConfigDict, Field
from referencing import Registry

from tool_engine.contracts import (
    CapabilityManifest,
    ErrorCode,
    ExecutionTier,
    ExportedSkillSpec,
    NonEmptyStr,
    Provenance,
    SkillResult,
)
from tool_engine.telemetry import (
    TelemetryLedger,
    TelemetrySurface,
    correlation_scope,
    current_correlation,
    new_correlation_id,
    validate_correlation_id,
)

logger = logging.getLogger(__name__)

LEASE_ID_ARG = "lease_id"
PIN_LEASE_ARG = "pin_lease"
RELEASE_LEASE_TOOL_NAME = "release_session_lease"
MAX_LEASE_ID_LEN = 128
MAX_RETRY_AFTER_SECONDS = 86_400
_MAX_SCHEMA_NODES = 2_000
_MAX_SCHEMA_PATTERN_LEN = 512
_MAX_VALUE_NODES = 50_000
_MAX_VALUE_DEPTH = 64
_CLEANUP_TIMEOUT_S = 5.0

_TAINT_CODES = frozenset(
    {
        ErrorCode.AUTH_EXPIRED,
        ErrorCode.UI_DRIFT_DETECTED,
        ErrorCode.RATE_LIMITED,
        ErrorCode.CANARY_FAILED,
    }
)

ERROR_HTTP_STATUS: dict[ErrorCode, int] = {
    ErrorCode.OK: 200,
    ErrorCode.INVALID_SCHEMA: 422,
    ErrorCode.AUTH_EXPIRED: 401,
    ErrorCode.SCOPE_VIOLATION: 403,
    ErrorCode.RATE_LIMITED: 429,
    ErrorCode.TIMEOUT: 504,
    ErrorCode.UI_DRIFT_DETECTED: 502,
    ErrorCode.CANARY_FAILED: 502,
    ErrorCode.TRANSIENT_NETWORK_ERROR: 503,
}


_NO_REMOTE_REGISTRY: Any = Registry()


class _ConnectorModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ConnectorSkillResponse(_ConnectorModel):
    """Canonical Layer 4 output envelope shared by MCP, FastAPI, and Python SDK."""

    error_code: ErrorCode
    data: dict[str, object] | None = None
    message: str | None = None
    provenance: Provenance | None = None
    skill_id: str | None = None
    tier_used: ExecutionTier | None = None
    retry_after_seconds: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    lease_id: str | None = None


class HealthResponse(_ConnectorModel):
    """Minimal liveness response exposed by the FastAPI connector."""

    status: Literal["ok"] = "ok"
    organism_id: NonEmptyStr
    manifest_version: NonEmptyStr
    skill_count: int = Field(ge=0)


class ReleaseLeaseResponse(_ConnectorModel):
    """Result returned when explicitly releasing a pinned session lease."""

    error_code: ErrorCode = ErrorCode.OK
    lease_id: NonEmptyStr
    released: bool
    message: str | None = None


@dataclass(frozen=True)
class LeaseHandle:
    """Opaque lease token passed from Layer 4 to the host executor.

    Never expose live Playwright ``Page``/``Browser`` objects through Layer 4
    responses or connector schemas; the executor looks up internals via
    ``opaque`` inside the host process only.
    """

    lease_id: str
    opaque: object = None


@dataclass(frozen=True)
class LeaseCheckoutResult:
    """Result of checking out a session lease from a ``LeaseManager``."""

    error_code: ErrorCode
    lease: LeaseHandle | None = None
    message: str | None = None


class LeaseManager(Protocol):
    """Structural protocol isolating Layer 4 from Layer 1 browser pool types."""

    async def checkout(
        self,
        app_id: str,
        *,
        lease_id: str | None = None,
        timeout_s: float = 10.0,
    ) -> LeaseCheckoutResult: ...

    async def checkin(self, lease_id: str) -> None: ...

    async def release(self, lease_id: str, *, taint: bool = False) -> bool: ...


SkillExecutor = Callable[
    [ExportedSkillSpec, dict[str, object], LeaseHandle | None],
    Awaitable[SkillResult[dict[str, object]]],
]


def _check_schema_safety(schema: object, *, label: str) -> None:
    """Reject external ``$ref``/``$id`` URIs, oversized schemas, and huge regexes."""
    stack: list[object] = [schema]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > _MAX_SCHEMA_NODES:
            raise ValueError(f"JSON Schema for {label} exceeds node budget ({_MAX_SCHEMA_NODES})")
        if isinstance(node, dict):
            for ref_key in ("$ref", "$dynamicRef", "$recursiveRef", "$id", "$anchor"):
                raw_ref = node.get(ref_key)
                if raw_ref is None:
                    continue
                if not isinstance(raw_ref, str):
                    raise ValueError(f"Invalid non-string {ref_key} in schema for {label}")
                if ref_key in {"$ref", "$dynamicRef", "$recursiveRef"} and not raw_ref.startswith(
                    "#"
                ):
                    raise ValueError(
                        f"External {ref_key} is forbidden in schema for {label} (anti-SSRF)"
                    )
                if ref_key == "$id" and not raw_ref.startswith("#"):
                    raise ValueError(
                        f"Non-local $id is forbidden in schema for {label} (anti-SSRF)"
                    )
            raw_pattern = node.get("pattern")
            if isinstance(raw_pattern, str) and len(raw_pattern) > _MAX_SCHEMA_PATTERN_LEN:
                raise ValueError(
                    f"Regex pattern in schema for {label} exceeds {_MAX_SCHEMA_PATTERN_LEN} chars"
                )
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def _validate_json_schema_def(schema: dict[str, object], *, label: str) -> None:
    _check_schema_safety(schema, label=label)
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ValueError(f"Invalid JSON Schema for {label}: {exc.message}") from exc


def _build_validator(schema: dict[str, object]) -> Draft202012Validator:
    return Draft202012Validator(
        schema,
        registry=_NO_REMOTE_REGISTRY,
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )


def _has_non_finite_or_too_deep(value: object) -> str | None:
    """Reject ``NaN``/``Infinity`` floats and pathological nesting iteratively."""
    stack: list[tuple[object, int]] = [(value, 0)]
    seen = 0
    while stack:
        item, depth = stack.pop()
        seen += 1
        if seen > _MAX_VALUE_NODES:
            return f"payload exceeds maximum node count ({_MAX_VALUE_NODES})"
        if depth > _MAX_VALUE_DEPTH:
            return f"payload exceeds maximum nesting depth ({_MAX_VALUE_DEPTH})"
        if isinstance(item, float) and not math.isfinite(item):
            return "non-finite float (NaN/Infinity) is not permitted"
        if isinstance(item, dict):
            for child in item.values():
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            for child in item:
                stack.append((child, depth + 1))
    return None


def _format_validation_error(exc: ValidationError) -> str:
    """Return path + validator keyword without echoing raw untrusted values."""
    path = ".".join(str(part) for part in exc.absolute_path)
    constraint = str(exc.validator or "schema")
    if path:
        return f"Schema validation failed at '{path}' (constraint: {constraint})"
    return f"Schema validation failed (constraint: {constraint})"


def _extract_retry_after_header(seconds: float | None) -> str | None:
    if seconds is None or not math.isfinite(seconds) or seconds < 0.0:
        return None
    return str(min(math.ceil(seconds), MAX_RETRY_AFTER_SECONDS))


def _contains_forbidden_keys(schema: object) -> bool:
    """Check top-level and combinator object schemas for reserved lease control keys."""
    stack: list[object] = [schema]
    visited = 0
    while stack and visited < _MAX_SCHEMA_NODES:
        node = stack.pop()
        visited += 1
        if not isinstance(node, dict):
            continue
        props = node.get("properties")
        if isinstance(props, dict) and (LEASE_ID_ARG in props or PIN_LEASE_ARG in props):
            return True
        for comb in ("allOf", "anyOf", "oneOf"):
            sub = node.get(comb)
            if isinstance(sub, list):
                stack.extend(sub)
    return False


def _validate_lease_id_value(raw: object) -> tuple[str | None, str | None]:
    if raw is None:
        return None, None
    if not isinstance(raw, str):
        return None, "lease_id must be a non-empty string or null"
    stripped = raw.strip()
    if not stripped:
        return None, "lease_id must be a non-empty string or null"
    if len(stripped) > MAX_LEASE_ID_LEN or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None, "lease_id is invalid"
    return stripped, None


def build_tool_input_schema(
    spec: ExportedSkillSpec,
    *,
    include_lease_args: bool,
) -> dict[str, object]:
    """Derive MCP/OpenAPI input JSON Schema from one ``ExportedSkillSpec``."""
    schema: dict[str, object] = copy.deepcopy(spec.input_json_schema)
    schema_type = schema.get("type")
    is_object_schema = (
        schema_type == "object"
        or (isinstance(schema_type, list) and "object" in schema_type)
        or (schema_type is None and isinstance(schema.get("properties"), dict))
    )
    if not is_object_schema:
        return schema
    if include_lease_args:
        raw_props = schema.get("properties")
        props: dict[str, object] = dict(raw_props) if isinstance(raw_props, dict) else {}
        props[LEASE_ID_ARG] = {
            "type": ["string", "null"],
            "minLength": 1,
            "maxLength": MAX_LEASE_ID_LEN,
            "description": (
                "Optional opaque lease_id from a previous pinned call to continue "
                "a multi-step stateful workflow on stateless MCP 2026-07-28. "
                "Pinned leases remain allocated until explicitly released or tainted."
            ),
        }
        props[PIN_LEASE_ARG] = {
            "type": "boolean",
            "default": False,
            "description": (
                "When true, keep the session lease pinned after this call and return "
                "its lease_id in structured output for follow-up calls."
            ),
        }
        schema["properties"] = props
    return schema


def build_tool_output_schema(spec: ExportedSkillSpec) -> dict[str, object]:
    """Derive MCP/OpenAPI output JSON Schema wrapping ``spec.output_json_schema``."""
    data_schema = copy.deepcopy(spec.output_json_schema)
    provenance_schema: dict[str, object] = Provenance.model_json_schema()
    return {
        "type": "object",
        "properties": {
            "error_code": {
                "type": "string",
                "enum": [code.value for code in ErrorCode],
            },
            "data": {"anyOf": [data_schema, {"type": "null"}]},
            "message": {"type": ["string", "null"]},
            "provenance": {"anyOf": [provenance_schema, {"type": "null"}]},
            "skill_id": {"type": ["string", "null"]},
            "tier_used": {"type": ["integer", "null"], "enum": [0, 1, 2, 3, None]},
            "retry_after_seconds": {"type": ["number", "null"], "minimum": 0},
            "lease_id": {"type": ["string", "null"]},
        },
        "required": ["error_code"],
        "additionalProperties": False,
    }


def _strip_lease_args(
    payload: dict[str, object],
    *,
    allow_pinned_leases: bool,
) -> tuple[dict[str, object], str | None, bool, str | None]:
    """Extract and validate optional ``lease_id`` / ``pin_lease`` control fields."""
    if not isinstance(payload, dict):
        return {}, None, False, "Request payload must be a JSON object"
    clean = dict(payload)
    raw_lease = clean.pop(LEASE_ID_ARG, None)
    raw_pin = clean.pop(PIN_LEASE_ARG, False)

    lease_id: str | None = None
    if raw_lease is not None:
        if not allow_pinned_leases:
            return {}, None, False, "Pinned session leases are disabled on this connector"
        lease_id, err = _validate_lease_id_value(raw_lease)
        if err is not None:
            return {}, None, False, err

    if not isinstance(raw_pin, bool):
        return {}, None, False, "pin_lease must be a boolean"
    if raw_pin and not allow_pinned_leases:
        return {}, None, False, "Pinned session leases are disabled on this connector"
    return clean, lease_id, raw_pin, None


def _error_response(
    error_code: ErrorCode,
    message: str,
    *,
    skill_id: str | None = None,
    tier_used: ExecutionTier | None = None,
    retry_after_seconds: float | None = None,
    lease_id: str | None = None,
) -> ConnectorSkillResponse:
    safe_retry = (
        retry_after_seconds
        if retry_after_seconds is not None
        and math.isfinite(retry_after_seconds)
        and retry_after_seconds >= 0.0
        else None
    )
    return ConnectorSkillResponse(
        error_code=error_code,
        message=message,
        skill_id=skill_id,
        tier_used=tier_used,
        retry_after_seconds=safe_retry,
        lease_id=lease_id,
    )


async def _run_shielded_bounded(
    coro: Awaitable[object],
    *,
    timeout_s: float = _CLEANUP_TIMEOUT_S,
) -> None:
    """Run a cleanup coroutine with bounded timeout, surviving caller cancellation."""
    task: asyncio.Task[object] = asyncio.create_task(coro)  # type: ignore[arg-type]
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=timeout_s)
    except asyncio.CancelledError:
        with suppress(TimeoutError, Exception):
            await asyncio.wait_for(task, timeout=1.0)
        raise


class ConnectorRuntime:
    """Single manifest-driven execution runtime backing MCP, FastAPI, and Python SDK."""

    def __init__(
        self,
        manifest: CapabilityManifest,
        executor: SkillExecutor,
        *,
        lease_manager: LeaseManager | None = None,
        ledger: TelemetryLedger | None = None,
        default_timeout_s: float = 30.0,
        lease_acquire_timeout_s: float = 10.0,
        allow_pinned_leases: bool = True,
    ) -> None:
        if not math.isfinite(default_timeout_s) or default_timeout_s <= 0.0:
            raise ValueError("default_timeout_s must be a positive finite number")
        if not math.isfinite(lease_acquire_timeout_s) or lease_acquire_timeout_s <= 0.0:
            raise ValueError("lease_acquire_timeout_s must be a positive finite number")

        self.manifest = manifest
        self._executor = executor
        self.lease_manager = lease_manager
        self.ledger = ledger
        self.default_timeout_s = default_timeout_s
        self.lease_acquire_timeout_s = lease_acquire_timeout_s
        self.allow_pinned_leases = allow_pinned_leases and lease_manager is not None
        self._skills: dict[str, ExportedSkillSpec] = {}
        self._input_validators: dict[str, Draft202012Validator] = {}
        self._output_validators: dict[str, Draft202012Validator] = {}

        for spec in manifest.skills:
            if self.allow_pinned_leases and spec.name == RELEASE_LEASE_TOOL_NAME:
                raise ValueError(
                    f"Skill name '{spec.name}' collides with reserved management tool "
                    f"'{RELEASE_LEASE_TOOL_NAME}'"
                )
            _validate_json_schema_def(spec.input_json_schema, label=f"{spec.name}.input")
            _validate_json_schema_def(spec.output_json_schema, label=f"{spec.name}.output")
            if self.allow_pinned_leases and _contains_forbidden_keys(spec.input_json_schema):
                raise ValueError(
                    f"Skill '{spec.name}' input schema collides with reserved lease control keys "
                    f"('{LEASE_ID_ARG}', '{PIN_LEASE_ARG}')"
                )
            self._skills[spec.name] = spec
            self._input_validators[spec.name] = _build_validator(spec.input_json_schema)
            self._output_validators[spec.name] = _build_validator(spec.output_json_schema)

    def get_skill(self, name: str) -> ExportedSkillSpec | None:
        """Return the ``ExportedSkillSpec`` for ``name`` or ``None``."""
        return self._skills.get(name)

    def list_skills(self) -> tuple[ExportedSkillSpec, ...]:
        """Return all skills declared in the manifest."""
        return self.manifest.skills

    async def release_lease(self, lease_id: str, *, taint: bool = False) -> ReleaseLeaseResponse:
        """Explicitly release a pinned lease returned by an earlier call."""
        clean_id, err = _validate_lease_id_value(lease_id)
        if err is not None or clean_id is None:
            return ReleaseLeaseResponse(
                error_code=ErrorCode.INVALID_SCHEMA,
                lease_id="invalid",
                released=False,
                message=err or "lease_id must not be blank",
            )
        if self.lease_manager is None or not self.allow_pinned_leases:
            return ReleaseLeaseResponse(lease_id=clean_id, released=False)
        try:
            released = await asyncio.wait_for(
                self.lease_manager.release(clean_id, taint=taint),
                timeout=_CLEANUP_TIMEOUT_S,
            )
        except TimeoutError:
            return ReleaseLeaseResponse(
                error_code=ErrorCode.TIMEOUT,
                lease_id=clean_id,
                released=False,
                message="Timed out while releasing session lease",
            )
        except Exception as exc:  # noqa: BLE001 - mask internal exceptions at connector edge
            logger.warning("Lease release failed: %s", type(exc).__name__)
            return ReleaseLeaseResponse(
                error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                lease_id=clean_id,
                released=False,
                message="Failed to release session lease due to an internal error",
            )
        return ReleaseLeaseResponse(lease_id=clean_id, released=released)

    async def _cleanup_lease(
        self,
        lease: LeaseHandle,
        *,
        keep_pinned: bool,
        taint: bool,
    ) -> None:
        if self.lease_manager is None:
            return
        if keep_pinned and not taint:
            try:
                await _run_shielded_bounded(self.lease_manager.checkin(lease.lease_id))
                return
            except asyncio.CancelledError:
                with suppress(Exception, TimeoutError):
                    await _run_shielded_bounded(
                        self.lease_manager.release(lease.lease_id, taint=True)
                    )
                raise
            except Exception as exc:  # noqa: BLE001 - fall back to taint-release
                logger.warning(
                    "Lease checkin failed (%s); falling back to taint release",
                    type(exc).__name__,
                )
                taint = True
        try:
            await _run_shielded_bounded(self.lease_manager.release(lease.lease_id, taint=taint))
        except Exception as exc:  # noqa: BLE001 - never overwrite primary skill response
            logger.warning("Lease release cleanup failed: %s", type(exc).__name__)

    async def invoke(
        self,
        skill_name: str,
        raw_payload: dict[str, object],
        *,
        lease_id: str | None = None,
        pin_lease: bool = False,
        timeout_s: float | None = None,
        correlation_id: str | None = None,
        surface: TelemetrySurface | None = None,
    ) -> ConnectorSkillResponse:
        """Validate input, acquire/release session lease, execute skill, validate output."""
        started = time.monotonic()
        active_corr = current_correlation()
        if correlation_id is not None:
            try:
                corr_id = validate_correlation_id(correlation_id)
            except ValueError as exc:
                return _error_response(ErrorCode.INVALID_SCHEMA, str(exc), skill_id=skill_name)
        elif active_corr is not None:
            corr_id = active_corr.correlation_id
        else:
            corr_id = new_correlation_id()
        resolved_surface: TelemetrySurface = (
            surface
            if surface is not None
            else (active_corr.surface if active_corr is not None else "sdk")
        )

        def _emit(
            resp: ConnectorSkillResponse,
            *,
            spec_obj: ExportedSkillSpec | None,
            used_lease_id: str | None,
            executed: bool = True,
        ) -> ConnectorSkillResponse:
            if self.ledger is None or spec_obj is None:
                return resp
            latency_ms = max(0.0, (time.monotonic() - started) * 1000.0)
            tier = resp.tier_used if resp.tier_used is not None else spec_obj.tier
            if executed:
                mode = (
                    resp.provenance.extraction_mode
                    if resp.provenance is not None and resp.provenance.tier_used == tier
                    else (spec_obj.extraction_mode if tier == spec_obj.tier else None)
                )
            else:
                mode = None
            try:
                self.ledger.record_execution(
                    skill_id=spec_obj.name,
                    tier_used=tier,
                    extraction_mode=mode,
                    error_code=resp.error_code,
                    latency_ms=latency_ms,
                    cache_hit=(resp.provenance.cache_hit if resp.provenance is not None else False),
                    correlation_id=corr_id,
                    surface=resolved_surface,
                    lease_id=used_lease_id,
                )
            except Exception as exc:  # noqa: BLE001 - telemetry must not break skill callers
                logger.warning("Telemetry emit failed: %s", type(exc).__name__)
            return resp

        spec = self._skills.get(skill_name)
        if spec is None:
            return _error_response(
                ErrorCode.INVALID_SCHEMA,
                f"Unknown skill '{skill_name}'",
                skill_id=skill_name,
            )

        effective_timeout = self.default_timeout_s if timeout_s is None else timeout_s
        if not math.isfinite(effective_timeout) or effective_timeout <= 0.0:
            return _emit(
                _error_response(
                    ErrorCode.INVALID_SCHEMA,
                    "timeout_s must be a positive finite number",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=None,
            )

        clean_payload, arg_lease_id, arg_pin, arg_err = _strip_lease_args(
            raw_payload,
            allow_pinned_leases=self.allow_pinned_leases,
        )
        if arg_err is not None:
            return _emit(
                _error_response(ErrorCode.INVALID_SCHEMA, arg_err, skill_id=spec.name),
                spec_obj=spec,
                used_lease_id=None,
            )

        kw_lease_id: str | None = None
        if lease_id is not None:
            if not self.allow_pinned_leases:
                return _emit(
                    _error_response(
                        ErrorCode.INVALID_SCHEMA,
                        "Pinned session leases are disabled on this connector",
                        skill_id=spec.name,
                    ),
                    spec_obj=spec,
                    used_lease_id=None,
                )
            kw_lease_id, kw_err = _validate_lease_id_value(lease_id)
            if kw_err is not None:
                return _emit(
                    _error_response(ErrorCode.INVALID_SCHEMA, kw_err, skill_id=spec.name),
                    spec_obj=spec,
                    used_lease_id=None,
                )

        if kw_lease_id is not None and arg_lease_id is not None and kw_lease_id != arg_lease_id:
            return _emit(
                _error_response(
                    ErrorCode.INVALID_SCHEMA,
                    "Conflicting lease_id values supplied",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=None,
            )
        resolved_lease_id = kw_lease_id if kw_lease_id is not None else arg_lease_id
        keep_pinned = bool(pin_lease or arg_pin or resolved_lease_id is not None)
        if keep_pinned and not self.allow_pinned_leases:
            return _emit(
                _error_response(
                    ErrorCode.INVALID_SCHEMA,
                    "Pinned session leases are disabled on this connector",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=None,
            )

        # Reject non-finite floats and pathological nesting before schema validation.
        input_safety_err = _has_non_finite_or_too_deep(clean_payload)
        if input_safety_err is not None:
            return _emit(
                _error_response(
                    ErrorCode.INVALID_SCHEMA,
                    f"Input {input_safety_err}",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=None,
            )

        # Validate inputs strictly before checking out any browser session.
        try:
            self._input_validators[spec.name].validate(clean_payload)
        except ValidationError as exc:
            return _emit(
                _error_response(
                    ErrorCode.INVALID_SCHEMA,
                    _format_validation_error(exc),
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=None,
            )

        lease: LeaseHandle | None = None
        if self.lease_manager is not None:
            try:
                with correlation_scope(corr_id, surface=resolved_surface):
                    checkout = await asyncio.wait_for(
                        self.lease_manager.checkout(
                            self.manifest.organism_id,
                            lease_id=resolved_lease_id,
                            timeout_s=self.lease_acquire_timeout_s,
                        ),
                        timeout=self.lease_acquire_timeout_s + 1.0,
                    )
            except TimeoutError:
                return _emit(
                    _error_response(
                        ErrorCode.TIMEOUT,
                        "Timed out acquiring session lease",
                        skill_id=spec.name,
                    ),
                    spec_obj=spec,
                    used_lease_id=None,
                    executed=False,
                )
            except Exception as exc:  # noqa: BLE001 - mask internal lease errors
                logger.warning("Lease checkout failed: %s", type(exc).__name__)
                return _emit(
                    _error_response(
                        ErrorCode.TRANSIENT_NETWORK_ERROR,
                        "Failed to acquire session lease due to an internal error",
                        skill_id=spec.name,
                    ),
                    spec_obj=spec,
                    used_lease_id=None,
                    executed=False,
                )
            if checkout.error_code != ErrorCode.OK or checkout.lease is None:
                return _emit(
                    _error_response(
                        checkout.error_code,
                        checkout.message
                        or f"Failed to acquire session lease ({checkout.error_code})",
                        skill_id=spec.name,
                    ),
                    spec_obj=spec,
                    used_lease_id=None,
                    executed=False,
                )
            lease = checkout.lease

        used_lease_id = lease.lease_id if lease is not None else None
        taint = False
        try:
            with correlation_scope(corr_id, surface=resolved_surface, lease_id=used_lease_id):
                result = await asyncio.wait_for(
                    self._executor(spec, clean_payload, lease),
                    timeout=effective_timeout,
                )
        except TimeoutError:
            taint = True
            return _emit(
                _error_response(
                    ErrorCode.TIMEOUT,
                    f"Skill '{spec.name}' exceeded timeout of {effective_timeout:.2f}s",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=used_lease_id,
            )
        except asyncio.CancelledError:
            taint = True
            _emit(
                _error_response(
                    ErrorCode.TIMEOUT,
                    f"Skill '{spec.name}' was cancelled",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=used_lease_id,
            )
            raise
        except Exception as exc:  # noqa: BLE001 - mask internal exceptions at connector edge
            taint = True
            logger.warning(
                "Unhandled executor error for skill '%s': %s",
                spec.name,
                type(exc).__name__,
            )
            return _emit(
                _error_response(
                    ErrorCode.TRANSIENT_NETWORK_ERROR,
                    f"Skill '{spec.name}' failed due to an internal execution error",
                    skill_id=spec.name,
                ),
                spec_obj=spec,
                used_lease_id=used_lease_id,
            )
        else:
            if result.error_code != ErrorCode.OK:
                taint = result.error_code in _TAINT_CODES
                retained_lease = lease.lease_id if (keep_pinned and not taint and lease) else None
                return _emit(
                    _error_response(
                        result.error_code,
                        result.message or f"Skill '{spec.name}' failed with {result.error_code}",
                        skill_id=result.skill_id or spec.name,
                        tier_used=result.tier_used,
                        retry_after_seconds=result.retry_after_seconds,
                        lease_id=retained_lease,
                    ),
                    spec_obj=spec,
                    used_lease_id=used_lease_id,
                )
            if result.data is not None:
                output_safety_err = _has_non_finite_or_too_deep(result.data)
                if output_safety_err is not None:
                    taint = True
                    return _emit(
                        _error_response(
                            ErrorCode.INVALID_SCHEMA,
                            f"Output {output_safety_err}",
                            skill_id=result.skill_id or spec.name,
                            tier_used=result.tier_used,
                        ),
                        spec_obj=spec,
                        used_lease_id=used_lease_id,
                    )
                try:
                    self._output_validators[spec.name].validate(result.data)
                except ValidationError as exc:
                    taint = True
                    return _emit(
                        _error_response(
                            ErrorCode.INVALID_SCHEMA,
                            f"Output {_format_validation_error(exc)}",
                            skill_id=result.skill_id or spec.name,
                            tier_used=result.tier_used,
                        ),
                        spec_obj=spec,
                        used_lease_id=used_lease_id,
                    )
            returned_lease_id = lease.lease_id if (keep_pinned and lease is not None) else None
            return _emit(
                ConnectorSkillResponse(
                    error_code=ErrorCode.OK,
                    data=result.data,
                    message=result.message,
                    provenance=result.provenance,
                    skill_id=result.skill_id or spec.name,
                    tier_used=result.tier_used,
                    retry_after_seconds=result.retry_after_seconds,
                    lease_id=returned_lease_id,
                ),
                spec_obj=spec,
                used_lease_id=used_lease_id,
            )
        finally:
            if lease is not None:
                with correlation_scope(corr_id, surface=resolved_surface, lease_id=used_lease_id):
                    await self._cleanup_lease(lease, keep_pinned=keep_pinned, taint=taint)


retry_after_header_value = _extract_retry_after_header

__all__ = [
    "ERROR_HTTP_STATUS",
    "LEASE_ID_ARG",
    "MAX_LEASE_ID_LEN",
    "MAX_RETRY_AFTER_SECONDS",
    "PIN_LEASE_ARG",
    "RELEASE_LEASE_TOOL_NAME",
    "ConnectorRuntime",
    "ConnectorSkillResponse",
    "HealthResponse",
    "LeaseCheckoutResult",
    "LeaseHandle",
    "LeaseManager",
    "ReleaseLeaseResponse",
    "SkillExecutor",
    "build_tool_input_schema",
    "build_tool_output_schema",
    "retry_after_header_value",
]
