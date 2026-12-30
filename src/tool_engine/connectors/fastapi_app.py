"""FastAPI/OpenAPI generator backed by a single ``CapabilityManifest``.

Maps every canonical ``ErrorCode`` to its exact HTTP status code and attaches
``Retry-After`` on ``RATE_LIMITED`` responses when known.
"""

from __future__ import annotations

import json
from typing import Annotated, Any

from fastapi import FastAPI, Path, Query, Request
from fastapi.responses import JSONResponse

from tool_engine.connectors.base import (
    ERROR_HTTP_STATUS,
    MAX_LEASE_ID_LEN,
    ConnectorRuntime,
    ConnectorSkillResponse,
    HealthResponse,
    ReleaseLeaseResponse,
    build_tool_input_schema,
    build_tool_output_schema,
    retry_after_header_value,
)
from tool_engine.contracts import CapabilityManifest, ErrorCode, ExportedSkillSpec
from tool_engine.telemetry import new_correlation_id, validate_correlation_id

DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB


def _build_error_responses_spec() -> dict[int | str, dict[str, Any]]:
    return {
        401: {"model": ConnectorSkillResponse, "description": "AUTH_EXPIRED"},
        403: {"model": ConnectorSkillResponse, "description": "SCOPE_VIOLATION"},
        413: {"model": ConnectorSkillResponse, "description": "Payload exceeds max body size"},
        422: {"model": ConnectorSkillResponse, "description": "INVALID_SCHEMA"},
        429: {"model": ConnectorSkillResponse, "description": "RATE_LIMITED"},
        502: {
            "model": ConnectorSkillResponse,
            "description": "UI_DRIFT_DETECTED or CANARY_FAILED",
        },
        503: {"model": ConnectorSkillResponse, "description": "TRANSIENT_NETWORK_ERROR"},
        504: {"model": ConnectorSkillResponse, "description": "TIMEOUT"},
    }


def _to_json_response(
    result: ConnectorSkillResponse,
    *,
    status_override: int | None = None,
    correlation_id: str | None = None,
) -> JSONResponse:
    status_code = (
        status_override if status_override is not None else ERROR_HTTP_STATUS[result.error_code]
    )
    headers: dict[str, str] = {}
    if correlation_id is not None:
        headers["X-Correlation-ID"] = correlation_id
    if result.error_code == ErrorCode.RATE_LIMITED:
        retry_after = retry_after_header_value(result.retry_after_seconds)
        if retry_after is not None:
            headers["Retry-After"] = retry_after
    return JSONResponse(
        status_code=status_code,
        content=result.model_dump(mode="json", exclude_none=True),
        headers=headers,
    )


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes | None:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                return None
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _make_skill_endpoint(
    runtime: ConnectorRuntime,
    spec: ExportedSkillSpec,
    *,
    max_request_body_bytes: int,
) -> Any:
    async def endpoint(request: Request) -> JSONResponse:
        body_bytes = await _read_bounded_body(request, max_request_body_bytes)
        if body_bytes is None:
            too_big = ConnectorSkillResponse(
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Request body exceeds maximum size of {max_request_body_bytes} bytes",
                skill_id=spec.name,
            )
            return _to_json_response(too_big, status_override=413)
        try:
            parsed: object = (
                json.loads(body_bytes, parse_constant=_reject_non_finite) if body_bytes else {}
            )
        except (ValueError, UnicodeDecodeError, RecursionError):
            bad = ConnectorSkillResponse(
                error_code=ErrorCode.INVALID_SCHEMA,
                message="Request body must be valid UTF-8 JSON within nesting limits",
                skill_id=spec.name,
            )
            return _to_json_response(bad)

        if not isinstance(parsed, dict):
            bad = ConnectorSkillResponse(
                error_code=ErrorCode.INVALID_SCHEMA,
                message="Request body must be a JSON object",
                skill_id=spec.name,
            )
            return _to_json_response(bad)

        raw_corr = request.headers.get("x-correlation-id")
        if raw_corr is not None:
            try:
                corr_id = validate_correlation_id(raw_corr)
            except ValueError as exc:
                bad_corr = ConnectorSkillResponse(
                    error_code=ErrorCode.INVALID_SCHEMA,
                    message=str(exc),
                    skill_id=spec.name,
                )
                return _to_json_response(bad_corr)
        else:
            corr_id = new_correlation_id()
        result = await runtime.invoke(
            spec.name,
            parsed,
            correlation_id=corr_id,
            surface="fastapi",
        )
        return _to_json_response(result, correlation_id=corr_id)

    return endpoint


def build_fastapi_app(
    runtime: ConnectorRuntime,
    *,
    title: str | None = None,
    description: str | None = None,
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
) -> FastAPI:
    """Generate a typed FastAPI/OpenAPI service from ``runtime.manifest``."""
    if max_request_body_bytes <= 0:
        raise ValueError("max_request_body_bytes must be positive")
    manifest = runtime.manifest
    app = FastAPI(
        title=title or f"{manifest.organism_id} Tool API",
        version=manifest.manifest_version,
        description=description
        or f"Single-manifest REST connector for organism '{manifest.organism_id}'.",
    )

    @app.get("/health", response_model=HealthResponse, tags=["meta"])
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            organism_id=manifest.organism_id,
            manifest_version=manifest.manifest_version,
            skill_count=len(manifest.skills),
        )

    @app.get("/manifest", response_model=CapabilityManifest, tags=["meta"])
    async def get_manifest() -> CapabilityManifest:
        return manifest

    error_responses = _build_error_responses_spec()
    for spec in runtime.list_skills():
        input_schema = build_tool_input_schema(
            spec,
            include_lease_args=runtime.allow_pinned_leases,
        )
        output_schema = build_tool_output_schema(spec)
        app.add_api_route(
            f"/skills/{spec.name}",
            _make_skill_endpoint(
                runtime,
                spec,
                max_request_body_bytes=max_request_body_bytes,
            ),
            methods=["POST"],
            operation_id=spec.name,
            summary=spec.name.replace("_", " ").title(),
            description=spec.description,
            tags=[manifest.organism_id],
            response_model=ConnectorSkillResponse,
            responses=error_responses,
            openapi_extra={
                "requestBody": {
                    "required": True,
                    "content": {"application/json": {"schema": input_schema}},
                },
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {"application/json": {"schema": output_schema}},
                    }
                },
            },
        )

    if runtime.allow_pinned_leases:
        release_responses: dict[int | str, dict[str, Any]] = {
            422: {"model": ReleaseLeaseResponse, "description": "INVALID_SCHEMA"},
            503: {"model": ReleaseLeaseResponse, "description": "TRANSIENT_NETWORK_ERROR"},
            504: {"model": ReleaseLeaseResponse, "description": "TIMEOUT"},
        }

        @app.post(
            "/leases/{lease_id}/release",
            response_model=ReleaseLeaseResponse,
            responses=release_responses,
            tags=["leases"],
        )
        async def release_lease(
            lease_id: Annotated[str, Path(min_length=1, max_length=MAX_LEASE_ID_LEN)],
            taint: Annotated[bool, Query()] = False,
        ) -> JSONResponse:
            released = await runtime.release_lease(lease_id, taint=taint)
            status_code = ERROR_HTTP_STATUS[released.error_code]
            return JSONResponse(
                status_code=status_code,
                content=released.model_dump(mode="json", exclude_none=True),
            )

    return app


__all__ = ["DEFAULT_MAX_REQUEST_BODY_BYTES", "build_fastapi_app"]
