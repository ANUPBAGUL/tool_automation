"""Deterministic IR-to-Python code emitter (template-driven, zero LLM calls)."""

from __future__ import annotations

import keyword
import math
import re

from tool_engine.compiler.ast_guard import validate_skill_source
from tool_engine.compiler.ir import FieldType, SkillIR
from tool_engine.contracts import ErrorCode, SkillResult

_TYPE_MAP: dict[FieldType, str] = {
    "str": "str",
    "int": "int",
    "float": "float",
    "bool": "bool",
    "str_or_none": "str | None",
    "int_or_none": "int | None",
    "float_or_none": "float | None",
    "bool_or_none": "bool | None",
}
_PARAM_TYPE_MAP: dict[str, str] = {
    "str": "str",
    "int": "int",
    "float": "float",
    "bool": "bool",
}
_PLACEHOLDER_RE = re.compile(r"\{([a-z][a-z0-9_]{0,63})\}")
_SAFE_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")
_SAFE_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_RESERVED_TIER0_PARAMS = frozenset({"base_url", "headers", "timeout_s"})
_RESERVED_TIER1_PARAMS = frozenset({"page", "base_url", "timeout_ms"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _pascal_name(skill_id: str) -> str:
    return "".join(part.capitalize() for part in skill_id.split("_") if part) + "Output"


def _render_url_expr(template: str) -> str:
    """Build a Python expression that safely URL-quotes every parameter placeholder."""
    parts: list[str] = []
    pos = 0
    for match in _PLACEHOLDER_RE.finditer(template):
        if match.start() > pos:
            parts.append(repr(template[pos : match.start()]))
        param_name = match.group(1)
        parts.append(f"quote(str({param_name}), safe='')")
        pos = match.end()
    if pos < len(template):
        parts.append(repr(template[pos:]))
    if not parts:
        return repr(template)
    return " + ".join(parts)


def _validate_emitter_safety(ir: SkillIR) -> SkillResult[str] | None:
    if keyword.iskeyword(ir.skill_id):
        return SkillResult[str](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"skill_id '{ir.skill_id}' is a Python keyword",
        )
    if not _SAFE_VERSION_RE.fullmatch(ir.version):
        return SkillResult[str](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Unsafe skill version string: {ir.version!r}",
        )
    reserved = _RESERVED_TIER0_PARAMS if ir.tier == 0 else _RESERVED_TIER1_PARAMS
    for p in ir.parameters:
        if keyword.iskeyword(p.name) or p.name in reserved:
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Parameter name '{p.name}' collides with keyword or reserved argument",
            )
        if isinstance(p.default, float) and not math.isfinite(p.default):
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Parameter '{p.name}' default must be finite",
            )
    for ext in ir.extractors:
        if keyword.iskeyword(ext.field_name):
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Field name '{ext.field_name}' is a Python keyword",
            )

    hosts_lower = {h.strip().lower().removesuffix(".") for h in ir.domain_allowlist}
    has_loopback = bool(hosts_lower & _LOOPBACK_HOSTS)
    has_non_loopback = bool(hosts_lower - _LOOPBACK_HOSTS)
    if has_loopback and has_non_loopback:
        return SkillResult[str](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="domain_allowlist must not mix loopback and non-loopback hosts",
        )

    if ir.http_step is not None:
        if not ir.http_step.url_template.startswith("/") or ir.http_step.url_template.startswith(
            "//"
        ):
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="http_step.url_template must be a root-relative path starting with '/'",
            )
        csrf = ir.http_step.requires_csrf_header
        if csrf is not None and not _SAFE_HEADER_NAME_RE.fullmatch(csrf):
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Invalid CSRF header name: {csrf!r}",
            )
    for step in ir.ui_steps:
        if step.url_template is not None and (
            not step.url_template.startswith("/") or step.url_template.startswith("//")
        ):
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="ui_step.url_template must be a root-relative path starting with '/'",
            )
    return None


def _emit_tier0_api(ir: SkillIR) -> str:
    assert ir.http_step is not None
    model_name = _pascal_name(ir.skill_id)
    hosts_literal = repr(ir.domain_allowlist)
    path_expr = _render_url_expr(ir.http_step.url_template)

    field_lines: list[str] = []
    for ext in ir.extractors:
        py_type = _TYPE_MAP[ext.field_type]
        if ext.required:
            field_lines.append(f"    {ext.field_name}: {py_type}")
        else:
            field_lines.append(f"    {ext.field_name}: {py_type} = None")

    extract_lines = [
        f"        {ext.field_name!r}: payload.get({ext.selector_or_key!r}),"
        for ext in ir.extractors
    ]

    param_sig_parts: list[str] = ["base_url: str"]
    for p in ir.parameters:
        p_type = _PARAM_TYPE_MAP[p.param_type]
        if p.required:
            param_sig_parts.append(f"{p.name}: {p_type}")
        else:
            param_sig_parts.append(f"{p.name}: {p_type} | None = {p.default!r}")
    param_sig_parts.append("headers: Mapping[str, str] | None = None")
    param_sig_parts.append("timeout_s: float = 10.0")
    sig_str = ",\n    ".join(param_sig_parts)

    allow_local = all(
        h.strip().lower().removesuffix(".") in _LOOPBACK_HOSTS for h in ir.domain_allowlist
    )
    csrf_header = ir.http_step.requires_csrf_header
    if csrf_header:
        csrf_msg = f"Missing or blank required CSRF header {csrf_header}"
        csrf_check_block = (
            "    req_headers = dict(headers) if headers else {}\n"
            f"    if not any(k.lower() == {csrf_header.lower()!r} and v.strip() "
            "for k, v in req_headers.items()):\n"
            f"        return SkillResult[{model_name}](\n"
            "            error_code=ErrorCode.AUTH_EXPIRED,\n"
            f"            message={csrf_msg!r},\n"
            f"            skill_id={ir.skill_id!r},\n"
            "            tier_used=0,\n"
            "        )\n"
        )
    else:
        csrf_check_block = "    req_headers = dict(headers) if headers else {}\n"

    return f'''"""Auto-generated Tier 0 skill: {ir.skill_id} (v{ir.version})."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from json import loads
from math import isfinite
from urllib.parse import quote, urlsplit

from httpx import AsyncClient, HTTPError, TimeoutException
from pydantic import BaseModel, ConfigDict, ValidationError

from tool_engine.contracts import ErrorCode, Provenance, SkillResult
from tool_engine.security import (
    UrlPolicy,
    redact_url,
    validate_outbound_url_async,
    validate_redirect_hop_async,
)

SKILL_ID = {ir.skill_id!r}
SKILL_VERSION = {ir.version!r}
EXPECTED_STATUS = {ir.http_step.expected_status}
MAX_RESPONSE_BYTES = 2097152
URL_POLICY = UrlPolicy(
    allowed_hosts={hosts_literal},
    allow_http_localhost={allow_local!r},
)


class {model_name}(BaseModel):
    """Strict output schema for {ir.skill_id}."""

    model_config = ConfigDict(extra="ignore", frozen=True, strict=True)

{chr(10).join(field_lines)}


async def {ir.skill_id}(
    *,
    {sig_str},
) -> SkillResult[{model_name}]:
    """Execute compiled zero-token Tier 0 API skill."""
    if not isfinite(timeout_s) or timeout_s <= 0.0 or timeout_s > 120.0:
        return SkillResult[{model_name}](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="timeout_s must be finite and between 0 (exclusive) and 120",
            skill_id=SKILL_ID,
            tier_used=0,
        )
    base_parts = urlsplit(base_url.strip())
    if base_parts.scheme not in {{"http", "https"}} or not base_parts.netloc:
        return SkillResult[{model_name}](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="Invalid base_url scheme or host",
            skill_id=SKILL_ID,
            tier_used=0,
        )
    if base_parts.path not in {{"", "/"}} or base_parts.query or base_parts.fragment:
        return SkillResult[{model_name}](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="base_url must contain only scheme and host[:port]",
            skill_id=SKILL_ID,
            tier_used=0,
        )

    target_url = base_url.strip().rstrip("/") + ({path_expr})
    check = await validate_outbound_url_async(target_url, URL_POLICY, resolve_dns=True)
    if check.error_code != ErrorCode.OK or check.data is None:
        return SkillResult[{model_name}](
            error_code=check.error_code,
            message=check.message or "Blocked by outbound URL policy",
            skill_id=SKILL_ID,
            tier_used=0,
        )

{csrf_check_block}    current_url = check.data
    status_code = 0
    resp_headers: Mapping[str, str] = {{}}
    body_bytes = bytearray()
    try:
        async with AsyncClient(
            follow_redirects=False,
            timeout=timeout_s,
            trust_env=False,
            verify=True,
        ) as client:
            for hop in range(URL_POLICY.max_redirects + 1):
                async with client.stream(
                    {ir.http_step.method!r},
                    current_url,
                    headers=req_headers,
                ) as resp:
                    status_code = resp.status_code
                    resp_headers = resp.headers
                    if status_code in {{301, 302, 303, 307, 308}}:
                        loc = resp.headers.get("location", "")
                        hop_check = await validate_redirect_hop_async(
                            current_url,
                            loc,
                            URL_POLICY,
                            hop_index=hop,
                            resolve_dns=True,
                        )
                        if hop_check.error_code != ErrorCode.OK or hop_check.data is None:
                            return SkillResult[{model_name}](
                                error_code=hop_check.error_code,
                                message=hop_check.message or "Redirect blocked",
                                skill_id=SKILL_ID,
                                tier_used=0,
                            )
                        old_parts = urlsplit(current_url)
                        new_parts = urlsplit(hop_check.data)
                        if (old_parts.scheme, old_parts.netloc) != (
                            new_parts.scheme,
                            new_parts.netloc,
                        ):
                            req_headers = {{
                                k: v
                                for k, v in req_headers.items()
                                if k.lower()
                                not in {{
                                    "authorization",
                                    "cookie",
                                    "x-csrf-token",
                                    "x-xsrf-token",
                                }}
                            }}
                        current_url = hop_check.data
                        continue
                    async for chunk in resp.aiter_bytes():
                        body_bytes.extend(chunk)
                        if len(body_bytes) > MAX_RESPONSE_BYTES:
                            return SkillResult[{model_name}](
                                error_code=ErrorCode.INVALID_SCHEMA,
                                message="Response exceeded max byte cap",
                                skill_id=SKILL_ID,
                                tier_used=0,
                            )
                    break
    except TimeoutException:
        return SkillResult[{model_name}](
            error_code=ErrorCode.TIMEOUT,
            message=f"Request timed out after {{timeout_s}}s",
            skill_id=SKILL_ID,
            tier_used=0,
        )
    except HTTPError:
        return SkillResult[{model_name}](
            error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
            message="HTTP transport error",
            skill_id=SKILL_ID,
            tier_used=0,
        )

    if status_code == 401:
        return SkillResult[{model_name}](
            error_code=ErrorCode.AUTH_EXPIRED,
            message="Upstream returned HTTP 401",
            skill_id=SKILL_ID,
            tier_used=0,
        )
    if status_code == 429:
        raw_retry = resp_headers.get("retry-after")
        retry_after: float | None = None
        if raw_retry:
            try:
                parsed_retry = float(raw_retry.strip())
                if isfinite(parsed_retry) and parsed_retry >= 0.0:
                    retry_after = min(parsed_retry, 3600.0)
            except ValueError:
                retry_after = None
        return SkillResult[{model_name}](
            error_code=ErrorCode.RATE_LIMITED,
            message="Upstream returned HTTP 429",
            retry_after_seconds=retry_after,
            skill_id=SKILL_ID,
            tier_used=0,
        )
    if status_code >= 500:
        return SkillResult[{model_name}](
            error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
            message=f"Upstream returned HTTP {{status_code}}",
            skill_id=SKILL_ID,
            tier_used=0,
        )
    if status_code != EXPECTED_STATUS:
        return SkillResult[{model_name}](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message=f"Expected HTTP {{EXPECTED_STATUS}}, got {{status_code}}",
            skill_id=SKILL_ID,
            tier_used=0,
        )

    try:
        payload = loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return SkillResult[{model_name}](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="Response body was not valid JSON",
            skill_id=SKILL_ID,
            tier_used=0,
        )
    if not isinstance(payload, Mapping):
        return SkillResult[{model_name}](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="Expected JSON object response",
            skill_id=SKILL_ID,
            tier_used=0,
        )

    extracted: dict[str, object] = {{
{chr(10).join(extract_lines)}
    }}
    try:
        data = {model_name}.model_validate(extracted)
    except ValidationError as exc:
        return SkillResult[{model_name}](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Output validation failed: {{exc.errors()[0]['msg']}}",
            skill_id=SKILL_ID,
            tier_used=0,
        )

    prov = Provenance(
        source_url=redact_url(current_url),
        fetched_at=datetime.now(tz=UTC),
        tier_used=0,
        extraction_mode="api",
        schema_version=SKILL_VERSION,
        cache_hit=False,
        mode=str(payload["mode"]) if isinstance(payload.get("mode"), str) else None,
    )
    return SkillResult[{model_name}](
        error_code=ErrorCode.OK,
        data=data,
        provenance=prov,
        skill_id=SKILL_ID,
        tier_used=0,
    )
'''


def _emit_tier1_ui(ir: SkillIR) -> str:
    hosts_literal = repr(ir.domain_allowlist)
    allow_local = all(
        h.strip().lower().removesuffix(".") in _LOOPBACK_HOSTS for h in ir.domain_allowlist
    )

    param_sig_parts: list[str] = ["page: Page", "base_url: str"]
    for p in ir.parameters:
        p_type = _PARAM_TYPE_MAP[p.param_type]
        if p.required:
            param_sig_parts.append(f"{p.name}: {p_type}")
        else:
            param_sig_parts.append(f"{p.name}: {p_type} | None = {p.default!r}")
    param_sig_parts.append("timeout_ms: int = 10000")
    sig_str = ",\n    ".join(param_sig_parts)

    step_lines: list[str] = []
    for step in ir.ui_steps:
        if step.action_kind == "navigate" and step.url_template is not None:
            path_expr = _render_url_expr(step.url_template)
            step_lines.append(f'        target_url = base_url.strip().rstrip("/") + ({path_expr})')
            step_lines.append(
                "        check = await validate_outbound_url_async("
                "target_url, URL_POLICY, resolve_dns=True)"
            )
            step_lines.append("        if check.error_code != ErrorCode.OK or check.data is None:")
            step_lines.append(
                "            return SkillResult[str]("
                "error_code=check.error_code, message=check.message or 'Blocked URL', "
                "skill_id=SKILL_ID, tier_used=1)"
            )
            step_lines.append(
                '        await page.goto(check.data, wait_until="domcontentloaded", '
                "timeout=timeout_ms)"
            )
            step_lines.append(
                "        landed = await validate_outbound_url_async("
                "page.url, URL_POLICY, resolve_dns=True)"
            )
            step_lines.append("        if landed.error_code != ErrorCode.OK:")
            step_lines.append(
                "            return SkillResult[str]("
                "error_code=landed.error_code, message='Landed off allowlist', "
                "skill_id=SKILL_ID, tier_used=1)"
            )
        elif step.locator is not None:
            loc = step.locator
            step_lines.append("        _target: Page | Locator | FrameLocator = page")
            for frame_sel in loc.frame_chain:
                step_lines.append(f"        _target = _target.frame_locator({frame_sel!r})")
            if loc.strategy == "role" and loc.name is not None:
                loc_expr = (
                    f"_target.get_by_role({loc.value!r}, name={loc.name!r}, exact={loc.exact!r})"
                )
            elif loc.strategy == "role":
                loc_expr = f"_target.get_by_role({loc.value!r})"
            elif loc.strategy == "placeholder":
                loc_expr = f"_target.get_by_placeholder({loc.value!r}, exact={loc.exact!r})"
            elif loc.strategy == "test_id":
                loc_expr = f"_target.get_by_test_id({loc.value!r})"
            elif loc.strategy == "label":
                loc_expr = f"_target.get_by_label({loc.value!r}, exact={loc.exact!r})"
            elif loc.strategy == "text":
                loc_expr = f"_target.get_by_text({loc.value!r}, exact={loc.exact!r})"
            else:
                loc_expr = f"_target.locator({loc.value!r})"
            if step.action_kind == "click":
                step_lines.append(f"        await {loc_expr}.click(timeout=timeout_ms)")
                step_lines.append(
                    "        landed = await validate_outbound_url_async("
                    "page.url, URL_POLICY, resolve_dns=True)"
                )
                step_lines.append("        if landed.error_code != ErrorCode.OK:")
                step_lines.append(
                    "            return SkillResult[str]("
                    "error_code=landed.error_code, message='Click landed off allowlist', "
                    "skill_id=SKILL_ID, tier_used=1)"
                )
            else:
                step_lines.append(
                    f'        await {loc_expr}.wait_for(state="visible", timeout=timeout_ms)'
                )

    return f'''"""Auto-generated Tier 1 skill: {ir.skill_id} (v{ir.version})."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import quote

from playwright.async_api import Error, FrameLocator, Locator, Page, TimeoutError

from tool_engine.contracts import ErrorCode, Provenance, SkillResult
from tool_engine.security import UrlPolicy, redact_url, validate_outbound_url_async

SKILL_ID = {ir.skill_id!r}
SKILL_VERSION = {ir.version!r}
URL_POLICY = UrlPolicy(
    allowed_hosts={hosts_literal},
    allow_http_localhost={allow_local!r},
)


async def {ir.skill_id}(
    *,
    {sig_str},
) -> SkillResult[str]:
    """Execute compiled zero-token Tier 1 UI skill."""
    if timeout_ms <= 0 or timeout_ms > 60000:
        return SkillResult[str](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="timeout_ms must be between 1 and 60000",
            skill_id=SKILL_ID,
            tier_used=1,
        )
    try:
{chr(10).join(step_lines)}
    except TimeoutError:
        return SkillResult[str](
            error_code=ErrorCode.TIMEOUT,
            message=f"UI skill timed out after {{timeout_ms}}ms",
            skill_id=SKILL_ID,
            tier_used=1,
        )
    except Error:
        return SkillResult[str](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message="UI skill Playwright error",
            skill_id=SKILL_ID,
            tier_used=1,
        )

    prov = Provenance(
        source_url=redact_url(page.url),
        fetched_at=datetime.now(tz=UTC),
        tier_used=1,
        extraction_mode="ui_script",
        schema_version=SKILL_VERSION,
        cache_hit=False,
    )
    return SkillResult[str](
        error_code=ErrorCode.OK,
        data=redact_url(page.url),
        provenance=prov,
        skill_id=SKILL_ID,
        tier_used=1,
    )
'''


def emit_skill_source(ir: SkillIR) -> SkillResult[str]:
    """Emit AST-validated zero-token Python source code for a validated ``SkillIR``."""
    safety_err = _validate_emitter_safety(ir)
    if safety_err is not None:
        return safety_err

    if ir.tier == 0 and ir.extraction_mode == "api":
        source = _emit_tier0_api(ir)
    elif ir.tier == 1 and ir.extraction_mode == "ui_script":
        source = _emit_tier1_ui(ir)
    else:
        return SkillResult[str](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=(
                f"Emitter v0.1 does not yet support tier={ir.tier}, "
                f"extraction_mode='{ir.extraction_mode}'"
            ),
        )

    report = validate_skill_source(source, tier=ir.tier, expected_func=ir.skill_id)
    if not report.ok:
        return SkillResult[str](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Emitted code failed AST lint gate: {'; '.join(report.violations)}",
        )
    return SkillResult[str](error_code=ErrorCode.OK, data=source)
