"""Simple deterministic multi-sample differ producing typed ``SkillIR`` blueprints.

Per plan.md Decision #5: keep deterministic diffing intentionally simple
(URL template matching + JSON key/type intersection + obvious math invariants).
An optional offline ``IRProposer`` protocol lets an LLM propose IR once at
compile time while deterministic validation and canary checks remain the gate.

Hard boundary: imports ``DemoBundle`` strictly from ``tool_engine.discovery.models``
(zero transitive Playwright dependency).
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Protocol

from pydantic import ValidationError

from tool_engine.compiler.ir import (
    FieldExtractor,
    FieldType,
    HttpStepIR,
    InvariantSpec,
    ParamSpec,
    SkillIR,
    UiStepIR,
    extract_template_placeholders,
)
from tool_engine.contracts import (
    ActionClass,
    CanaryCase,
    CapturedRequestResponse,
    ErrorCode,
    SkillResult,
)
from tool_engine.discovery.models import DemoBundle

_VALID_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CSRF_HEADER_NAMES = frozenset({"x-csrf-token", "x-xsrf-token"})
_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class IRProposer(Protocol):
    """Optional offline compiler hook allowing an LLM to propose a ``SkillIR``."""

    def propose_ir(
        self,
        bundles: Sequence[DemoBundle],
        *,
        skill_id: str,
        version: str,
    ) -> SkillResult[SkillIR]: ...


def _reject_non_finite(token: str) -> object:
    raise ValueError(f"Non-finite JSON constant forbidden: {token}")


def _infer_scalar_kind(value: object) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        if not math.isfinite(value):
            return "other"
        return "float"
    if isinstance(value, str):
        return "str"
    return "other"


def _merge_field_type(
    observed_kinds: set[str],
    *,
    present_in_all: bool,
) -> FieldType | LiteralError:
    has_none = "none" in observed_kinds or not present_in_all
    non_none = observed_kinds - {"none"}
    if not non_none:
        return "skip"
    if "other" in non_none:
        return "skip"
    if non_none == {"bool"}:
        return "bool_or_none" if has_none else "bool"
    if non_none == {"int"}:
        return "int_or_none" if has_none else "int"
    if non_none <= {"int", "float"}:
        return "float_or_none" if has_none else "float"
    if non_none == {"str"}:
        return "str_or_none" if has_none else "str"
    return "conflict"


LiteralError = str


def _bind_template_placeholders(
    url_template: str,
    parameters: Sequence[ParamSpec],
) -> str | SkillResult[SkillIR]:
    placeholders = sorted(
        extract_template_placeholders(url_template),
        key=lambda p: (0 if p.startswith("param_") else 1, p),
    )
    if not placeholders:
        return url_template
    if len(placeholders) > len(parameters):
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=(
                f"url_template '{url_template}' has {len(placeholders)} placeholders "
                f"but only {len(parameters)} confirmed parameters"
            ),
        )
    bound = url_template
    for placeholder, param in zip(placeholders, parameters, strict=False):
        if placeholder in {p.name for p in parameters}:
            continue
        bound = bound.replace(f"{{{placeholder}}}", f"{{{param.name}}}")
    return bound


def _intersect_allowlists(bundles: Sequence[DemoBundle]) -> tuple[str, ...] | SkillResult[SkillIR]:
    common = {h.strip().lower().removesuffix(".") for h in bundles[0].domain_allowlist}
    for bundle in bundles[1:]:
        common &= {h.strip().lower().removesuffix(".") for h in bundle.domain_allowlist}
    if not common:
        return SkillResult[SkillIR](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="DemoBundles have disjoint domain_allowlist entries",
        )
    return tuple(sorted(common))


def _build_parameters_and_canaries(
    bundles: Sequence[DemoBundle],
) -> tuple[tuple[ParamSpec, ...], tuple[CanaryCase, ...]] | SkillResult[SkillIR]:
    param_defs: dict[str, ParamSpec] = {}
    expected_param_names: frozenset[str] | None = None
    seen_bundle_ids: set[str] = set()
    canary_cases: list[CanaryCase] = []
    seen_inputs: set[str] = set()

    for bundle in bundles:
        if bundle.bundle_id in seen_bundle_ids:
            return SkillResult[SkillIR](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Duplicate bundle_id '{bundle.bundle_id}' across samples",
            )
        seen_bundle_ids.add(bundle.bundle_id)

        if bundle.confirmation is None or not bundle.confirmation.parameters:
            return SkillResult[SkillIR](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Bundle '{bundle.bundle_id}' lacks confirmed parameter labels",
            )

        current_names = frozenset(p.name for p in bundle.confirmation.parameters)
        if expected_param_names is None:
            expected_param_names = current_names
        elif current_names != expected_param_names:
            return SkillResult[SkillIR](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=(
                    f"Bundle '{bundle.bundle_id}' parameter names {sorted(current_names)} "
                    f"do not match {sorted(expected_param_names)}"
                ),
            )

        inputs: dict[str, object] = {}
        for p in bundle.confirmation.parameters:
            inputs[p.name] = p.sample_value
            if p.name not in param_defs:
                param_defs[p.name] = ParamSpec(name=p.name, description=p.description)
        canonical = json.dumps(inputs, sort_keys=True, separators=(",", ":"))
        seen_inputs.add(canonical)
        canary_cases.append(
            CanaryCase(
                case_id=bundle.bundle_id,
                inputs=inputs,
                expected_checks=("schema_valid",),
            )
        )

    if len(seen_inputs) < 2:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="Multi-sample diffing requires at least 2 distinct parameter sample sets",
        )
    return tuple(param_defs.values()), tuple(canary_cases)


def _extract_json_samples(
    bundles: Sequence[DemoBundle],
) -> tuple[list[dict[str, tuple[CapturedRequestResponse, dict[str, object]]]], list[str]]:
    per_bundle: list[dict[str, tuple[CapturedRequestResponse, dict[str, object]]]] = []
    warnings: list[str] = []
    for bundle in bundles:
        found: dict[str, tuple[CapturedRequestResponse, dict[str, object]]] = {}
        for ev in bundle.events:
            for net in ev.network_events:
                if (
                    net.method != "GET"
                    or net.status_code != 200
                    or not net.content_type
                    or "json" not in net.content_type.lower()
                    or not net.body_sample
                ):
                    continue
                try:
                    parsed = json.loads(net.body_sample, parse_constant=_reject_non_finite)
                except ValueError:
                    warnings.append(
                        f"Bundle '{bundle.bundle_id}' had unparseable/truncated JSON "
                        f"for '{net.url_template}'"
                    )
                    continue
                if isinstance(parsed, Mapping):
                    if net.url_template in found:
                        existing_body = found[net.url_template][0].body_sample
                        if existing_body != net.body_sample:
                            warnings.append(
                                f"Bundle '{bundle.bundle_id}' had conflicting captures "
                                f"for '{net.url_template}'"
                            )
                            continue
                    found[net.url_template] = (net, {str(k): v for k, v in parsed.items()})
        per_bundle.append(found)
    return per_bundle, warnings


def _infer_csrf_header(
    events: Sequence[CapturedRequestResponse],
) -> tuple[str | None, bool]:
    per_sample: list[str | None] = []
    for ev in events:
        found_header: str | None = None
        for header in ev.header_names:
            if header.lower() in _CSRF_HEADER_NAMES:
                found_header = header
                break
        per_sample.append(found_header)
    lowered = {h.lower() if h else None for h in per_sample}
    if len(lowered) > 1:
        return None, True  # inconsistent across samples
    return per_sample[0], False


def _synthesize_invariants(
    extractors: Sequence[FieldExtractor],
    samples: Sequence[Mapping[str, object]],
) -> tuple[InvariantSpec, ...]:
    invariants: list[InvariantSpec] = []
    required_fields = tuple(e.field_name for e in extractors if e.required)
    if required_fields:
        invariants.append(
            InvariantSpec(
                invariant_id="required_keys_present",
                kind="required_keys",
                fields=required_fields,
            )
        )

    positive_fields: list[str] = []
    non_empty_fields: list[str] = []
    for ext in extractors:
        if not ext.required:
            continue
        if ext.field_type in {"int", "float"}:
            vals = [s.get(ext.field_name) for s in samples]
            if all(
                isinstance(v, (int, float))
                and not isinstance(v, bool)
                and math.isfinite(float(v))
                and float(v) > 0.0
                for v in vals
            ):
                positive_fields.append(ext.field_name)
        elif ext.field_type == "str":
            vals = [s.get(ext.field_name) for s in samples]
            if all(isinstance(v, str) and bool(v.strip()) for v in vals):
                non_empty_fields.append(ext.field_name)

    if positive_fields:
        invariants.append(
            InvariantSpec(
                invariant_id="positive_numeric_fields",
                kind="positive_float",
                fields=tuple(positive_fields),
            )
        )
    if non_empty_fields:
        invariants.append(
            InvariantSpec(
                invariant_id="non_empty_string_fields",
                kind="non_empty",
                fields=tuple(non_empty_fields),
            )
        )

    by_name = {e.field_name: e for e in extractors}
    if all(
        name in by_name and by_name[name].field_type in {"int", "float"}
        for name in ("pe_ratio", "price", "eps")
    ):
        matches_all = True
        for sample in samples:
            pe = sample.get("pe_ratio")
            price = sample.get("price")
            eps = sample.get("eps")
            if (
                not isinstance(pe, (int, float))
                or isinstance(pe, bool)
                or not isinstance(price, (int, float))
                or isinstance(price, bool)
                or not isinstance(eps, (int, float))
                or isinstance(eps, bool)
                or not (math.isfinite(pe) and math.isfinite(price) and math.isfinite(eps))
                or eps == 0
            ):
                matches_all = False
                break
            expected_pe = price / eps
            if abs(pe - expected_pe) / max(abs(expected_pe), 1e-6) > 0.05:
                matches_all = False
                break
        if matches_all:
            invariants.append(
                InvariantSpec(
                    invariant_id="pe_equals_price_over_eps",
                    kind="ratio_matches",
                    fields=("pe_ratio", "price", "eps"),
                    tolerance=0.05,
                )
            )
    return tuple(invariants)


def _infer_ui_steps(
    bundles: Sequence[DemoBundle],
    parameters: Sequence[ParamSpec],
) -> tuple[UiStepIR, ...] | SkillResult[SkillIR]:
    per_bundle_routes = [b.events[0].canonical_route for b in bundles]
    if len(set(per_bundle_routes)) != 1:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="DemoBundles start on inconsistent canonical routes for Tier 1 compilation",
        )
    bound_route = _bind_template_placeholders(per_bundle_routes[0], parameters)
    if isinstance(bound_route, SkillResult):
        return bound_route

    per_bundle_clicks: list[list[tuple[str, str, str | None]]] = []
    click_lookup: dict[tuple[str, str, str | None], UiStepIR] = {}
    for bundle in bundles:
        clicks: list[tuple[str, str, str | None]] = []
        for ev in bundle.events:
            if ev.action_class == ActionClass.PERSISTENT_SIDE_EFFECT:
                return SkillResult[SkillIR](
                    error_code=ErrorCode.SCOPE_VIOLATION,
                    message="Refusing to compile PERSISTENT_SIDE_EFFECT step",
                )
            if ev.action_class == ActionClass.REVERSIBLE_UI and ev.locator_candidates:
                loc = ev.locator_candidates[0]
                key: tuple[str, str, str | None] = (str(loc.strategy), loc.value, loc.name)
                clicks.append(key)
                click_lookup[key] = UiStepIR(action_kind="click", locator=loc)
        per_bundle_clicks.append(clicks)

    common_clicks = [
        key for key in per_bundle_clicks[0] if all(key in c for c in per_bundle_clicks)
    ]
    steps: list[UiStepIR] = [UiStepIR(action_kind="navigate", url_template=bound_route)]
    for key in common_clicks:
        steps.append(click_lookup[key])
    return tuple(steps)


def _validate_proposed_ir(
    res: SkillResult[SkillIR],
    *,
    expected_skill_id: str,
    expected_version: str,
    expected_app_id: str,
    allowed_domains: tuple[str, ...],
    expected_canaries: tuple[CanaryCase, ...],
) -> SkillResult[SkillIR]:
    if res.error_code != ErrorCode.OK:
        return res
    if res.data is None:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="IRProposer returned OK without a SkillIR payload",
        )
    try:
        ir = SkillIR.model_validate(res.data.model_dump())
    except ValidationError as exc:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"IRProposer returned invalid SkillIR: {exc.errors()[0]['msg']}",
        )
    if ir.skill_id != expected_skill_id or ir.version != expected_version:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="IRProposer tampered with skill_id or version",
        )
    if ir.app_id != expected_app_id:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="IRProposer tampered with app_id",
        )
    proposed_hosts = {h.strip().lower().removesuffix(".") for h in ir.domain_allowlist}
    if not proposed_hosts <= set(allowed_domains):
        return SkillResult[SkillIR](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="IRProposer expanded domain_allowlist outside confirmed bundle scope",
        )
    if ir.http_step is not None and ir.read_only and ir.http_step.method not in _SAFE_HTTP_METHODS:
        return SkillResult[SkillIR](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="IRProposer produced read_only skill with mutating HTTP method",
        )
    expected_input_set = {
        json.dumps(c.inputs, sort_keys=True, separators=(",", ":")) for c in expected_canaries
    }
    proposed_input_set = {
        json.dumps(c.inputs, sort_keys=True, separators=(",", ":")) for c in ir.canary_cases
    }
    if not proposed_input_set <= expected_input_set:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="IRProposer fabricated canary inputs outside confirmed DemoBundles",
        )
    return SkillResult[SkillIR](error_code=ErrorCode.OK, data=ir)


def diff_bundles(
    bundles: Sequence[DemoBundle],
    *,
    skill_id: str,
    version: str = "1.0.0",
    proposer: IRProposer | None = None,
) -> SkillResult[SkillIR]:
    """Diff 2+ confirmed ``DemoBundle`` samples into a validated ``SkillIR``."""
    if not _VALID_IDENT_RE.fullmatch(skill_id):
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Invalid skill_id identifier: '{skill_id}'",
        )
    if not version or not version.strip():
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="version must not be empty or blank",
        )
    if len(bundles) < 2:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="diff_bundles requires at least 2 distinct DemoBundles",
        )

    app_ids = {b.app_id for b in bundles}
    if len(app_ids) != 1:
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"All DemoBundles must share the same app_id (got {sorted(app_ids)})",
        )
    if any(not b.events for b in bundles):
        return SkillResult[SkillIR](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="All DemoBundles must contain at least one trace event",
        )

    allowlist_or_err = _intersect_allowlists(bundles)
    if isinstance(allowlist_or_err, SkillResult):
        return allowlist_or_err
    allowed_domains = allowlist_or_err

    params_or_err = _build_parameters_and_canaries(bundles)
    if isinstance(params_or_err, SkillResult):
        return params_or_err
    parameters, base_canaries = params_or_err

    first = bundles[0]
    json_maps, json_warnings = _extract_json_samples(bundles)
    common_templates = set(json_maps[0].keys())
    for mapping in json_maps[1:]:
        common_templates &= set(mapping.keys())

    # Prefer Tier 0 JSON API endpoints over UI scripts (order-independent ranking).
    ranked_templates = sorted(
        common_templates,
        key=lambda tpl: (-sum(len(m[tpl][1]) for m in json_maps), tpl),
    )
    for chosen_template in ranked_templates:
        bound_template = _bind_template_placeholders(chosen_template, parameters)
        if isinstance(bound_template, SkillResult):
            return bound_template

        matched_nets = [m[chosen_template][0] for m in json_maps]
        matched_objs = [m[chosen_template][1] for m in json_maps]

        csrf_header, csrf_conflict = _infer_csrf_header(matched_nets)
        if csrf_conflict:
            return SkillResult[SkillIR](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=f"Inconsistent CSRF headers across samples for '{chosen_template}'",
            )

        all_keys: list[str] = []
        seen_keys: set[str] = set()
        for obj in matched_objs:
            for k in sorted(obj.keys()):
                if k not in seen_keys and _VALID_IDENT_RE.fullmatch(k):
                    seen_keys.add(k)
                    all_keys.append(k)

        extractors: list[FieldExtractor] = []
        type_conflict_key: str | None = None
        for key in all_keys:
            present_in_all = all(key in obj and obj[key] is not None for obj in matched_objs)
            kinds = {_infer_scalar_kind(obj[key]) for obj in matched_objs if key in obj}
            merged = _merge_field_type(kinds, present_in_all=present_in_all)
            if merged == "conflict":
                type_conflict_key = key
                break
            if merged == "skip":
                continue
            extractors.append(
                FieldExtractor(
                    field_name=key,
                    field_type=merged,  # type: ignore[arg-type]
                    source="json_key",
                    selector_or_key=key,
                    required=present_in_all,
                )
            )
        if type_conflict_key is not None:
            return SkillResult[SkillIR](
                error_code=ErrorCode.INVALID_SCHEMA,
                message=(
                    f"Incompatible field types across samples for key '{type_conflict_key}' "
                    f"in '{chosen_template}'"
                ),
            )

        if extractors:
            invariants = _synthesize_invariants(extractors, matched_objs)
            check_names = tuple(inv.invariant_id for inv in invariants) or ("schema_valid",)
            canaries = tuple(
                c.model_copy(update={"expected_checks": check_names}) for c in base_canaries
            )
            ir = SkillIR(
                skill_id=skill_id,
                version=version,
                app_id=first.app_id,
                domain_allowlist=allowed_domains,
                tier=0,
                extraction_mode="api",
                parameters=parameters,
                http_step=HttpStepIR(
                    method="GET",
                    url_template=bound_template,
                    requires_csrf_header=csrf_header,
                    expected_status=200,
                ),
                extractors=tuple(extractors),
                invariants=invariants,
                canary_cases=canaries,
            )
            return SkillResult[SkillIR](error_code=ErrorCode.OK, data=ir)

    # Optional offline LLM proposer when deterministic JSON API diffing isn't sufficient.
    if proposer is not None:
        raw_prop = proposer.propose_ir(bundles, skill_id=skill_id, version=version)
        return _validate_proposed_ir(
            raw_prop,
            expected_skill_id=skill_id,
            expected_version=version,
            expected_app_id=first.app_id,
            allowed_domains=allowed_domains,
            expected_canaries=base_canaries,
        )

    # Fall back deterministically to common Tier 1 semantic UI steps if recorded.
    ui_steps_or_err = _infer_ui_steps(bundles, parameters)
    if isinstance(ui_steps_or_err, SkillResult):
        return ui_steps_or_err
    if ui_steps_or_err:
        ir = SkillIR(
            skill_id=skill_id,
            version=version,
            app_id=first.app_id,
            domain_allowlist=allowed_domains,
            tier=1,
            extraction_mode="ui_script",
            parameters=parameters,
            ui_steps=ui_steps_or_err,
            canary_cases=base_canaries,
        )
        return SkillResult[SkillIR](error_code=ErrorCode.OK, data=ir)

    detail = f" ({'; '.join(json_warnings)})" if json_warnings else ""
    return SkillResult[SkillIR](
        error_code=ErrorCode.INVALID_SCHEMA,
        message=f"Could not synthesize a Tier 0/1 SkillIR from provided DemoBundles{detail}",
    )
