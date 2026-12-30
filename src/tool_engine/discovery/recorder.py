"""1-shot demo recorder, deterministic trace denoiser, and human confirmation contracts.

Hard boundary: Layer 2 orchestration only — delegates all Playwright calls to
``tool_engine.driver`` and all URL/SSRF validation to ``tool_engine.security``.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from pydantic import ValidationError

from tool_engine.contracts import (
    ActionClass,
    CapturedRequestResponse,
    ErrorCode,
    LocatorSpec,
    RawTraceEvent,
    SkillResult,
)
from tool_engine.discovery.models import (
    DemoBundle,
    DemoConfirmation,
    DemoStepSpec,
    validate_bundle_id,
)
from tool_engine.driver import (
    BrowserSession,
    classify_action,
    inspect_locator_metadata,
    safe_capture_trace,
    safe_click_locator,
    safe_navigate,
    safe_wait_locator,
)
from tool_engine.security import validate_outbound_url

_NOISY_CONTENT_TYPES = (
    "text/css",
    "image/",
    "font/",
    "audio/",
    "video/",
    "application/javascript",
    "text/javascript",
)
_MAX_STEP_TIMEOUT_MS = 60_000
_DEFAULT_MAX_BUNDLE_BYTES = 10 * 1024 * 1024


def _is_relevant_network_event(event: CapturedRequestResponse) -> bool:
    if event.method == "OPTIONS":
        return False
    if event.content_type:
        ct = event.content_type.lower()
        if any(ct.startswith(prefix) for prefix in _NOISY_CONTENT_TYPES):
            return False
    return True


def _event_signature(
    event: RawTraceEvent,
    net_events: tuple[CapturedRequestResponse, ...],
) -> tuple[object, ...]:
    return (
        event.action_class,
        event.canonical_route,
        event.structural_hash,
        event.locator_candidates,
        event.dom_changed,
        event.route_changed,
        tuple(
            (e.method, e.url_template, e.status_code, e.header_names, e.content_type, e.body_sample)
            for e in net_events
        ),
    )


def denoise_events(
    events: Sequence[RawTraceEvent],
    *,
    max_events: int = 200,
) -> tuple[RawTraceEvent, ...]:
    """Filter noise from recorded traces and re-index remaining steps sequentially."""
    if isinstance(max_events, bool) or max_events < 1:
        raise ValueError("max_events must be an int >= 1")

    cleaned: list[RawTraceEvent] = []
    last_sig: tuple[object, ...] | None = None

    for event in events:
        if len(cleaned) >= max_events:
            break
        filtered_net = tuple(e for e in event.network_events if _is_relevant_network_event(e))
        is_meaningful_action = (
            event.action_class != ActionClass.READ or len(event.locator_candidates) > 0
        )
        # Drop pure no-op read events (no DOM change, no route change, no relevant network data).
        if (
            not is_meaningful_action
            and not event.dom_changed
            and not event.route_changed
            and not filtered_net
        ):
            continue
        sig = _event_signature(event, filtered_net)
        if sig == last_sig:
            continue
        last_sig = sig
        cleaned.append(
            event.model_copy(
                update={
                    "step_index": len(cleaned),
                    "network_events": filtered_net,
                }
            )
        )

    return tuple(cleaned)


async def _check_click_safety(
    session: BrowserSession,
    step: DemoStepSpec,
    locator: LocatorSpec,
    *,
    timeout_ms: int,
) -> SkillResult[ActionClass]:
    # Check ALL caller-supplied strings independently so benign step.label cannot shadow danger.
    role = locator.value if locator.strategy == "role" else ""
    candidates = [step.label, locator.name or "", locator.value]
    best_class = ActionClass.READ
    for text in candidates:
        if not text:
            continue
        cls = classify_action(text, role=role, element_type=step.element_type)
        if cls == ActionClass.PERSISTENT_SIDE_EFFECT:
            return SkillResult[ActionClass](
                error_code=ErrorCode.SCOPE_VIOLATION,
                message=f"Blocked PERSISTENT_SIDE_EFFECT click candidate '{text}'",
            )
        if cls == ActionClass.REVERSIBLE_UI:
            best_class = ActionClass.REVERSIBLE_UI

    # Inspect live DOM element metadata so CSS/test_id locators cannot bypass safety gates.
    meta_res = await inspect_locator_metadata(session, locator, timeout_ms=timeout_ms)
    if meta_res.error_code != ErrorCode.OK or meta_res.data is None:
        return SkillResult[ActionClass](
            error_code=meta_res.error_code,
            message=meta_res.message or "Could not inspect click target metadata",
        )
    meta = meta_res.data
    live_role = meta.get("role") or role
    live_type = meta.get("type") or step.element_type
    for field_name in ("data_action", "aria_label", "text", "title", "value"):
        val = meta.get(field_name, "")
        if not val:
            continue
        cls = classify_action(val, role=live_role, element_type=live_type)
        if cls == ActionClass.PERSISTENT_SIDE_EFFECT:
            return SkillResult[ActionClass](
                error_code=ErrorCode.SCOPE_VIOLATION,
                message=(
                    f"Blocked PERSISTENT_SIDE_EFFECT live element ({field_name}='{val[:40]}')"
                ),
            )
        if cls == ActionClass.REVERSIBLE_UI:
            best_class = ActionClass.REVERSIBLE_UI
    if live_type.strip().lower() == "submit":
        return SkillResult[ActionClass](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="Blocked click on live submit control",
        )

    # Reject off-allowlist href / formaction targets before clicking.
    current_url = session.page.url
    for url_attr in ("href", "formaction"):
        raw_target = meta.get(url_attr, "").strip()
        if not raw_target or raw_target.startswith("#"):
            continue
        resolved = urljoin(current_url, raw_target)
        url_check = await asyncio.to_thread(
            validate_outbound_url, resolved, session.url_policy, resolve_dns=True
        )
        if url_check.error_code != ErrorCode.OK:
            return SkillResult[ActionClass](
                error_code=ErrorCode.SCOPE_VIOLATION,
                message=f"Blocked click target {url_attr}='{raw_target[:60]}': {url_check.message}",
            )

    return SkillResult[ActionClass](error_code=ErrorCode.OK, data=best_class)


async def record_demo_bundle(
    session: BrowserSession,
    *,
    bundle_id: str,
    app_id: str,
    steps: Sequence[DemoStepSpec],
    confirmation: DemoConfirmation | None = None,
    step_timeout_ms: int = 8_000,
) -> SkillResult[DemoBundle]:
    """Execute declarative demo steps safely and return a denoised ``DemoBundle``."""
    if isinstance(step_timeout_ms, bool) or not (1 <= step_timeout_ms <= _MAX_STEP_TIMEOUT_MS):
        return SkillResult[DemoBundle](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"step_timeout_ms must be between 1 and {_MAX_STEP_TIMEOUT_MS}",
        )
    if not steps:
        return SkillResult[DemoBundle](
            error_code=ErrorCode.INVALID_SCHEMA,
            message="record_demo_bundle requires at least one step",
        )

    # Validate bundle metadata upfront before executing any browser actions.
    try:
        DemoBundle(
            bundle_id=bundle_id,
            app_id=app_id,
            domain_allowlist=session.url_policy.allowed_hosts,
            events=(),
            confirmation=confirmation,
            created_at=datetime.now(tz=UTC),
        )
    except ValidationError as exc:
        return SkillResult[DemoBundle](
            error_code=ErrorCode.INVALID_SCHEMA,
            message=f"Invalid demo bundle metadata: {exc.errors()[0]['msg']}",
        )

    # Reset per-session diff state so sequential bundles on one session don't drop step 0.
    session._last_structural_hash = None
    session._last_route = None

    raw_events: list[RawTraceEvent] = []
    for idx, step in enumerate(steps):
        if step.action_class == ActionClass.PERSISTENT_SIDE_EFFECT:
            return SkillResult[DemoBundle](
                error_code=ErrorCode.SCOPE_VIOLATION,
                message=f"Blocked PERSISTENT_SIDE_EFFECT step {idx} ({step.action_kind})",
            )

        if step.action_kind == "navigate":
            assert step.url is not None
            nav_path = urlsplit(step.url).path
            if classify_action(nav_path) == ActionClass.PERSISTENT_SIDE_EFFECT:
                return SkillResult[DemoBundle](
                    error_code=ErrorCode.SCOPE_VIOLATION,
                    message=f"Blocked navigate to mutating/auth path '{nav_path}'",
                )
            nav_result = await safe_navigate(session, step.url, timeout_ms=step_timeout_ms)
            if nav_result.error_code != ErrorCode.OK:
                return SkillResult[DemoBundle](
                    error_code=nav_result.error_code,
                    message=nav_result.message or "Navigation failed during demo recording",
                    retry_after_seconds=nav_result.retry_after_seconds,
                )
            cap = await safe_capture_trace(
                session, trace_id=bundle_id, step_index=idx, action_class=ActionClass.READ
            )
            if cap.error_code != ErrorCode.OK or cap.data is None:
                return SkillResult[DemoBundle](
                    error_code=cap.error_code,
                    message=cap.message or "Failed to capture trace after navigation",
                )
            raw_events.append(cap.data)
            continue

        assert step.locator is not None
        if step.action_kind == "click":
            safety = await _check_click_safety(
                session, step, step.locator, timeout_ms=step_timeout_ms
            )
            if safety.error_code != ErrorCode.OK or safety.data is None:
                return SkillResult[DemoBundle](
                    error_code=safety.error_code,
                    message=safety.message or "Click blocked by safety gate",
                )
            session.sniffer.clear()
            click_res = await safe_click_locator(session, step.locator, timeout_ms=step_timeout_ms)
            if click_res.error_code != ErrorCode.OK:
                return SkillResult[DemoBundle](
                    error_code=click_res.error_code,
                    message=click_res.message or "Click failed during demo recording",
                )
            cap = await safe_capture_trace(
                session, trace_id=bundle_id, step_index=idx, action_class=safety.data
            )
            if cap.error_code != ErrorCode.OK or cap.data is None:
                return SkillResult[DemoBundle](
                    error_code=cap.error_code,
                    message=cap.message or "Failed to capture trace after click",
                )
            raw_events.append(cap.data.model_copy(update={"locator_candidates": (step.locator,)}))
            continue

        # wait_selector: do not clear sniffer so slow XHRs triggered by the prior click settle here.
        wait_res = await safe_wait_locator(session, step.locator, timeout_ms=step_timeout_ms)
        if wait_res.error_code != ErrorCode.OK:
            return SkillResult[DemoBundle](
                error_code=wait_res.error_code,
                message=wait_res.message or "wait_selector failed during demo recording",
            )
        cap = await safe_capture_trace(
            session, trace_id=bundle_id, step_index=idx, action_class=ActionClass.READ
        )
        if cap.error_code != ErrorCode.OK or cap.data is None:
            return SkillResult[DemoBundle](
                error_code=cap.error_code,
                message=cap.message or "Failed to capture trace after wait_selector",
            )
        raw_events.append(cap.data.model_copy(update={"locator_candidates": (step.locator,)}))

    denoised = denoise_events(raw_events)
    bundle = DemoBundle(
        bundle_id=bundle_id,
        app_id=app_id,
        domain_allowlist=session.url_policy.allowed_hosts,
        events=denoised,
        confirmation=confirmation,
        created_at=datetime.now(tz=UTC),
    )
    return SkillResult[DemoBundle](error_code=ErrorCode.OK, data=bundle)


def _bundle_path(base_dir: Path, bundle_id: str) -> Path:
    validate_bundle_id(bundle_id)
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / f"{bundle_id}.json").resolve()
    if candidate.parent != base_resolved:
        raise ValueError(f"Unsafe bundle path for id '{bundle_id}'")
    return candidate


def save_demo_bundle(bundle: DemoBundle, output_dir: Path) -> Path:
    """Persist a ``DemoBundle`` atomically as UTF-8 JSON inside ``output_dir``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    target = _bundle_path(output_dir, bundle.bundle_id)
    payload = bundle.model_dump_json(indent=2)

    fd, tmp_name = tempfile.mkstemp(
        dir=target.parent, prefix=f".{bundle.bundle_id}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def load_demo_bundle(
    path: Path,
    *,
    base_dir: Path | None = None,
    max_bytes: int = _DEFAULT_MAX_BUNDLE_BYTES,
) -> DemoBundle:
    """Load and strictly validate a persisted ``DemoBundle`` JSON file safely."""
    if path.is_symlink():
        raise ValueError(f"Refusing to load symlinked bundle file: '{path}'")
    if not path.is_file():
        raise ValueError(f"Bundle path is not a regular file: '{path}'")
    resolved = path.resolve()
    if base_dir is not None and not resolved.is_relative_to(base_dir.resolve()):
        raise ValueError(f"Bundle path '{path}' escapes base_dir '{base_dir}'")

    size = resolved.stat().st_size
    if size > max_bytes:
        raise ValueError(f"Bundle file exceeds max_bytes limit ({size} > {max_bytes})")

    with resolved.open("r", encoding="utf-8") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw.encode("utf-8")) > max_bytes:
        raise ValueError(f"Bundle content exceeds max_bytes limit ({max_bytes})")
    return DemoBundle.model_validate_json(raw)
