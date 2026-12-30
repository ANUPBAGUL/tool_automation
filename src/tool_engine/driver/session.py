"""Playwright + CDP session provider, network sniffer, and safe navigation helpers."""

from __future__ import annotations

import asyncio
import json
import logging
import math
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Literal, Protocol, cast
from urllib.parse import urlsplit

from playwright.async_api import (
    Browser,
    BrowserContext,
    CDPSession,
    FrameLocator,
    Locator,
    Page,
    Playwright,
    Route,
    async_playwright,
)
from playwright.async_api import (
    Error as PlaywrightError,
)
from playwright.async_api import (
    TimeoutError as PlaywrightTimeoutError,
)

from tool_engine.contracts import (
    ActionClass,
    CapturedRequestResponse,
    ErrorCode,
    HttpMethod,
    LocatorSpec,
    RawTraceEvent,
    SkillResult,
)
from tool_engine.driver.canonical import canonicalize_route, compute_structural_hash
from tool_engine.security import (
    UrlPolicy,
    redact_mapping,
    redact_url,
    validate_outbound_url,
    validate_redirect_hop,
)

logger = logging.getLogger(__name__)

_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_CAPTURED_RESOURCE_TYPES = frozenset({"XHR", "Fetch", "Document"})
_LOGIN_PATH_HINTS = ("/login", "/signin", "/sign-in", "/auth/login")
_XSSI_PREFIXES = (")]}',\n", ")]}'\r\n", ")]}'")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

_SKELETON_JS = """
() => {
  const nodes = [];
  const els = document.querySelectorAll(
    'header, nav, main, section, table, thead, th, tr[data-metric], iframe, dialog, ' +
    'button, a, input, select, form, [data-testid], [role]'
  );
  for (const el of els) {
    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || '';
    const testId = el.getAttribute('data-testid') || '';
    const metric = el.getAttribute('data-metric') || '';
    // Fixed JSON slots prevent delimiter collisions and omit volatile aria-label text.
    const marker = JSON.stringify([role, testId, metric]);
    nodes.push([tag, marker]);
    if (nodes.length >= 250) break;
  }
  return nodes;
}
"""


class CdpClient(Protocol):
    """Minimal structural interface for Playwright ``CDPSession`` (enables clean fakes)."""

    def on(self, event: str, f: Callable[[dict[str, object]], None]) -> None: ...

    async def send(
        self, method: str, params: dict[str, object] | None = None
    ) -> dict[str, object]: ...


@dataclass
class _PendingRequest:
    method: str
    url: str
    header_names: tuple[str, ...]
    resource_type: str
    epoch: int
    status_code: int = 0
    content_type: str | None = None


class CdpNetworkSniffer:
    """Bounded CDP network interceptor that redacts secrets and filters noise."""

    def __init__(
        self,
        cdp: CdpClient,
        url_policy: UrlPolicy,
        *,
        max_events: int = 200,
        max_body_chars: int = 2048,
        max_concurrent_body_fetches: int = 8,
    ) -> None:
        self._cdp = cdp
        self._policy = url_policy
        self._max_events = max_events
        self._max_body_chars = max_body_chars
        self._pending: dict[str, _PendingRequest] = {}
        self._events: deque[CapturedRequestResponse] = deque(maxlen=max_events)
        self._body_tasks: set[asyncio.Task[None]] = set()
        self._body_semaphore = asyncio.Semaphore(max_concurrent_body_fetches)
        self._epoch = 0
        self._attached = False
        self.body_fetch_errors = 0

    async def attach(self) -> None:
        if self._attached:
            return
        self._cdp.on("Network.requestWillBeSent", self._on_request)
        self._cdp.on("Network.responseReceived", self._on_response)
        self._cdp.on("Network.loadingFinished", self._on_loading_finished)
        self._cdp.on("Network.loadingFailed", self._on_loading_failed)
        await self._cdp.send(
            "Network.enable",
            {
                "maxTotalBufferSize": 5 * 1024 * 1024,
                "maxResourceBufferSize": 1 * 1024 * 1024,
            },
        )
        self._attached = True

    async def detach(self) -> None:
        """Invalidate pending body tasks and cancel them cleanly."""
        self._epoch += 1
        self._pending.clear()
        await self._cancel_tasks()
        self._attached = False

    async def drain_tasks(self, *, timeout: float = 2.0) -> None:
        """Wait briefly for in-flight CDP body-fetch tasks to settle."""
        if not self._body_tasks:
            return
        pending = list(self._body_tasks)
        _, still_pending = await asyncio.wait(pending, timeout=timeout)
        for task in still_pending:
            task.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)

    async def _cancel_tasks(self) -> None:
        if not self._body_tasks:
            return
        pending = list(self._body_tasks)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    def clear(self) -> None:
        """Reset trace events and invalidate any in-flight tasks from previous navigations."""
        self._epoch += 1
        self._pending.clear()
        self._events.clear()
        for task in list(self._body_tasks):
            task.cancel()

    def events(self) -> tuple[CapturedRequestResponse, ...]:
        return tuple(self._events)

    def _on_request(self, params: dict[str, object]) -> None:
        req_id = params.get("requestId")
        res_type = params.get("type")
        req_obj = params.get("request")
        if (
            not isinstance(req_id, str)
            or not isinstance(res_type, str)
            or res_type not in _CAPTURED_RESOURCE_TYPES
            or not isinstance(req_obj, Mapping)
        ):
            if isinstance(req_id, str):
                self._pending.pop(req_id, None)
            return
        url = req_obj.get("url")
        method = req_obj.get("method")
        if not isinstance(url, str) or not isinstance(method, str):
            self._pending.pop(req_id, None)
            return
        if validate_outbound_url(url, self._policy).error_code != ErrorCode.OK:
            # Drop stale prior hop so redirected off-origin responses cannot pair with allowed URL.
            self._pending.pop(req_id, None)
            return

        # Clear any prior redirect hop state before recording the new hop.
        if params.get("redirectResponse") is not None:
            self._pending.pop(req_id, None)

        raw_headers = req_obj.get("headers")
        header_names: tuple[str, ...] = ()
        if isinstance(raw_headers, Mapping):
            # Persist header *names* only — never header values or cookies.
            header_names = tuple(sorted({str(k) for k in raw_headers if str(k).strip()}))

        if req_id not in self._pending and len(self._pending) >= self._max_events:
            oldest_key = next(iter(self._pending))
            self._pending.pop(oldest_key, None)

        self._pending[req_id] = _PendingRequest(
            method=method.upper(),
            url=url,
            header_names=header_names,
            resource_type=res_type,
            epoch=self._epoch,
        )

    def _on_response(self, params: dict[str, object]) -> None:
        req_id = params.get("requestId")
        resp_obj = params.get("response")
        if not isinstance(req_id, str) or not isinstance(resp_obj, Mapping):
            return
        pending = self._pending.get(req_id)
        if pending is None:
            return
        resp_url = resp_obj.get("url")
        if (
            isinstance(resp_url, str)
            and validate_outbound_url(resp_url, self._policy).error_code != ErrorCode.OK
        ):
            self._pending.pop(req_id, None)
            return
        status = resp_obj.get("status")
        if isinstance(status, int) and 100 <= status <= 599:
            pending.status_code = status
        raw_headers = resp_obj.get("headers")
        if isinstance(raw_headers, Mapping):
            for k, v in raw_headers.items():
                if str(k).lower() == "content-type" and isinstance(v, str):
                    pending.content_type = v.split(";", 1)[0].strip().lower()
                    break

    def _on_loading_failed(self, params: dict[str, object]) -> None:
        req_id = params.get("requestId")
        if isinstance(req_id, str):
            self._pending.pop(req_id, None)

    def _on_loading_finished(self, params: dict[str, object]) -> None:
        req_id = params.get("requestId")
        if not isinstance(req_id, str):
            return
        pending = self._pending.pop(req_id, None)
        if pending is None or pending.status_code < 100:
            return
        task = asyncio.create_task(self._finalize_event(req_id, pending))
        self._body_tasks.add(task)
        task.add_done_callback(self._body_tasks.discard)

    def _build_event(
        self, pending: _PendingRequest, body_sample: str | None
    ) -> CapturedRequestResponse:
        method: HttpMethod = (
            cast(HttpMethod, pending.method) if pending.method in _ALLOWED_HTTP_METHODS else "GET"
        )
        return CapturedRequestResponse(
            method=method,
            url_template=canonicalize_route(redact_url(pending.url)),
            status_code=pending.status_code,
            header_names=pending.header_names,
            body_sample=body_sample,
            content_type=pending.content_type,
        )

    async def _finalize_event(self, req_id: str, pending: _PendingRequest) -> None:
        body_sample: str | None = None
        cancelled = False
        if pending.resource_type in {"XHR", "Fetch"}:
            try:
                async with self._body_semaphore:
                    body_resp = await asyncio.wait_for(
                        self._cdp.send("Network.getResponseBody", {"requestId": req_id}),
                        timeout=2.0,
                    )
                if isinstance(body_resp, Mapping) and not body_resp.get("base64Encoded", False):
                    raw_body = body_resp.get("body")
                    if isinstance(raw_body, str) and raw_body:
                        body_sample = self._sanitize_body(raw_body, pending.content_type)
            except asyncio.CancelledError:
                cancelled = True
            except (PlaywrightError, TimeoutError, RuntimeError, ValueError, OSError) as exc:
                self.body_fetch_errors += 1
                logger.debug("CDP body fetch skipped for %s: %s", req_id, exc)

        # Preserve metadata even on body timeout; drop only stale-epoch navigations.
        if pending.epoch == self._epoch:
            self._events.append(self._build_event(pending, body_sample))
        if cancelled:
            raise asyncio.CancelledError

    def _sanitize_body(self, raw_body: str, content_type: str | None) -> str | None:
        if not content_type or "json" not in content_type:
            # Never persist raw HTML/text/form bodies that may contain CSRF tokens or PII.
            return None
        candidate = raw_body
        for prefix in _XSSI_PREFIXES:
            if candidate.startswith(prefix):
                candidate = candidate[len(prefix) :]
                break
        try:
            parsed = json.loads(candidate)
        except ValueError:
            return None
        # Redact both top-level objects and top-level arrays safely.
        redacted = redact_mapping({"_": parsed})["_"]
        return json.dumps(redacted, ensure_ascii=True)[: self._max_body_chars]


@dataclass
class BrowserSession:
    """Active leased browser session with attached CDP sniffer."""

    page: Page
    context: BrowserContext
    cdp: CDPSession
    url_policy: UrlPolicy
    sniffer: CdpNetworkSniffer
    _last_structural_hash: str | None = field(default=None, repr=False)
    _last_route: str | None = field(default=None, repr=False)


class SessionProvider(Protocol):
    """Protocol decoupling session acquisition (Headless pool vs. BYO-Browser CDP)."""

    def acquire(
        self,
        url_policy: UrlPolicy,
        *,
        timeout_ms: int = 10_000,
    ) -> AbstractAsyncContextManager[BrowserSession]: ...


async def _cleanup_resources(
    *,
    sniffer: CdpNetworkSniffer | None,
    cdp: CDPSession | None,
    page: Page | None,
    context: BrowserContext | None,
    browser: Browser | None,
    pw: Playwright | None,
) -> None:
    """Close every browser/CDP resource even when the caller task is cancelled."""
    cancelled: asyncio.CancelledError | None = None
    steps: list[object] = [
        sniffer.detach() if sniffer is not None else None,
        cdp.detach() if cdp is not None else None,
        page.close() if page is not None else None,
        context.close() if context is not None else None,
        browser.close() if browser is not None else None,
        pw.stop() if pw is not None else None,
    ]
    for step in steps:
        if step is None:
            continue
        try:
            await asyncio.shield(step)  # type: ignore[arg-type]
        except asyncio.CancelledError as exc:
            cancelled = exc
        except (PlaywrightError, TimeoutError, RuntimeError, OSError) as exc:
            logger.debug("Browser teardown step ignored error: %s", exc)
    if cancelled is not None:
        raise cancelled


async def install_ssrf_route_guard(context: BrowserContext, url_policy: UrlPolicy) -> None:
    """Install pre-flight SSRF & redirect-hop interception on a Playwright ``BrowserContext``."""

    async def _block_navigation(route: Route) -> None:
        await route.fulfill(
            status=403,
            content_type="text/plain",
            headers={"x-tool-engine-blocked": "scope_violation"},
            body="Blocked by outbound URL policy",
        )

    async def _guard_route(route: Route) -> None:
        req = route.request
        if req.url == "about:blank":
            await route.continue_()
            return
        check = await asyncio.to_thread(
            validate_outbound_url, req.url, url_policy, resolve_dns=True
        )
        if check.error_code != ErrorCode.OK:
            if req.is_navigation_request():
                await _block_navigation(route)
            else:
                await route.abort("blockedbyclient")
            return
        if req.is_navigation_request():
            hop = 0
            prev = req.redirected_from
            while prev is not None:
                hop += 1
                prev = prev.redirected_from
            resp = await route.fetch(max_redirects=0)
            if resp.status not in _REDIRECT_STATUSES:
                await route.fulfill(response=resp)
                return
            location = resp.headers.get("location", "")
            next_hop = await asyncio.to_thread(
                validate_redirect_hop,
                req.url,
                location,
                url_policy,
                hop_index=hop,
                resolve_dns=True,
            )
            if next_hop.error_code != ErrorCode.OK:
                await _block_navigation(route)
                return
            await route.fulfill(response=resp)
            return
        await route.continue_()

    await context.route("**/*", _guard_route)


class HeadlessPlaywrightSessionProvider:
    """Isolated headless Chromium session provider with pre-flight SSRF routing and teardown."""

    def __init__(
        self,
        *,
        viewport_width: int = 1280,
        viewport_height: int = 800,
        max_concurrent: int = 4,
    ) -> None:
        self._viewport_width = viewport_width
        self._viewport_height = viewport_height
        self._semaphore = asyncio.Semaphore(max_concurrent)

    @asynccontextmanager
    async def acquire(
        self,
        url_policy: UrlPolicy,
        *,
        timeout_ms: int = 10_000,
    ) -> AsyncIterator[BrowserSession]:
        async with self._semaphore:
            pw: Playwright | None = None
            browser: Browser | None = None
            context: BrowserContext | None = None
            page: Page | None = None
            cdp: CDPSession | None = None
            sniffer: CdpNetworkSniffer | None = None

            async def _block_navigation(route: Route) -> None:
                await route.fulfill(
                    status=403,
                    content_type="text/plain",
                    headers={"x-tool-engine-blocked": "scope_violation"},
                    body="Blocked by outbound URL policy",
                )

            async def _guard_route(route: Route) -> None:
                req = route.request
                if req.url == "about:blank":
                    await route.continue_()
                    return
                check = await asyncio.to_thread(
                    validate_outbound_url, req.url, url_policy, resolve_dns=True
                )
                if check.error_code != ErrorCode.OK:
                    if req.is_navigation_request():
                        await _block_navigation(route)
                    else:
                        await route.abort("blockedbyclient")
                    return
                if req.is_navigation_request():
                    hop = 0
                    prev = req.redirected_from
                    while prev is not None:
                        hop += 1
                        prev = prev.redirected_from
                    resp = await route.fetch(max_redirects=0)
                    if resp.status not in _REDIRECT_STATUSES:
                        await route.fulfill(response=resp)
                        return
                    location = resp.headers.get("location", "")
                    next_hop = await asyncio.to_thread(
                        validate_redirect_hop,
                        req.url,
                        location,
                        url_policy,
                        hop_index=hop,
                        resolve_dns=True,
                    )
                    if next_hop.error_code != ErrorCode.OK:
                        await _block_navigation(route)
                        return
                    await route.fulfill(response=resp)
                    return
                await route.continue_()

            try:
                pw = await async_playwright().start()
                browser = await pw.chromium.launch(headless=True)
                context = await browser.new_context(
                    viewport={"width": self._viewport_width, "height": self._viewport_height},
                    service_workers="block",
                    accept_downloads=False,
                )
                context.set_default_timeout(timeout_ms)
                await install_ssrf_route_guard(context, url_policy)
                page = await context.new_page()
                cdp = await context.new_cdp_session(page)
                sniffer = CdpNetworkSniffer(cdp, url_policy)
                await sniffer.attach()
                yield BrowserSession(
                    page=page,
                    context=context,
                    cdp=cdp,
                    url_policy=url_policy,
                    sniffer=sniffer,
                )
            finally:
                await _cleanup_resources(
                    sniffer=sniffer,
                    cdp=cdp,
                    page=page,
                    context=context,
                    browser=browser,
                    pw=pw,
                )


def _parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    stripped = header_value.strip()
    try:
        parsed = float(stripped)
        if math.isfinite(parsed) and parsed >= 0.0:
            return parsed
        return None
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(stripped)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = (dt - datetime.now(tz=UTC)).total_seconds()
        return max(0.0, delta) if math.isfinite(delta) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _is_login_path(url: str) -> bool:
    try:
        path = urlsplit(url).path.lower().rstrip("/")
    except ValueError:
        return False
    return any(path == hint or path.startswith(f"{hint}/") for hint in _LOGIN_PATH_HINTS)


async def _reset_to_blank(page: Page) -> None:
    with suppress(PlaywrightError, TimeoutError):
        await page.goto("about:blank", timeout=2_000)


async def safe_navigate(
    session: BrowserSession,
    url: str,
    *,
    timeout_ms: int = 10_000,
) -> SkillResult[str]:
    """Validate URL (including DNS SSRF check), navigate safely, and classify faults."""
    check = await asyncio.to_thread(
        validate_outbound_url, url, session.url_policy, resolve_dns=True
    )
    if check.error_code != ErrorCode.OK or check.data is None:
        return check

    session.sniffer.clear()
    try:
        response = await session.page.goto(
            check.data,
            wait_until="domcontentloaded",
            timeout=timeout_ms,
        )
    except PlaywrightTimeoutError:
        return SkillResult[str](
            error_code=ErrorCode.TIMEOUT,
            message=f"Navigation timed out after {timeout_ms}ms",
        )
    except PlaywrightError as exc:
        if "ERR_BLOCKED_BY_CLIENT" in str(exc):
            if session.page.url != "about:blank":
                await _reset_to_blank(session.page)
            return SkillResult[str](
                error_code=ErrorCode.SCOPE_VIOLATION,
                message="Navigation blocked by outbound URL/redirect policy",
            )
        return SkillResult[str](
            error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
            message=f"Navigation failed: {exc}",
        )

    if response is not None and response.headers.get("x-tool-engine-blocked") == "scope_violation":
        await _reset_to_blank(session.page)
        return SkillResult[str](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message="Navigation blocked by outbound URL/redirect policy",
        )

    landed_url = session.page.url
    landed_check = await asyncio.to_thread(
        validate_outbound_url, landed_url, session.url_policy, resolve_dns=True
    )
    if landed_check.error_code != ErrorCode.OK:
        await _reset_to_blank(session.page)
        return landed_check

    status = response.status if response is not None else 0
    if status == 401 or _is_login_path(landed_url):
        return SkillResult[str](
            error_code=ErrorCode.AUTH_EXPIRED,
            message=f"Authentication required or expired (status={status})",
        )
    if status == 429:
        retry_after = (
            _parse_retry_after(response.headers.get("retry-after"))
            if response is not None
            else None
        )
        return SkillResult[str](
            error_code=ErrorCode.RATE_LIMITED,
            message="Upstream returned HTTP 429",
            retry_after_seconds=retry_after,
        )
    if status >= 500:
        return SkillResult[str](
            error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
            message=f"Upstream returned HTTP {status}",
        )

    return SkillResult[str](error_code=ErrorCode.OK, data=landed_url)


async def capture_trace_event(
    session: BrowserSession,
    *,
    trace_id: str,
    step_index: int,
    action_class: ActionClass = ActionClass.READ,
) -> RawTraceEvent:
    """Capture a redacted, structurally hashed ``RawTraceEvent`` from the current page."""
    url_check = await asyncio.to_thread(
        validate_outbound_url, session.page.url, session.url_policy, resolve_dns=True
    )
    if url_check.error_code != ErrorCode.OK:
        raise ValueError(f"Refusing to capture off-allowlist page: {url_check.message}")

    await session.sniffer.drain_tasks(timeout=1.5)
    raw_nodes = await session.page.evaluate(_SKELETON_JS)
    skeleton_pairs: list[tuple[str, str]] = []
    if isinstance(raw_nodes, list):
        for entry in raw_nodes:
            if (
                isinstance(entry, list)
                and len(entry) == 2
                and isinstance(entry[0], str)
                and isinstance(entry[1], str)
            ):
                skeleton_pairs.append((entry[0], entry[1]))

    structural_hash = compute_structural_hash(skeleton_pairs)
    canonical_route = canonicalize_route(session.page.url)
    dom_changed = structural_hash != session._last_structural_hash
    route_changed = canonical_route != session._last_route
    session._last_structural_hash = structural_hash
    session._last_route = canonical_route

    return RawTraceEvent(
        trace_id=trace_id,
        step_index=step_index,
        timestamp=datetime.now(tz=UTC),
        action_class=action_class,
        canonical_route=canonical_route,
        structural_hash=structural_hash,
        network_events=session.sniffer.events(),
        dom_changed=dom_changed,
        route_changed=route_changed,
    )


_ELEMENT_META_JS = """
(el) => ({
  tag: (el.tagName || '').toLowerCase(),
  type: el.getAttribute('type') || '',
  role: el.getAttribute('role') || '',
  data_action: el.getAttribute('data-action') || '',
  aria_label: el.getAttribute('aria-label') || '',
  text: (el.textContent || '').trim().slice(0, 120),
  title: el.getAttribute('title') || '',
  value: el.getAttribute('value') || '',
  href: el.getAttribute('href') || '',
  formaction: el.getAttribute('formaction') || ''
})
"""


def resolve_locator(page: Page, spec: LocatorSpec) -> Locator:
    """Translate a semantic ``LocatorSpec`` into a Playwright auto-waiting ``Locator``."""
    target: Page | Locator | FrameLocator = page
    for frame_selector in spec.frame_chain:
        target = target.frame_locator(frame_selector)

    if spec.strategy == "role":
        role_arg = cast(Literal["button"], spec.value)
        if spec.name is not None:
            return target.get_by_role(role_arg, name=spec.name, exact=spec.exact)
        return target.get_by_role(role_arg)
    if spec.strategy == "label":
        return target.get_by_label(spec.value, exact=spec.exact)
    if spec.strategy == "placeholder":
        return target.get_by_placeholder(spec.value, exact=spec.exact)
    if spec.strategy == "test_id":
        return target.get_by_test_id(spec.value)
    if spec.strategy == "text":
        return target.get_by_text(spec.value, exact=spec.exact)
    return target.locator(spec.value)


async def safe_capture_trace(
    session: BrowserSession,
    *,
    trace_id: str,
    step_index: int,
    action_class: ActionClass = ActionClass.READ,
) -> SkillResult[RawTraceEvent]:
    """Capture a trace event, mapping off-allowlist/browser errors to canonical codes."""
    try:
        ev = await capture_trace_event(
            session,
            trace_id=trace_id,
            step_index=step_index,
            action_class=action_class,
        )
    except ValueError as exc:
        await _reset_to_blank(session.page)
        return SkillResult[RawTraceEvent](
            error_code=ErrorCode.SCOPE_VIOLATION,
            message=str(exc) or "Refused to capture off-allowlist page",
        )
    except PlaywrightTimeoutError:
        return SkillResult[RawTraceEvent](
            error_code=ErrorCode.TIMEOUT,
            message="Timed out while capturing page snapshot",
        )
    except PlaywrightError as exc:
        return SkillResult[RawTraceEvent](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message=f"Failed to capture page snapshot: {exc}",
        )
    if _is_login_path(session.page.url):
        return SkillResult[RawTraceEvent](
            error_code=ErrorCode.AUTH_EXPIRED,
            message="Landed on login page during trace capture",
        )
    return SkillResult[RawTraceEvent](error_code=ErrorCode.OK, data=ev)


async def inspect_locator_metadata(
    session: BrowserSession,
    spec: LocatorSpec,
    *,
    timeout_ms: int,
) -> SkillResult[dict[str, str]]:
    """Read live DOM safety attributes for a target element before clicking."""
    locator = resolve_locator(session.page, spec)
    try:
        raw = await locator.evaluate(_ELEMENT_META_JS, timeout=timeout_ms)
    except PlaywrightTimeoutError:
        return SkillResult[dict[str, str]](
            error_code=ErrorCode.TIMEOUT,
            message=f"Element lookup timed out after {timeout_ms}ms",
        )
    except PlaywrightError as exc:
        return SkillResult[dict[str, str]](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message=f"Element lookup failed: {exc}",
        )
    if not isinstance(raw, Mapping):
        return SkillResult[dict[str, str]](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message="Element metadata returned non-mapping result",
        )
    return SkillResult[dict[str, str]](
        error_code=ErrorCode.OK,
        data={str(k): str(v) for k, v in raw.items()},
    )


async def safe_click_locator(
    session: BrowserSession,
    spec: LocatorSpec,
    *,
    timeout_ms: int,
) -> SkillResult[str]:
    """Click a semantic locator with bounded timeout and typed error mapping."""
    locator = resolve_locator(session.page, spec)
    try:
        await locator.click(timeout=timeout_ms)
    except PlaywrightTimeoutError:
        return SkillResult[str](
            error_code=ErrorCode.TIMEOUT,
            message=f"Click timed out after {timeout_ms}ms",
        )
    except PlaywrightError as exc:
        if "ERR_BLOCKED_BY_CLIENT" in str(exc):
            await _reset_to_blank(session.page)
            return SkillResult[str](
                error_code=ErrorCode.SCOPE_VIOLATION,
                message="Click navigation blocked by outbound URL/redirect policy",
            )
        return SkillResult[str](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message=f"Click failed: {exc}",
        )
    landed = session.page.url
    if landed != "about:blank":
        landed_check = await asyncio.to_thread(
            validate_outbound_url, landed, session.url_policy, resolve_dns=True
        )
        if landed_check.error_code != ErrorCode.OK:
            await _reset_to_blank(session.page)
            return landed_check
    return SkillResult[str](error_code=ErrorCode.OK, data=landed)


async def safe_wait_locator(
    session: BrowserSession,
    spec: LocatorSpec,
    *,
    timeout_ms: int,
) -> SkillResult[bool]:
    """Wait until a semantic locator is visible with bounded timeout."""
    locator = resolve_locator(session.page, spec)
    try:
        await locator.wait_for(state="visible", timeout=timeout_ms)
    except PlaywrightTimeoutError:
        return SkillResult[bool](
            error_code=ErrorCode.TIMEOUT,
            message=f"wait_selector timed out after {timeout_ms}ms",
        )
    except PlaywrightError as exc:
        return SkillResult[bool](
            error_code=ErrorCode.UI_DRIFT_DETECTED,
            message=f"wait_selector failed: {exc}",
        )
    return SkillResult[bool](error_code=ErrorCode.OK, data=True)
