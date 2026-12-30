"""Live Playwright ``ExplorerDriver`` adapter connecting Layer 1 sessions to Slice 12.

Kept in a dedicated module so ``tool_engine.discovery.models`` and
``tool_engine.discovery.gap_explorer`` remain completely free of Playwright.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urljoin

from playwright.async_api import Error as PlaywrightError

from tool_engine.contracts import (
    CapturedRequestResponse,
    ErrorCode,
    HttpMethod,
    LocatorSpec,
)
from tool_engine.discovery.gap_explorer import (
    ActionOutcome,
    ObservedAction,
    PageObservation,
)
from tool_engine.driver.canonical import compute_structural_hash
from tool_engine.driver.session import (
    BrowserSession,
    safe_click_locator,
    safe_navigate,
)
from tool_engine.security import redact_text, validate_outbound_url

logger = logging.getLogger(__name__)

_LOGIN_PATH_RE = re.compile(r"/(?:login|signin|sign-in|auth|sso|mfa)(?:/|$)", re.IGNORECASE)
_CHALLENGE_TITLE_RE = re.compile(
    r"\b(just a moment|attention required|verify you are human|captcha|access denied)\b",
    re.IGNORECASE,
)
_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_VALID_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

_EXTRACT_CONTROLS_JS = """
(maxControls) => {
  const skeleton = [];
  const skelEls = document.querySelectorAll('header, nav, main, section, table, form, h1, h2');
  for (const el of skelEls) {
    if (skeleton.length >= 60) break;
    const role = el.getAttribute('role') || el.tagName.toLowerCase();
    const id = el.getAttribute('data-testid') || el.getAttribute('id') || '';
    skeleton.push([role, id.slice(0, 40)]);
  }

  const isVisible = (el) => {
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    const st = window.getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none';
  };

  const controls = [];
  const seen = new Set();
  const nodes = document.querySelectorAll(
    'a[href], button, [role="tab"], [role="button"], [role="link"], input[type="submit"]'
  );
  for (const el of nodes) {
    if (controls.length >= maxControls) break;
    if (!isVisible(el)) continue;
    const tag = el.tagName.toLowerCase();
    const roleAttr = (el.getAttribute('role') || '').toLowerCase();
    const role = roleAttr || (tag === 'a' ? 'link' : 'button');
    const rawLabel = (
      el.getAttribute('aria-label') ||
      el.textContent ||
      el.getAttribute('value') ||
      el.getAttribute('title') ||
      ''
    ).replace(/\\s+/g, ' ').trim();
    const href = tag === 'a' ? (el.getAttribute('href') || '').trim() : '';
    const elType = (el.getAttribute('type') || '').toLowerCase();
    const key = `${role}|${rawLabel.slice(0, 60)}|${href.slice(0, 80)}`;
    if ((!rawLabel && !href) || seen.has(key)) continue;
    seen.add(key);
    controls.push({
      tag,
      role,
      label: rawLabel.slice(0, 80),
      href: href.slice(0, 240),
      element_type: elType,
      test_id: (el.getAttribute('data-testid') || '').slice(0, 60),
    });
  }

  const textSnippet = (document.body?.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 2000);
  return { skeleton, controls, textSnippet, title: document.title || '' };
}
"""


def _make_control_id(index: int, role: str, label: str, href: str) -> str:
    seed = (label or href or role).lower()
    slug = _SAFE_ID_RE.sub("_", seed).strip("_")[:32] or "ctrl"
    return f"{role}_{index}_{slug}"


def _build_locator(
    *,
    role: str,
    label: str,
    test_id: str,
    href: str,
) -> LocatorSpec:
    if test_id:
        return LocatorSpec(strategy="test_id", value=test_id)
    if label and role in {"button", "link", "tab"}:
        return LocatorSpec(strategy="role", value=role, name=label)
    if label:
        return LocatorSpec(strategy="text", value=label)
    return LocatorSpec(strategy="css", value=f'a[href="{href}"]' if href else "body")


class PlaywrightExplorerDriver:
    """Concrete ``ExplorerDriver`` driving a live allowlisted ``BrowserSession``."""

    def __init__(
        self,
        session: BrowserSession,
        *,
        start_url: str | None = None,
        max_controls: int = 25,
    ) -> None:
        if max_controls < 1 or max_controls > 100:
            raise ValueError("max_controls must be between 1 and 100")
        self._session = session
        self._start_url = start_url
        self._navigated_start = False
        self._max_controls = max_controls
        self.captured_network_events: list[CapturedRequestResponse] = []

    async def _drain_sniffer(self) -> None:
        await self._session.sniffer.drain_tasks()
        captured = list(self._session.sniffer.events())
        if captured:
            self.captured_network_events.extend(captured)
            self._session.sniffer.clear()

    async def _build_observation(self) -> ActionOutcome:
        page = self._session.page
        current_url = page.url or "about:blank"
        url_check = validate_outbound_url(current_url, self._session.url_policy)
        if url_check.error_code != ErrorCode.OK:
            return ActionOutcome(
                error_code=ErrorCode.SCOPE_VIOLATION,
                message=url_check.message or "Current page URL outside allowlist",
            )

        if _LOGIN_PATH_RE.search(current_url.split("?", 1)[0]):
            return ActionOutcome(
                error_code=ErrorCode.AUTH_EXPIRED,
                message="Encountered login/auth route; halting discovery",
            )

        try:
            raw = await page.evaluate(_EXTRACT_CONTROLS_JS, self._max_controls)
        except PlaywrightError as exc:
            logger.debug("Explorer observe evaluate failed: %s", exc)
            return ActionOutcome(
                error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                message="Failed to inspect DOM controls",
            )

        title = str(raw.get("title", "")) if isinstance(raw, dict) else ""
        if _CHALLENGE_TITLE_RE.search(title):
            return ActionOutcome(
                error_code=ErrorCode.RATE_LIMITED,
                message="Encountered anti-bot or challenge page; halting immediately",
            )

        raw_skeleton = raw.get("skeleton", []) if isinstance(raw, dict) else []
        pairs: list[tuple[str, str]] = [
            (str(item[0]), str(item[1]))
            for item in raw_skeleton
            if isinstance(item, list) and len(item) >= 2
        ]
        if not pairs:
            pairs = [("page", title[:40])]
        structural_hash = compute_structural_hash(pairs)

        raw_controls = raw.get("controls", []) if isinstance(raw, dict) else []
        actions: list[ObservedAction] = []
        seen_ids: set[str] = set()
        for idx, item in enumerate(raw_controls):
            if not isinstance(item, dict):
                continue
            role = str(item.get("role", "button")) or "button"
            label = str(item.get("label", "")).strip()
            href_raw = str(item.get("href", "")).strip()
            href: str | None = href_raw or None
            if href is not None and href.startswith("#"):
                continue
            el_type = str(item.get("element_type", "")).strip()
            test_id = str(item.get("test_id", "")).strip()
            ctrl_id = _make_control_id(idx, role, label, href or "")
            if ctrl_id in seen_ids:
                continue
            seen_ids.add(ctrl_id)
            http_method: HttpMethod = "POST" if el_type == "submit" else "GET"
            if http_method not in _VALID_METHODS:
                http_method = "GET"
            actions.append(
                ObservedAction(
                    control_id=ctrl_id,
                    label=label,
                    role=role,
                    href=href,
                    http_method=http_method,
                    element_type=el_type,
                    locator=_build_locator(
                        role=role,
                        label=label,
                        test_id=test_id,
                        href=href or "",
                    ),
                )
            )

        snippet = str(raw.get("textSnippet", "")) if isinstance(raw, dict) else ""
        redacted_text = redact_text(f"{title}\n{snippet}", max_chars=2500)
        await self._drain_sniffer()
        return ActionOutcome(
            error_code=ErrorCode.OK,
            observation=PageObservation(
                url=current_url,
                structural_hash=structural_hash,
                actions=tuple(actions),
                untrusted_text=redacted_text,
            ),
        )

    async def observe(self) -> ActionOutcome:
        """Observe the current page (navigating to ``start_url`` on first call)."""
        if self._start_url is not None and not self._navigated_start:
            self._navigated_start = True
            nav = await safe_navigate(self._session, self._start_url)
            if nav.error_code != ErrorCode.OK:
                return ActionOutcome(
                    error_code=nav.error_code,
                    message=nav.message,
                    retry_after_seconds=nav.retry_after_seconds,
                )
        return await self._build_observation()

    async def execute_action(
        self,
        action: ObservedAction,
        *,
        timeout_s: float = 10.0,
    ) -> ActionOutcome:
        """Navigate an allowlisted link or click a safe UI control."""
        timeout_ms = max(500, int(timeout_s * 1000))
        if action.href is not None and action.href.strip():
            target_url = urljoin(self._session.page.url, action.href.strip())
            nav = await safe_navigate(self._session, target_url, timeout_ms=timeout_ms)
            if nav.error_code != ErrorCode.OK:
                return ActionOutcome(
                    error_code=nav.error_code,
                    message=nav.message,
                    retry_after_seconds=nav.retry_after_seconds,
                )
            return await self._build_observation()

        click = await safe_click_locator(self._session, action.locator, timeout_ms=timeout_ms)
        if click.error_code != ErrorCode.OK:
            return ActionOutcome(error_code=click.error_code, message=click.message)
        return await self._build_observation()

    async def go_back(self, *, timeout_s: float = 10.0) -> ActionOutcome:
        """Navigate back one history entry and re-validate the resulting URL."""
        timeout_ms = max(500, int(timeout_s * 1000))
        try:
            await self._session.page.go_back(wait_until="domcontentloaded", timeout=timeout_ms)
        except PlaywrightError as exc:
            logger.debug("Explorer go_back failed: %s", exc)
            return ActionOutcome(
                error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                message="Browser go_back failed",
            )
        return await self._build_observation()


__all__ = ["PlaywrightExplorerDriver"]
