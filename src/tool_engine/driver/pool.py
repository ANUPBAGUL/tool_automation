"""Single-owner session lease pool, State Routing, and dedicated-profile BYO-Browser CDP attach.

Hard boundary: Layer 1 only — no LangGraph, MCP, FastAPI, or compiler imports.
Supports plan.md Decision #2 (dedicated Chrome profile + per-domain tab allowlist)
and Decision #7 (atomic checkout by default + explicit ``lease_id`` pinning for
stateless MCP 2026-07-28 multi-step flows).
"""

from __future__ import annotations

import asyncio
import logging
import math
import uuid
from collections import deque
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from typing import Literal, Protocol
from urllib.parse import urlsplit

from playwright.async_api import (
    Browser,
    BrowserContext,
    CDPSession,
    Cookie,
    Page,
    Playwright,
    async_playwright,
)
from playwright.async_api import (
    Error as PlaywrightError,
)
from pydantic import BaseModel, ConfigDict, Field, field_validator

from tool_engine.contracts import ErrorCode, NonEmptyStr, SkillResult
from tool_engine.driver.session import (
    BrowserSession,
    CdpNetworkSniffer,
    install_ssrf_route_guard,
    safe_navigate,
)
from tool_engine.security import UrlPolicy, redact_url, validate_outbound_url

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_TAINT_CODES = frozenset(
    {ErrorCode.AUTH_EXPIRED, ErrorCode.UI_DRIFT_DETECTED, ErrorCode.RATE_LIMITED}
)


class _PoolModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class LeasePoolConfig(_PoolModel):
    """Sizing, timeout, and rotation limits for ``SessionLeasePool``."""

    max_size: int = Field(default=2, ge=1, le=16)
    acquire_timeout_s: float = Field(default=10.0, gt=0.0, le=120.0, allow_inf_nan=False)
    idle_reset_url: Literal["about:blank"] = "about:blank"
    max_uses_per_session: int = Field(default=50, ge=1, le=1000)


class CdpAttachConfig(_PoolModel):
    """Strict config for attaching to a *dedicated* local automation Chrome profile."""

    cdp_endpoint: NonEmptyStr
    profile_marker: NonEmptyStr
    url_policy: UrlPolicy
    viewport_width: int = Field(default=1280, ge=320, le=3840)
    viewport_height: int = Field(default=800, ge=240, le=2160)
    copy_allowlisted_cookies: bool = False

    @field_validator("cdp_endpoint")
    @classmethod
    def _require_loopback_cdp(cls, value: str) -> str:
        stripped = value.strip()
        if "\\" in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise ValueError("cdp_endpoint contains forbidden control characters or backslashes")
        try:
            parsed = urlsplit(stripped)
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid CDP endpoint URL: '{redact_url(stripped)}'") from exc
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("cdp_endpoint must not contain embedded credentials")
        if parsed.scheme.lower() not in {"http", "ws"}:
            raise ValueError("cdp_endpoint scheme must be 'http' or 'ws'")
        host = (parsed.hostname or "").lower()
        if host not in _LOOPBACK_HOSTS:
            raise ValueError(f"BYO-Browser CDP attach only allows loopback hosts, got '{host}'")
        if port is None or port <= 0 or port > 65535:
            raise ValueError("cdp_endpoint must specify an explicit valid port (1..65535)")
        return stripped


class PoolStats(_PoolModel):
    """Point-in-time operational snapshot of a ``SessionLeasePool``."""

    max_size: int = Field(ge=1)
    active_leases: int = Field(ge=0)
    idle_sessions: int = Field(ge=0)
    tainted_evictions: int = Field(ge=0)
    total_acquires: int = Field(ge=0)


class ManagedSession(Protocol):
    """Lifecycle handle stored inside ``SessionLeasePool``."""

    session: BrowserSession

    async def reset(self, reset_url: str) -> bool: ...

    async def close(self) -> None: ...


class ManagedSessionFactory(Protocol):
    """Factory creating a fresh isolated browser session for an ``(app_id, url_policy)``."""

    async def create(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        timeout_ms: int = 10_000,
    ) -> ManagedSession: ...


@dataclass
class _PooledEntry:
    app_id: str
    managed: ManagedSession
    use_count: int = 0


@dataclass(frozen=True)
class LeaseCheckout:
    """Non-Pydantic checkout result (keeps live Playwright handles out of Pydantic schemas)."""

    error_code: ErrorCode
    lease: SessionLease | None = None
    message: str | None = None


async def _run_teardown_steps(
    steps: list[Coroutine[object, object, object]],
    *,
    per_step_timeout_s: float = 3.0,
) -> None:
    """Run every teardown coroutine sequentially with bounded timeouts, even if cancelled."""
    cancelled: asyncio.CancelledError | None = None
    for coro in steps:
        task: asyncio.Task[object] = asyncio.create_task(coro)
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=per_step_timeout_s)
        except asyncio.CancelledError as exc:
            cancelled = exc
            with suppress(TimeoutError, PlaywrightError, RuntimeError, OSError):
                await asyncio.wait_for(task, timeout=1.0)
        except (PlaywrightError, TimeoutError, RuntimeError, OSError) as exc:
            logger.debug("Teardown step ignored error: %s", exc)
    if cancelled is not None:
        raise cancelled


class _PlaywrightManagedSession:
    def __init__(
        self,
        *,
        pw: Playwright,
        browser: Browser,
        context: BrowserContext,
        page: Page,
        cdp: CDPSession,
        sniffer: CdpNetworkSniffer,
        url_policy: UrlPolicy,
        owns_browser: bool,
    ) -> None:
        self._pw = pw
        self._browser = browser
        self._context = context
        self._page = page
        self._cdp = cdp
        self._sniffer = sniffer
        self._owns_browser = owns_browser
        self.session = BrowserSession(
            page=page,
            context=context,
            cdp=cdp,
            url_policy=url_policy,
            sniffer=sniffer,
        )

    async def reset(self, reset_url: str) -> bool:
        self._sniffer.clear()
        self.session._last_structural_hash = None
        self.session._last_route = None
        # Close any extra popup/tabs opened during the previous lease.
        for extra in list(self._context.pages):
            if extra is not self._page:
                with suppress(PlaywrightError, TimeoutError):
                    await extra.close()
        try:
            await self._page.goto(reset_url, wait_until="domcontentloaded", timeout=3_000)
            return True
        except (PlaywrightError, TimeoutError):
            return False

    async def close(self) -> None:
        steps: list[Coroutine[object, object, object]] = [
            self._sniffer.detach(),
            self._cdp.detach(),
            self._page.close(),
        ]
        if self._owns_browser:
            steps.extend([self._context.close(), self._browser.close()])
        steps.append(self._pw.stop())
        await _run_teardown_steps(steps)


class HeadlessManagedSessionFactory:
    """Default Layer 1 factory launching isolated headless Chromium contexts with SSRF guards."""

    def __init__(self, *, viewport_width: int = 1280, viewport_height: int = 800) -> None:
        self._viewport_width = viewport_width
        self._viewport_height = viewport_height

    async def create(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        timeout_ms: int = 10_000,
    ) -> ManagedSession:
        pw = await async_playwright().start()
        try:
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
            return _PlaywrightManagedSession(
                pw=pw,
                browser=browser,
                context=context,
                page=page,
                cdp=cdp,
                sniffer=sniffer,
                url_policy=url_policy,
                owns_browser=True,
            )
        except BaseException:
            with suppress(PlaywrightError, RuntimeError, OSError):
                await pw.stop()
            raise


def is_tab_url_allowed(url: str, url_policy: UrlPolicy) -> bool:
    """Return True only when an existing Chrome tab URL lies inside ``url_policy``."""
    if url == "about:blank":
        return True
    return validate_outbound_url(url, url_policy).error_code == ErrorCode.OK


def _cookie_domain_allowed(domain: str, url_policy: UrlPolicy) -> bool:
    """Return True iff cookie ``domain`` strictly matches ``url_policy.allowed_hosts``."""
    host = domain.strip().lower().lstrip(".").removesuffix(".")
    if not host:
        return False
    for allowed in url_policy.allowed_hosts:
        norm_allowed = allowed.strip().lower().removesuffix(".")
        if host == norm_allowed:
            return True
        if url_policy.allow_subdomains and host.endswith("." + norm_allowed):
            return True
    return False


def filter_allowlisted_cookies(
    cookies: list[Cookie],
    url_policy: UrlPolicy,
) -> list[Cookie]:
    """Return only cookies whose domain lies strictly inside ``url_policy``."""
    return [c for c in cookies if _cookie_domain_allowed(str(c.get("domain", "")), url_policy)]


class ByoBrowserCdpProvider:
    """Dedicated-profile local Chrome CDP attach provider (never kills user's browser)."""

    def __init__(self, config: CdpAttachConfig) -> None:
        self.config = config

    def allowed_existing_tabs(self, urls: list[str]) -> tuple[str, ...]:
        """Filter existing tab URLs strictly to the configured domain allowlist."""
        return tuple(u for u in urls if is_tab_url_allowed(u, self.config.url_policy))

    @asynccontextmanager
    async def acquire(
        self,
        *,
        timeout_ms: int = 10_000,
    ) -> AsyncIterator[BrowserSession]:
        pw = await async_playwright().start()
        browser: Browser | None = None
        context: BrowserContext | None = None
        page: Page | None = None
        cdp: CDPSession | None = None
        sniffer: CdpNetworkSniffer | None = None
        try:
            browser = await pw.chromium.connect_over_cdp(
                self.config.cdp_endpoint, timeout=timeout_ms
            )
            # Always create a fresh isolated context — never expose default browser cookies/tabs.
            context = await browser.new_context(
                viewport={
                    "width": self.config.viewport_width,
                    "height": self.config.viewport_height,
                },
                service_workers="block",
                accept_downloads=False,
            )
            context.set_default_timeout(timeout_ms)
            if self.config.copy_allowlisted_cookies and browser.contexts:
                # Copy strictly allowlisted cookies only; never mutate browser.contexts[0].
                source_cookies = await browser.contexts[0].cookies()
                scoped = filter_allowlisted_cookies(source_cookies, self.config.url_policy)
                if scoped:
                    await context.add_cookies(scoped)  # type: ignore[arg-type]
            await install_ssrf_route_guard(context, self.config.url_policy)
            page = await context.new_page()
            cdp = await context.new_cdp_session(page)
            sniffer = CdpNetworkSniffer(cdp, self.config.url_policy)
            await sniffer.attach()
            yield BrowserSession(
                page=page,
                context=context,
                cdp=cdp,
                url_policy=self.config.url_policy,
                sniffer=sniffer,
            )
        finally:
            steps: list[Coroutine[object, object, object]] = []
            if sniffer is not None:
                steps.append(sniffer.detach())
            if cdp is not None:
                steps.append(cdp.detach())
            if page is not None:
                steps.append(page.close())
            # Close ONLY the isolated context we created; never close the user's Chrome process!
            if context is not None:
                steps.append(context.close())
            steps.append(pw.stop())
            await _run_teardown_steps(steps)


@dataclass
class SessionLease:
    """Single-owner leased session handle supporting State Routing and taint eviction."""

    lease_id: str
    app_id: str
    url_policy: UrlPolicy
    _entry: _PooledEntry = field(repr=False)
    tainted: bool = False
    last_error_code: ErrorCode | None = None
    _returned: bool = field(default=False, repr=False)

    @property
    def session(self) -> BrowserSession:
        return self._entry.managed.session

    @property
    def use_count(self) -> int:
        return self._entry.use_count

    def mark_tainted(self, error_code: ErrorCode) -> None:
        self.last_error_code = error_code
        if error_code in _TAINT_CODES:
            self.tainted = True

    async def route_to(self, url: str, *, timeout_ms: int = 10_000) -> SkillResult[str]:
        """Navigate deterministically to prerequisite ``url`` if not already there."""
        if timeout_ms <= 0:
            return SkillResult[str](
                error_code=ErrorCode.INVALID_SCHEMA,
                message="timeout_ms must be > 0",
            )
        if self.tainted:
            return SkillResult[str](
                error_code=self.last_error_code or ErrorCode.UI_DRIFT_DETECTED,
                message="SessionLease is tainted; release and acquire a fresh session",
            )
        check = await asyncio.to_thread(
            validate_outbound_url, url, self.url_policy, resolve_dns=False
        )
        if check.error_code != ErrorCode.OK or check.data is None:
            return check
        if self.session.page.url == check.data:
            return SkillResult[str](error_code=ErrorCode.OK, data=check.data)
        res = await safe_navigate(self.session, check.data, timeout_ms=timeout_ms)
        if res.error_code != ErrorCode.OK:
            self.mark_tainted(res.error_code)
        return res


class SessionLeasePool:
    """Async single-owner session pool with bounded waits, rotation, and taint eviction."""

    def __init__(
        self,
        config: LeasePoolConfig | None = None,
        *,
        factory: ManagedSessionFactory | None = None,
    ) -> None:
        self.config = config if config is not None else LeasePoolConfig()
        self._factory: ManagedSessionFactory = (
            factory if factory is not None else HeadlessManagedSessionFactory()
        )
        self._idle: dict[str, deque[_PooledEntry]] = {}
        self._pinned: dict[str, SessionLease] = {}
        self._pinned_in_use: set[str] = set()
        self._active_count = 0
        self._tainted_evictions = 0
        self._total_acquires = 0
        self._lock = asyncio.Lock()
        self._condition = asyncio.Condition(self._lock)
        self._closed = False

    def stats(self) -> PoolStats:
        idle_total = sum(len(q) for q in self._idle.values())
        return PoolStats(
            max_size=self.config.max_size,
            active_leases=self._active_count,
            idle_sessions=idle_total,
            tainted_evictions=self._tainted_evictions,
            total_acquires=self._total_acquires,
        )

    async def _checkout_slot(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        timeout_s: float | None = None,
    ) -> LeaseCheckout:
        wait_budget = self.config.acquire_timeout_s if timeout_s is None else timeout_s
        if not math.isfinite(wait_budget) or wait_budget <= 0.0:
            return LeaseCheckout(
                error_code=ErrorCode.INVALID_SCHEMA,
                message="acquire timeout_s must be finite and > 0",
            )
        deadline = asyncio.get_running_loop().time() + wait_budget
        need_create = False
        reused: _PooledEntry | None = None
        evicted: _PooledEntry | None = None

        async with self._condition:
            while True:
                if self._closed:
                    return LeaseCheckout(
                        error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                        message="SessionLeasePool is closed",
                    )
                idle_q = self._idle.get(app_id)
                if idle_q:
                    reused = idle_q.popleft()
                    self._active_count += 1
                    self._total_acquires += 1
                    break
                total_idle = sum(len(q) for q in self._idle.values())
                if self._active_count + total_idle < self.config.max_size:
                    self._active_count += 1
                    self._total_acquires += 1
                    need_create = True
                    break
                for other_app, other_q in self._idle.items():
                    if other_app != app_id and other_q:
                        evicted = other_q.popleft()
                        break
                if evicted is not None:
                    self._active_count += 1
                    self._total_acquires += 1
                    need_create = True
                    break

                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0.0:
                    return LeaseCheckout(
                        error_code=ErrorCode.TIMEOUT,
                        message=f"Timed out acquiring session for '{app_id}' after {wait_budget}s",
                    )
                try:
                    await asyncio.wait_for(self._condition.wait(), timeout=remaining)
                except TimeoutError:
                    return LeaseCheckout(
                        error_code=ErrorCode.TIMEOUT,
                        message=f"Timed out acquiring session for '{app_id}' after {wait_budget}s",
                    )

        # Close evicted session outside the pool lock so other callers never stall.
        if evicted is not None:
            try:
                await evicted.managed.close()
            except BaseException:
                async with self._condition:
                    self._active_count -= 1
                    self._condition.notify_all()
                raise

        if need_create:
            remaining_s = deadline - asyncio.get_running_loop().time()
            if remaining_s <= 0.0:
                async with self._condition:
                    self._active_count -= 1
                    self._condition.notify_all()
                return LeaseCheckout(
                    error_code=ErrorCode.TIMEOUT,
                    message=f"Timed out before launching session for '{app_id}'",
                )
            remaining_ms = max(1, int(remaining_s * 1000))
            try:
                managed = await self._factory.create(app_id, url_policy, timeout_ms=remaining_ms)
            except asyncio.CancelledError:
                async with self._condition:
                    self._active_count -= 1
                    self._condition.notify_all()
                raise
            except Exception as exc:  # noqa: BLE001 - release reserved slot before surfacing error
                async with self._condition:
                    self._active_count -= 1
                    self._condition.notify_all()
                return LeaseCheckout(
                    error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                    message=f"Failed to launch session: {type(exc).__name__}: {exc}",
                )
            entry = _PooledEntry(app_id=app_id, managed=managed, use_count=1)
        else:
            assert reused is not None
            reused.use_count += 1
            entry = reused

        # Re-check pool closure after awaiting launch so we never leak onto a closed pool.
        async with self._condition:
            if self._closed:
                self._active_count -= 1
                self._condition.notify_all()
                closed_now = True
            else:
                closed_now = False
        if closed_now:
            await entry.managed.close()
            return LeaseCheckout(
                error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                message="SessionLeasePool closed while acquiring session",
            )

        return LeaseCheckout(
            error_code=ErrorCode.OK,
            lease=SessionLease(
                lease_id=uuid.uuid4().hex,
                app_id=app_id,
                url_policy=url_policy,
                _entry=entry,
            ),
        )

    async def _return_lease(self, lease: SessionLease, *, force_taint: bool = False) -> None:
        if lease._returned:
            return
        lease._returned = True

        should_evict = (
            force_taint or lease.tainted or lease.use_count >= self.config.max_uses_per_session
        )
        reset_ok = False
        try:
            if not should_evict:
                try:
                    reset_ok = await lease._entry.managed.reset(self.config.idle_reset_url)
                except BaseException:
                    should_evict = True
                    raise
                if not reset_ok:
                    should_evict = True
        finally:
            if not should_evict:
                async with self._condition:
                    if self._closed:
                        should_evict = True
                    else:
                        self._active_count -= 1
                        self._idle.setdefault(lease.app_id, deque()).append(lease._entry)
                        self._condition.notify_all()
            if should_evict:
                try:
                    await lease._entry.managed.close()
                finally:
                    async with self._condition:
                        self._active_count -= 1
                        if force_taint or lease.tainted:
                            self._tainted_evictions += 1
                        self._condition.notify_all()

    @asynccontextmanager
    async def acquire(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        timeout_s: float | None = None,
    ) -> AsyncIterator[SessionLease]:
        """Atomic single-owner checkout -> execute -> reset/evict -> release."""
        res = await self._checkout_slot(app_id, url_policy, timeout_s=timeout_s)
        if res.error_code != ErrorCode.OK or res.lease is None:
            raise TimeoutError(res.message or f"Could not acquire session ({res.error_code})")
        lease = res.lease
        errored = False
        try:
            yield lease
        except BaseException:
            errored = True
            raise
        finally:
            await self._return_lease(lease, force_taint=errored)

    async def checkout_pinned(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        lease_id: str | None = None,
        timeout_s: float | None = None,
    ) -> LeaseCheckout:
        """Check out or exclusively resume a pinned ``lease_id`` (stateless MCP handoff)."""
        if lease_id is not None:
            async with self._lock:
                existing = self._pinned.get(lease_id)
                if existing is None or existing.app_id != app_id:
                    return LeaseCheckout(
                        error_code=ErrorCode.INVALID_SCHEMA,
                        message=f"Unknown or mismatched lease_id '{lease_id}'",
                    )
                if existing.url_policy != url_policy:
                    return LeaseCheckout(
                        error_code=ErrorCode.SCOPE_VIOLATION,
                        message="Pinned lease url_policy does not match caller policy",
                    )
                if existing.tainted:
                    return LeaseCheckout(
                        error_code=existing.last_error_code or ErrorCode.UI_DRIFT_DETECTED,
                        message="Pinned lease is tainted and must be released",
                    )
                if existing.use_count >= self.config.max_uses_per_session:
                    return LeaseCheckout(
                        error_code=ErrorCode.RATE_LIMITED,
                        message="Pinned lease reached max_uses_per_session",
                    )
                if lease_id in self._pinned_in_use:
                    return LeaseCheckout(
                        error_code=ErrorCode.RATE_LIMITED,
                        message=f"Pinned lease '{lease_id}' is currently in use",
                    )
                self._pinned_in_use.add(lease_id)
                existing._entry.use_count += 1
                return LeaseCheckout(error_code=ErrorCode.OK, lease=existing)

        res = await self._checkout_slot(app_id, url_policy, timeout_s=timeout_s)
        if res.error_code != ErrorCode.OK or res.lease is None:
            return res
        lease = res.lease
        try:
            async with self._lock:
                if self._closed:
                    closed_now = True
                else:
                    self._pinned[lease.lease_id] = lease
                    self._pinned_in_use.add(lease.lease_id)
                    closed_now = False
        except BaseException:
            await self._return_lease(lease, force_taint=True)
            raise
        if closed_now:
            await self._return_lease(lease, force_taint=True)
            return LeaseCheckout(
                error_code=ErrorCode.TRANSIENT_NETWORK_ERROR,
                message="SessionLeasePool closed during pinned checkout",
            )
        return res

    async def checkin_pinned(self, lease_id: str) -> None:
        """Mark an active pinned ``lease_id`` idle between sequential stateless MCP calls."""
        async with self._lock:
            self._pinned_in_use.discard(lease_id)

    async def release_pinned(self, lease_id: str, *, taint: bool = False) -> bool:
        """Release a pinned ``lease_id`` back to the pool (or evict if tainted)."""
        async with self._lock:
            lease = self._pinned.pop(lease_id, None)
            self._pinned_in_use.discard(lease_id)
        if lease is None:
            return False
        await self._return_lease(lease, force_taint=taint)
        return True

    async def close_all(self) -> None:
        """Close all idle and pinned sessions cleanly."""
        async with self._condition:
            self._closed = True
            to_close: list[_PooledEntry] = []
            for q in self._idle.values():
                to_close.extend(q)
                q.clear()
            pinned_leases = list(self._pinned.values())
            self._pinned.clear()
            self._pinned_in_use.clear()
            self._condition.notify_all()

        first_error: BaseException | None = None
        for lease in pinned_leases:
            try:
                await self._return_lease(lease, force_taint=True)
            except BaseException as exc:  # noqa: BLE001 - ensure all sessions attempt close
                if first_error is None:
                    first_error = exc
        for entry in to_close:
            try:
                await entry.managed.close()
            except BaseException as exc:  # noqa: BLE001 - ensure all sessions attempt close
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error
