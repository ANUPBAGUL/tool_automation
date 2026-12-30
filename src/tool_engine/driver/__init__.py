"""Layer 1 perception & action drivers (Playwright + CDP network capture).

Hard boundary: No LangGraph, MCP, FastAPI, or compiler imports in this package.
Importing ``tool_engine.driver`` or ``tool_engine.driver.canonical`` does not
import Playwright; Playwright-backed session/pool helpers load lazily.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from tool_engine.driver.canonical import (
    canonicalize_route,
    classify_action,
    compute_structural_hash,
)

if TYPE_CHECKING:
    from tool_engine.driver.pool import (
        ByoBrowserCdpProvider,
        CdpAttachConfig,
        HeadlessManagedSessionFactory,
        LeaseCheckout,
        LeasePoolConfig,
        ManagedSession,
        ManagedSessionFactory,
        PoolStats,
        SessionLease,
        SessionLeasePool,
        filter_allowlisted_cookies,
        is_tab_url_allowed,
    )
    from tool_engine.driver.session import (
        BrowserSession,
        CdpNetworkSniffer,
        HeadlessPlaywrightSessionProvider,
        SessionProvider,
        capture_trace_event,
        inspect_locator_metadata,
        install_ssrf_route_guard,
        resolve_locator,
        safe_capture_trace,
        safe_click_locator,
        safe_navigate,
        safe_wait_locator,
    )

_POOL_EXPORTS = frozenset(
    {
        "ByoBrowserCdpProvider",
        "CdpAttachConfig",
        "HeadlessManagedSessionFactory",
        "LeaseCheckout",
        "LeasePoolConfig",
        "ManagedSession",
        "ManagedSessionFactory",
        "PoolStats",
        "SessionLease",
        "SessionLeasePool",
        "filter_allowlisted_cookies",
        "is_tab_url_allowed",
    }
)

_SESSION_EXPORTS = frozenset(
    {
        "BrowserSession",
        "CdpNetworkSniffer",
        "HeadlessPlaywrightSessionProvider",
        "SessionProvider",
        "capture_trace_event",
        "inspect_locator_metadata",
        "install_ssrf_route_guard",
        "resolve_locator",
        "safe_capture_trace",
        "safe_click_locator",
        "safe_navigate",
        "safe_wait_locator",
    }
)


def __getattr__(name: str) -> object:
    if name in _POOL_EXPORTS:
        from tool_engine.driver import pool

        return getattr(pool, name)
    if name in _SESSION_EXPORTS:
        from tool_engine.driver import session

        return getattr(session, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "BrowserSession",
    "ByoBrowserCdpProvider",
    "CdpAttachConfig",
    "CdpNetworkSniffer",
    "HeadlessManagedSessionFactory",
    "HeadlessPlaywrightSessionProvider",
    "LeaseCheckout",
    "LeasePoolConfig",
    "ManagedSession",
    "ManagedSessionFactory",
    "PoolStats",
    "SessionLease",
    "SessionLeasePool",
    "SessionProvider",
    "canonicalize_route",
    "capture_trace_event",
    "classify_action",
    "compute_structural_hash",
    "filter_allowlisted_cookies",
    "inspect_locator_metadata",
    "install_ssrf_route_guard",
    "is_tab_url_allowed",
    "resolve_locator",
    "safe_capture_trace",
    "safe_click_locator",
    "safe_navigate",
    "safe_wait_locator",
]
