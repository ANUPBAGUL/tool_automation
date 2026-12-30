---
name: async-playwright-cdp
description: >-
  Guides safe async Python, resilient Playwright automation, CDP network
  interception for Tier 0 discovery, cookie/CSRF session bridging, and
  structural DOM/URL canonicalization. Use when building or debugging Layer 1
  web drivers, network sniffers, session pools, or Tier 1 Playwright skills.
---

# Deep Async Python & Browser Internals

Layer 1 drivers are the foundation of zero-token replay. Write deterministic, leak-free async browser code that tolerates real-world web messiness without brittle selectors or hangs.

## 1. `asyncio` Hygiene

- Never run blocking I/O (`time.sleep`, sync `requests`, heavy sync parsing) on the event loop. Use async Playwright/`httpx` and `asyncio.to_thread` only for CPU-bound/sync work.
- Manage `Playwright`, `Browser`, `BrowserContext`, `Page`, and `CDPSession` lifetimes with `async with` or guaranteed `try/finally` cleanup so crashed tasks never leak zombie Chromium processes.
- Bound concurrency with `asyncio.Semaphore` and enforce explicit timeouts on every navigation, locator wait, and CDP call.
- Never swallow `asyncio.CancelledError`.

## 2. Resilient Auto-Waiting Locators

Priority order when discovering or compiling selectors:
1. `page.get_by_role(role, name=...)`
2. `page.get_by_label(...)` / `page.get_by_placeholder(...)`
3. `page.get_by_test_id(...)`
4. Scoped semantic CSS or `get_by_text(..., exact=True)` anchored to a stable container (e.g., table heading / section `id`)
5. **Avoid:** positional XPath (`/html/body/div[3]/table/tr[2]`), generated CSS module hashes, or raw coordinates.

Handling web messiness:
- **No arbitrary sleeps:** Never use `wait_for_timeout(...)` for synchronization. Wait on locators, web-first assertions (`expect(locator).to_be_visible()`), or targeted `expect_response(...)` predicates.
- **Iframes:** Use `page.frame_locator(...)` explicitly; detect frame boundaries during discovery and store them in `LocatorSpec`.
- **Shadow DOM:** Playwright CSS/role locators pierce open shadow roots; closed shadow roots must be flagged explicitly as uninspectable rather than looping.
- **Lazy loading / virtualization:** Scroll containers incrementally with bounded iterations and deduplicate extracted rows by stable keys.

## 3. CDP Network Interception (Tier 0 Input)

Use `page.context.new_cdp_session(page)` when you need low-level payload/timing/header visibility beyond `page.on("response")`:
- Enable `Network.enable` with bounded buffer sizes and detach the CDP session cleanly on page close.
- Filter aggressively to `XHR` / `Fetch` (and relevant HTML document loads for SSR apps like Screener.in). Drop fonts, images, analytics, ads, and tracker domains.
- Correlate `requestId` across `Network.requestWillBeSent` → `Network.responseReceived` → `Network.loadingFinished`, and fetch body via `Network.getResponseBody` inside guarded error handling (some redirects/aborted responses have no body).
- **Redact secrets before persisting traces:** Strip `Authorization`, `Cookie`, and CSRF values from saved discovery logs/fixtures; store header *names* and auth-source markers instead.

## 4. Session, Cookie & CSRF Bridge for Tier 0

Sniffed endpoints rarely work as naked `httpx.get()` calls.
- Prefer Playwright's `context.request` (`APIRequestContext`) first so cookies and browser TLS/origin context stay aligned automatically.
- If compiling to standalone `httpx`, build an explicit **session-sync adapter** that copies live cookies/CSRF tokens from the Playwright context pool and refreshes them only on `AUTH_EXPIRED`.
- Support **HTML-fragment / SSR Tier 0 skills** (`httpx` + `selectolax`/`lxml`) in addition to JSON endpoints.

## 5. Structural URL & DOM Canonicalization

Prevent State Graph explosion before emitting events to Layer 2:
- Normalize entity URLs to route patterns (e.g., `/company/TCS/` and `/company/INFY/` → `/company/{param_1}/`).
- Hash the structural DOM/A11y skeleton (tag/role hierarchy + landmark labels), stripping volatile row values, timestamps, ads, and ticker numbers.
- Respect per-domain rate limits with jittered pacing and explicit `RATE_LIMITED` detection (HTTP 429, CAPTCHA/challenge pages). Never attempt to solve or bypass anti-bot challenges.

## Verification Checklist

- Test against a local mock web app covering: dynamic XHR table load, delayed lazy section, iframe content, open Shadow DOM control, expired session (401/redirect), and rate limit (429).
- Verify zero leaked browser/CDP handles after task cancellation or exception.
- Verify no `wait_for_timeout` or brittle absolute XPath exists in compiled Tier 1 output.
