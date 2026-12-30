---
name: state-machine-resilience
description: >-
  Guides design of deterministic LangGraph state machines, bounded curiosity
  loops, realistic saturation stop-conditions, explicit error states, action
  safety gates, and self-healing circuit breakers. Use when building Layer 2
  discovery engines or Layer 3 execution/healing orchestration.
---

# Edge-Case & State-Machine Thinking

Curiosity loops and self-healing circuit breakers fail in subtle ways: infinite navigation cycles, rate-limit spirals, stale auth loops, and silent UI drift. Model every loop as an explicit, bounded, deterministic state machine.

## 1. Explicit Typed State & Transition Rules

- Define LangGraph state with strict Pydantic / `TypedDict` schemas—never pass untyped mutable bags of keys between nodes.
- Keep nodes small, pure-ish, and idempotent with checkpointable state so interrupted discovery runs can resume without re-exploring already visited states.
- Draw/document the allowed transitions before implementing (e.g., `OBSERVE → PLAN → SAFETY_CHECK → ACT → VERIFY → RECORD | HEAL | HALT`). Every branch must have a clear exit transition.

## 2. Mandatory Budgets & Stop-Conditions

Never write an unbounded `while` loop or open-ended graph cycle. Enforce hard caps in state:
- `max_steps` (total actions)
- `max_depth` (navigation hops from root)
- `max_tokens` / `max_llm_calls`
- `wall_clock_deadline`
- `max_consecutive_errors` and per-edge/per-state `max_visits` (prevents ping-ponging between two modals or pagination buttons!)

**Realistic Maturity Stop-Condition** (replace "~100% accuracy" assumptions):
- Stop with `SATURATED` when: zero new **canonical** state templates (structural hashes) are discovered over the last `N` cycles, **AND** all scoped routes are covered, **AND** compiled skills pass replay at a realistic threshold (e.g., ≥95% over `K` runs on deterministic targets).
- Otherwise stop explicitly with `STEP_BUDGET`, `TOKEN_BUDGET`, `BLOCKED`, or `MANUAL_STOP` and persist the partial `DiscoveryMap`.

## 3. Explicit Error States (Zero Silent Swallows)

Route every failure to a concrete state transition using the canonical enum:
- `AUTH_EXPIRED` → halt discovery/execution immediately, emit credential-refresh request (never try to "discover" login flows).
- `RATE_LIMITED` → honor `Retry-After` / exponential backoff with jitter up to `max_retries`, then transition to `BLOCKED` (circuit open). Never hammer a site returning 429 or anti-bot challenges.
- `SCOPE_VIOLATION` → hard-reject and record blocked edge; do not retry.
- `UI_DRIFT_DETECTED` → trip the self-healing circuit breaker (Tier 0/1 → Tier 2/3) with a strict per-skill healing budget.
- `CANARY_FAILED` → place patch in `QUARANTINED`, preserve last known-good version, alert operator.
- `TRANSIENT_NETWORK_ERROR` → bounded retry with jittered backoff.
- `INVALID_SCHEMA` / `TIMEOUT` → fail fast with structured diagnostics; never wrap in `except Exception: pass`.

## 4. 3-Class Action Safety Gate & Prompt-Injection Defense

Enforce before every `ACT` step in code (not just in an LLM prompt):
1. `READ`: Allowed inside `domain_allowlist`.
2. `REVERSIBLE_UI`: Tabs, filters, sorting, pagination, modals — allowed inside sandboxed discovery.
3. `PERSISTENT_SIDE_EFFECT`: Keyword/role/HTTP-method blocklist (`delete`, `remove`, `submit`, `pay`, `buy`, `sell`, `upgrade`, `logout`, `POST`/`PUT`/`PATCH`/`DELETE` outside safe search/filter allowlist) — **hard-blocked** during discovery and human-gated in production.

Treat all page text, ARIA labels, tooltips, and JSON responses as **untrusted data**. Never concatenate raw DOM text directly into system instructions or let page content override `domain_allowlist` or action policy.

## 5. Self-Healing Circuit Breaker States

Model per-skill health explicitly:
- `CLOSED` (healthy Tier 0/1 zero-token execution)
- `OPEN` (repeated failures or `RATE_LIMITED`/`AUTH_EXPIRED`; fail fast without burning tokens)
- `HEALING` (single-flight Tier 2/3 patch attempt under budget; concurrent callers wait or receive fallback status)
- `QUARANTINED` (candidate patch failed canary checks; requires operator review)

## Verification Checklist

- Tests explicitly simulate: ping-pong modal loop (hits `max_visits`), domain-escape link (hits `SCOPE_VIOLATION`), blocked `Delete` button, prompt-injection text inside a mock page, HTTP 429 backoff + circuit open, expired cookie (`AUTH_EXPIRED`), and DOM drift triggering `CLOSED → HEALING → QUARANTINED` on bad canary vs. `VERIFIED` on good canary.
