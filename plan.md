# plan.md — Autonomous Tool-Discovery & Zero-Token Skill Engine

Single source of truth for **what we are building, what is already done, what decisions are locked, and which vertical slice comes next**. Follow [AGENTS.md](./AGENTS.md) on every task; original vision lives in [idea.txt](./idea.txt).

---

## 1. Core Thesis ("LLVM + Immune System for External UIs")

- **Not the moat:** Blindly clicking around websites with an LLM (slow, expensive, triggers anti-bot defenses, misses user intent).
- **The real moat:** Taking minimal input (free priors + 1-shot demo recording + targeted gap curiosity), discovering the cheapest reliable data exit, compiling **pure zero-token, immutable, canary-verified Python skills**, detecting **silent wrong-data drift** (e.g., `column_swap`), healing safely, and exporting one `CapabilityManifest` → MCP `2026-07-28`, FastAPI/OpenAPI, and typed Python SDK.
- **Honest ROI check:** For only 2–3 static sites, hand-maintained Playwright/`httpx` scripts are cheaper than a generic compiler. This engine pays off across **many apps, frequent UI drift, or non-developer workflow recording**.

---

## 2. Locked Decisions (Do Not Re-Litigate Without User Approval)

1. **Primary bootstrap UX:** **1-shot demo recording** is primary (with a short human confirmation step to label parameters/target output). Autonomous LangGraph curiosity is strictly a **bounded gap-filler** (Slice 12).
2. **Browser session strategy:** Define a clean `SessionProvider` protocol in Layer 1, implement **Headless Pool first** (Stage 1), and add **BYO-Browser CDP attach** (using a *dedicated* automation Chrome profile—never the user's daily browser) in Slice 10 before Stage 4 live validation.
3. **Immutable skill registry:** Local content-addressed directory (`registry/<app>/<skill>/<sha256>/` + `active.json` pointer) for Stages 1–3. Zero external infra required; cross-user sharing is explicitly out of scope for v0.1.
4. **Tier & extraction modeling:** Keep `ExecutionTier = Literal[0, 1, 2, 3]` untouched in [contracts.py](./src/tool_engine/contracts.py). Use `ExtractionMode` metadata validated via `TIER_EXTRACTION_MODES`:
   - Tier `0`: `export`, `api`, `ssr_html`, `hydration`
   - Tier `1`: `export`, `ui_script`
   - Tier `2`: `dom_llm`
   - Tier `3`: `vlm`
5. **Compiler IR synthesis:** Keep deterministic parameter diffing simple (URL/query-param diff + exact value match in XHR/SSR). Allow an **LLM to propose `SkillIR` once during offline compilation**; deterministic AST lint + multi-sample canary checks decide promotion. Paying tokens once at compile time is fine; **replay at Tier `0`/`1` must use 0 tokens**.
6. **AST ≠ security sandbox:** Python AST validation is a **fast static lint gate** only (not immune to Python object-graph escapes). Real untrusted-skill isolation requires **OS/container/restricted-env isolation** (minimal env, read-only root/tempdir, allowlisted egress, strict timeouts).
7. **Stateless MCP `2026-07-28` vs. stateful leases:** MCP `2026-07-28` has no sticky session ID. Default every tool call to **atomic checkout → execute → reset → release**. For multi-step flows requiring continuity, return an explicit `lease_id` in `structuredContent` passed back as a tool arg. Register `TasksExtension()` explicitly in FastMCP v4 for `task=True` skills.
8. **Verification split:** Run **zero-cost invariants** on every replay (types, non-nulls, row counts, math identities like `P/E ≈ Price / EPS`). Run **dual-witness cross-checks** during compilation, canary gating, post-heal verification, and periodic audits (not every live call).
9. **Healing reality:** Static redacted snapshots (with PII scrubbing + short retention) heal **extractor/parser drift** offline. **Interaction/flow drift** (new modals, async dropdowns, hover gates) requires staged live/mock replay.

---

## 3. Target Layer Architecture

Rules and forbidden imports live in [AGENTS.md](./AGENTS.md); canonical Pydantic contracts live in [contracts.py](./src/tool_engine/contracts.py).

```text
Inputs (Priors / 1-Shot Demo / Bounded Gap Curiosity)
  → Layer 1: Drivers & Safety (Playwright/CDP, SSRF guard, redactor, trace/HAR snapshots)
  → Layer 2: Discovery (structural hash graph, trace denoiser, bounded LangGraph gap explorer)
  → Layer 3: Compiler & Runtime (SkillIR, AST lint, sandboxed runner, canary gate, immutable registry, circuit breaker)
  → Layer 4: Connectors (single CapabilityManifest → MCP 2026-07-28 + FastAPI/OpenAPI + Python SDK + Session Lease Pool)
```

---

## 4. Vertical-Slice Roadmap & Live Status

Work **one checked slice at a time**. Every slice must pass `verify.ps1` and a read-only Adversarial Reviewer check before checking off `[x]`.

### Stage 0 — Rules, Skills & Core Scaffold
- [x] **Slice 0 — Agent Guardrails:** [AGENTS.md](./AGENTS.md), 8 workspace skills in `.agents/skills/`, deterministic `Stop` hook ([.agents/hooks.json](./.agents/hooks.json) + [stop-verify.ps1](./.agents/hooks/stop-verify.ps1)), [verify.ps1](./.agents/skills/autonomous-verification-loop/scripts/verify.ps1) (fails closed on missing tools).
- [x] **Slice 1 — Locked Contracts & Python Scaffold:** [pyproject.toml](./pyproject.toml), `.venv`, [contracts.py](./src/tool_engine/contracts.py) (incl. `ExtractionMode` + `TIER_EXTRACTION_MODES`), [test_contracts.py](./tests/test_contracts.py). *(Verified: ruff, mypy --strict, pytest 7/7.)*

### Stage 1 — End-to-End Zero-Token Spine *(Local Mock First)*
- [x] **Slice 2 — Security Core (`security-secrets-ssrf`):** [security.py](./src/tool_engine/security.py), [test_security.py](./tests/test_security.py) — `UrlPolicy`, SSRF/IP/CGNAT/numeric-IPv4 blocking, redirect-hop smuggling guard, single secret redactor (headers/URLs/HAR/nested dicts + cycle/budget protection). *(Verified: ruff, mypy --strict, pytest 15/15.)*
- [x] **Slice 3 — Local Mock Target App (`mock-drift-eval-harness`):** [tests/mock_app/](./tests/mock_app/) & [test_mock_app.py](./tests/test_mock_app.py) — offline FastAPI app on ephemeral bound `127.0.0.1` socket (SSR HTML, XHR JSON, CSV export, hydration JSON, 3 entity variants incl. bank + consolidated/standalone, pagination/sort/filter, iframe, open Shadow DOM, modal, traps, fault injection across all endpoints, CSRF cookie→header bridge, drift toggles `v1`/`renamed_control`/`column_swap`/`layout_variant`/`api_schema_change`). *(Verified: ruff, mypy --strict src & tests/mock_app, pytest 21/21.)*
- [x] **Slice 4 — Layer 1 Driver & CDP Network Capture (`async-playwright-cdp`):** [src/tool_engine/driver/](./src/tool_engine/driver/), [test_driver_canonical.py](./tests/test_driver_canonical.py), [test_driver_e2e.py](./tests/test_driver_e2e.py) — `SessionProvider` protocol + headless Playwright provider (pre-flight `context.route` SSRF/redirect blocking via synthetic `403`, `service_workers="block"`, `accept_downloads=False`, cancellation-safe teardown), bounded epoch-isolated `CdpNetworkSniffer` (XSSI/array/dict JSON redaction, header-name-only storage, redirect-poisoning prevention), structural URL/DOM canonicalizer, hardened 3-class `classify_action`. *(Verified: ruff, mypy --strict src, pytest 29/29 incl. real headless Chromium E2E against Slice 3 mock server.)*
- [x] **Slice 5 — 1-Shot Demo Recorder & Trace Denoiser:** [src/tool_engine/discovery/](./src/tool_engine/discovery/), [test_recorder.py](./tests/test_recorder.py) — zero-Playwright Layer 2 orchestration (`DemoStepSpec`, `ParameterLabel`, `DemoConfirmation`, `DemoBundle`), `denoise_events` preserving actions/redirects/headers, live-DOM + caller-side 3-class safety checks (incl. `type="submit"` & off-allowlist `href`/`formaction`), Windows-safe atomic save & symlink/size-capped load. *(Verified: ruff, mypy --strict src, pytest 32/32 incl. headless Chromium E2E.)*

### Stage 2 — Compiler, Sandbox & Drift Immune System
- [x] **Slice 6 — `SkillIR` Contract & Multi-Sample Differ:** [src/tool_engine/compiler/](./src/tool_engine/compiler/), [discovery/models.py](./src/tool_engine/discovery/models.py), [test_compiler_ir.py](./tests/test_compiler_ir.py) — Playwright-free Layer 3 IR (`SkillIR`, `ParamSpec`, `FieldExtractor`, `HttpStepIR`, `UiStepIR`, `InvariantSpec`), deterministic multi-sample differ (`{param_1}`→`{param_name}` binding, `domain_allowlist` intersection, CSRF consistency, non-finite JSON rejection, optional `bool_or_none`/`int_or_none`/`float_or_none`, `positive_float`/`non_empty`/`ratio_matches` synthesis, aggregate template ranking, multi-bundle UI fallback, and strict `IRProposer` validation). *(Verified: ruff, mypy --strict src, pytest 36/36 incl. subprocess Playwright-free import check.)*
- [x] **Slice 7 — AST Validator, Code Emitter, Sandbox & Registry (`ast-safe-codegen`):** [ast_guard.py](./src/tool_engine/compiler/ast_guard.py), [emitter.py](./src/tool_engine/compiler/emitter.py), [sandbox.py](./src/tool_engine/compiler/sandbox.py), [registry.py](./src/tool_engine/compiler/registry.py), [test_compiler_codegen.py](./tests/test_compiler_codegen.py) — symbol-level AST lint gate (blocks re-export/alias/dunder/top-level-exec escapes), injection-safe Tier `0`/`1` code emitter (`trust_env=False`, streaming byte cap, cross-origin header stripping, async DNS check), isolated subprocess worker (stdout-spoof redirection, minimal env + pinned `TEMP`/`TMP`, streaming byte caps, process-tree kill), and byte-exact content-addressed local registry with canary-gated promotion & rollback. *(Verified: ruff, mypy --strict src, pytest 39/39 incl. live mock-server sandbox replay with 0 LLM tokens.)*
- [x] **Slice 8 — Canary Gate & Invariant/Dual-Witness Checker:** [src/tool_engine/compiler/canary.py](./src/tool_engine/compiler/canary.py), [registry.py](./src/tool_engine/compiler/registry.py) (`record_canary_verdict`), [test_canary_gate.py](./tests/test_canary_gate.py) — zero-cost invariants (`required_keys`, `positive_float`, `non_empty`, `ratio_matches`), union-key dual-witness cross-checker (non-finite/bool/overflow guarded), self-consistent `CanaryReport`, single-root `DRAFT → VERIFIED|QUARANTINED` workflow. *(Verified: ruff, mypy --strict src, pytest 41/41 — `v1` passes **50× consecutive runs with 0 LLM tokens**; `column_swap` triggers **`CANARY_FAILED` → `QUARANTINED`** with 0% false promotion.)*
- [x] **Slice 9 — Circuit Breaker & Drift Healing (`state-machine-resilience`):** [src/tool_engine/compiler/healing.py](./src/tool_engine/compiler/healing.py), [test_healing.py](./tests/test_healing.py) — single-flight `CLOSED`/`OPEN`/`HEALING`/`QUARANTINED` breaker, PII/secret snapshot scrubber + symlink-safe retention cap, contract-preserving patch gate (blocks allowlist/`read_only`/param/invariant/canary/schema tampering), off-loop `run_canary_gate`, cancellation-safe teardown. *(Verified: ruff, mypy --strict src, pytest 44/44 — real headless Chromium `renamed_control` heals, passes canary, promotes to new `sha256`, rolls back cleanly to v1, and quarantines bad/tampered patches.)*

### Stage 3 — Connectors & Bounded Gap Discovery
- [x] **Slice 10 — Session Lease Pool & BYO-Browser Attach:** [src/tool_engine/driver/pool.py](./src/tool_engine/driver/pool.py), [src/tool_engine/driver/session.py](./src/tool_engine/driver/session.py) (`install_ssrf_route_guard`), [tests/test_session_pool.py](./tests/test_session_pool.py) — single-owner `SessionLeasePool` (`LeaseCheckout` non-Pydantic handle, bounded acquire timeout, cumulative `max_uses_per_session` rotation, idle reset to `about:blank`, extra-tab cleanup, taint eviction on `AUTH_EXPIRED`/`UI_DRIFT_DETECTED`, pinned `lease_id` exclusivity & policy checks, cancellation-safe teardown) and `ByoBrowserCdpProvider` targeting isolated contexts on a dedicated automation Chrome profile with SSRF route guard & redacted CDP attach config. *(Verified: ruff, mypy --strict src, pytest 47/47 incl. E2E SSRF redirect blocking.)*
- [x] **Slice 11 — Single-Manifest Connector (`mcp-fastapi-protocols`):** [src/tool_engine/connectors/](./src/tool_engine/connectors/), [pyproject.toml](./pyproject.toml) (`connectors` extra: `fastmcp>=4.0,<5`, `fastmcp-tasks>=4.0,<5`, `fastapi>=0.115`, `jsonschema>=4.20`), [tests/test_connectors.py](./tests/test_connectors.py) — zero-Playwright Layer 4 runtime generating stateless MCP `2026-07-28` (`server/discover` + `mcp-method` + `TasksExtension()` + `task_config` + annotations + typed `Provenance`/`data` output schema), FastAPI/OpenAPI (exact HTTP mapping for all 9 `ErrorCode` values, `Retry-After` clamped to 86400s, streaming 1 MiB body cap, `RecursionError`/non-finite JSON guards), and typed `SkillSdkClient` from one `CapabilityManifest`. Hardened against remote `$ref` SSRF (`referencing.Registry()`), non-finite floats, unshielded/failing lease cleanup, validation value echoes, and tool-name collisions. *(Verified: ruff, mypy --strict src, pytest 53/53 — 6 parallel calls on size-2 `SessionLeasePool` show zero collisions, pinning & taint eviction work cleanly.)*
- [x] **Slice 12 — Bounded Gap Explorer (LangGraph):** [src/tool_engine/discovery/gap_explorer.py](./src/tool_engine/discovery/gap_explorer.py), [src/tool_engine/discovery/__init__.py](./src/tool_engine/discovery/__init__.py) (lazy PEP 562), [src/tool_engine/driver/__init__.py](./src/tool_engine/driver/__init__.py) (lazy PEP 562 so `gap_explorer` stays Playwright-free), [pyproject.toml](./pyproject.toml) (`discovery` extra: `langgraph>=1.0,<2`), [tests/test_gap_explorer.py](./tests/test_gap_explorer.py) — deterministic `StateGraph` (`observe → plan → safety_check → act → record → halt`) with hard step/depth/token/LLM-call/visit/edge/error/rate-limit/wall-clock caps, `total_cycles` recursion guard, 3-class + URL-allowlist gate outside the LLM, NFKC/zero-width/JSON-secret/tag-breakout `fence_untrusted_text`, runtime `PlannerProposal` + `candidate_ids` enforcement, `AUTH_EXPIRED` halt, bounded `RATE_LIMITED` backoff, and canonicalized `required_routes` saturation check. *(Verified: ruff, mypy --strict src, pytest 61/61 — zero-token saturation, ping-pong stop, Delete/domain-escape/injection blocking, and Playwright-free import isolation.)*
- [x] **Slice 13 — Telemetry & Cost Ledger:** [src/tool_engine/telemetry.py](./src/tool_engine/telemetry.py), [src/tool_engine/security.py](./src/tool_engine/security.py) (`redact_text`), optional hook in [src/tool_engine/connectors/](./src/tool_engine/connectors/), [tests/test_telemetry.py](./tests/test_telemetry.py) — pure leaf `TelemetryLedger` with bounded ring buffers (`dropped_*` counters), `correlation_scope` (`MCP → Lease → Skill → Tier`), strict Tier `0`/`1` zero-token enforcement, non-vacuous `zero_token_replay_verified`, per-tier `p50`/`p95`/`avg` latency & `tier_0_share_pct`, shared `redact_text` scrubbing across drift & blocked-action audits, FastAPI `X-Correlation-ID` validation/echo, and symlink/junction/reserved-name-safe atomic JSONL export (`allow_nan=False`). *(Verified: ruff, mypy --strict src, pytest 65/65.)*

### Stage 4 — Real-World Web Validation
- [ ] Validate generic portability on **2 structurally contrasting authorized targets** (one SSR/export-heavy, one SPA/XHR-heavy) with strict rate pacing and credential vault integration.
- [ ] Compare actual compile + maintenance effort against hand-writing Playwright/`httpx` scripts with an AI editor.

### Stage 5 — Desktop Expansion (Separate Track, After Web Is Proven)
- [ ] Prefer **code-first APIs** (Photoshop **UXP / ExtendScript / ActionDescriptor** compiler exported via the same `CapabilityManifest`).
- [ ] Only introduce VM/VLM GUI drivers (`Cua` + `Agent S3`, verifying Windows/WSL2 vs. cloud host and bBoN rollout cost) for truly non-scriptable canvas apps.

---

## 5. Honest Kill / Pivot Metrics

| Metric | Target | Action If Missed |
| :--- | :--- | :--- |
| LLM tokens on Tier `0`/`1` replay | **0** | Audit compiled imports and executor path for leakage. |
| False-promotion rate on `column_swap` | **0%** | Strengthen invariants/canary cross-checks before proceeding. |
| Skills runnable via Tier `0` (not DOM clicks) | **≥60%** | Improve CDP/SSR/export/hydration detection. |
| Time: demo → verified zero-token skill | **<5 min** | Simplify `SkillIR`/UX before adding features. |
| Drift recovery on `renamed_control` | **≥80%** | Improve semantic role/label weighting and healing context. |

---

## 6. Agent Handoff Protocol

When picking up the next unchecked slice in this file:
1. Read [AGENTS.md](./AGENTS.md) and the slice's matching skill(s) in `.agents/skills/`.
2. Lock Pydantic schemas, module boundaries, and acceptance tests **before** writing implementation code (`spec-contract-first`).
3. Keep the change strictly scoped to **one vertical slice**—do not refactor unrelated layers or add unapproved dependencies.
4. Run `.agents/skills/autonomous-verification-loop/scripts/verify.ps1` and fix root causes until `ruff`, `mypy --strict`, and `pytest` pass.
5. Run a fresh **read-only Adversarial Reviewer** subagent on the changed files/diff, fix valid findings, and re-verify.
6. Check off the slice `[x]` in this file with a concise verification note before finishing.
