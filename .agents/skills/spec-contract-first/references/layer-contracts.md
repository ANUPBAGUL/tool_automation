# Layer Contracts & Core Artifacts

Reference boundaries for the four decoupled layers defined in `idea.txt`.
Implemented as strict Pydantic v2 models in `src/tool_engine/contracts.py`.

## Standardized Error Taxonomy

Every layer returns or raises typed errors mapped to this canonical enum:

- `OK` — Action succeeded and post-conditions/provenance passed.
- `AUTH_EXPIRED` — Session cookie, token, or login wall detected; requires credential vault refresh.
- `RATE_LIMITED` — HTTP 429, anti-bot challenge, or cooldown gate triggered.
- `UI_DRIFT_DETECTED` — Expected locator, schema, or structural hash mismatch (triggers Tier 2/3 healing, not silent pass).
- `SCOPE_VIOLATION` — URL/route outside domain allowlist or action classified as `PERSISTENT_SIDE_EFFECT`.
- `TIMEOUT` — Operation exceeded explicit step, action, or wall-clock budget.
- `INVALID_SCHEMA` — Input or extracted payload failed Pydantic validation.
- `CANARY_FAILED` — Candidate skill or auto-healed patch failed golden/invariant regression checks.
- `TRANSIENT_NETWORK_ERROR` — Temporary DNS/TLS/5xx/connection reset error eligible for bounded backoff.

## Canonical Inter-Layer Artifacts

### 1. `RawTraceEvent` (Layer 1 → Layer 2/3)
- `trace_id: str`, `step_index: int`, `timestamp: datetime` (timezone-aware)
- `action_class: ActionClass` (`READ` | `REVERSIBLE_UI` | `PERSISTENT_SIDE_EFFECT`)
- `canonical_route: str` (e.g., `/company/{ticker}/`, not `/company/TCS/`)
- `structural_hash: str` (template hash stripped of entity data)
- `locator_candidates: tuple[LocatorSpec, ...]` (role/label/text/test-id preferred)
- `network_events: tuple[CapturedRequestResponse, ...]` (`method`, `url_template`, `status_code`, redacted `header_names` only, optional `body_sample`/`content_type`)
- `dom_changed: bool`, `route_changed: bool`

### 2. `DiscoveryMap` (Layer 2 → Layer 3)
- `app_id: str`, `domain_allowlist: tuple[str, ...]`, `map_version: str`
- `states: dict[str, CanonicalStateNode]` (key matches `structural_hash`; unique `control_id` per state)
- `edges: tuple[StateTransitionEdge, ...]` (`from_state`, `to_state`, `action`, `observed_count`, `surprise_rate`, `blocked: bool`)
- `stop_reason: Literal["SATURATED", "STEP_BUDGET", "TOKEN_BUDGET", "MANUAL_STOP", "BLOCKED"]` (`SATURATED` requires non-empty `states`)

### 3. `SkillArtifact` (Layer 3 internal registry)
- `skill_id: str`, `version: str`, `tier: Literal[0, 1, 2, 3]`, `extraction_mode: Literal["export", "api", "ssr_html", "hydration", "ui_script", "dom_llm", "vlm"]`
- `input_model: str`, `output_model: str` (references to locked Pydantic schemas)
- `preconditions: tuple[str, ...]`, `postconditions: tuple[str, ...]`
- `canary_cases: tuple[CanaryCase, ...]` (minimum 2 unique `case_id`s with distinct input payloads required for `VERIFIED`)
- `status: Literal["DRAFT", "QUARANTINED", "VERIFIED", "DEGRADED"]`
- `circuit_state: Literal["CLOSED", "OPEN", "HEALING", "QUARANTINED"]` (must match `status`: `VERIFIED→CLOSED`, `QUARANTINED→QUARANTINED`, `DEGRADED→OPEN|HEALING`)
- `code_sha256: str` (64 lowercase hex), `ast_verified: bool`

### 4. `CapabilityManifest` (Layer 3 → Layer 4)
- `organism_id: str`, `manifest_version: str`
- `skills: tuple[ExportedSkillSpec, ...]` (safe snake_case `name`, `description`, JSON Schema I/O, `read_only`, `destructive`, `tier`, `p95_latency_ms`, `async_task`)
- Generated outputs from this **single** manifest:
  1. MCP `2026-07-28` server (`server/discover` + structured outputs + `tasks` extension for long-running skills)
  2. FastAPI / OpenAPI spec
  3. Typed Python SDK wrappers

### 5. `Provenance` & `SkillResult[T]`
- `Provenance`: `source_url`, `fetched_at` (tz-aware), `tier_used`, optional `extraction_mode`, `schema_version`, `cache_hit`, `mode`
- `SkillResult[T]`: `error_code`, `data`, `message`, `provenance`, `skill_id`, `tier_used`, `retry_after_seconds` (finite `>= 0`). Non-`OK` requires `data is None` and non-blank `message`; `tier_used` must match `provenance.tier_used` when both are set.
