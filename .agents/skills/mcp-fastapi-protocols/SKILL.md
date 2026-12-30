---
name: mcp-fastapi-protocols
description: >-
  Enforces strict protocol precision for the Layer 4 Connector Layer: stateless
  MCP 2026-07-28 (server/discover, structured outputs, tool annotations, MCP
  Tasks extension), FastAPI/OpenAPI parity from a single Capability Manifest,
  and safe session-pool leasing. Use when building or modifying MCP servers,
  REST endpoints, Python SDK exports, or session pooling.
---

# Protocol Precision (MCP `2026-07-28` & FastAPI)

Layer 4 is the only surface external agents and applications see. Keep it strictly typed, stateless at the protocol edge, generated from a single `CapabilityManifest`, and completely sealed against Layer 1–3 internals.

## 1. Single Source of Truth (`CapabilityManifest`)

- Never hand-maintain three separate definitions for MCP tools, FastAPI routes, and Python SDK wrappers.
- Generate all three from the locked `CapabilityManifest` (Pydantic v2 models + JSON Schema I/O + `Provenance` + error code envelope).
- Enforce complete isolation: no `playwright`, `CDPSession`, raw HTML, CSS selectors, or stack traces may ever appear in Connector signatures or responses.

## 2. MCP `2026-07-28` Compliance

Use `fastmcp` (v4+ with `fastmcp[tasks]` / `fastmcp-tasks` for background tasks):
- **Stateless Streamable HTTP transport** with per-request `_meta` handling—do not rely on legacy stateful initialization sessions.
- **`server/discover` support:** Ensure the server accurately exposes `supportedVersions` (`["2026-07-28"]`), `capabilities`, `serverInfo`, and concise `instructions` (plus appropriate cache metadata).
- **Structured outputs:** Return typed objects matching each tool's declared JSON Schema (including `Provenance` and standardized `status`/`error_code`), not arbitrary prose strings.
- **Tool annotations:** Mark every exported skill accurately from the manifest (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) so host agents can apply permission gates.
- **Long-running skills (`io.modelcontextprotocol/tasks`):** Register `TasksExtension()` and mark slow/multi-page skills with `task=True` so clients receive a durable `taskId` and poll via `tasks/get` / `tasks/cancel` instead of timing out HTTP connections.

## 3. FastAPI / OpenAPI Precision

- Declare explicit `response_model`, `status_code`, and typed error responses on every route.
- Map the canonical error enum consistently to HTTP status codes:
  - `OK` → `200`
  - `INVALID_SCHEMA` → `422`
  - `AUTH_EXPIRED` → `401`
  - `SCOPE_VIOLATION` → `403`
  - `RATE_LIMITED` → `429` (include `Retry-After` when known)
  - `TIMEOUT` → `504`
  - `UI_DRIFT_DETECTED` / `CANARY_FAILED` → `502` or `503` (with structured JSON body containing `error_code`, `skill_id`, `tier_used`, never raw tracebacks)
  - `TRANSIENT_NETWORK_ERROR` → `503`
- Validate generated OpenAPI JSON in tests (no untyped `object` schemas or missing error envelopes).

## 4. Stateless RPC ↔ Stateful Browser Pool Leasing

Because MCP `2026-07-28` and REST are stateless while Playwright browser sessions are stateful:
- Wrap browser/app contexts in an explicit **Session Pool** with `async with pool.acquire(app_id, timeout=...) as lease:`.
- Enforce **single-owner locking** per leased page/context so concurrent calls never collide on the same tab.
- **State Routing:** Before executing a skill, check preconditions on the leased session and navigate deterministically to the required canonical route; reset transient UI state (open modals, dirty filters) on release or discard tainted contexts on `AUTH_EXPIRED`/`UI_DRIFT_DETECTED`.
- Enforce bounded queue/acquire timeouts returning `TIMEOUT` / `RATE_LIMITED` rather than hanging indefinitely.

## Verification Checklist

- Contract tests validate the generated MCP `server/discover` response, tool annotations, structured output schema, and `task=True` lifecycle (`tasks/get`, `tasks/cancel`).
- FastAPI tests validate OpenAPI schema generation and exact HTTP status mapping for every canonical error code.
- Concurrency test fires parallel requests against a pool of size 1–2 and proves strict lease isolation (no tab collision) and clean release on exceptions.
