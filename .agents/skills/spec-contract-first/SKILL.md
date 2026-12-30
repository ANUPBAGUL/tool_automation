---
name: spec-contract-first
description: >-
  Enforces spec-driven, contract-first design before writing implementation code
  in Tool_automation. Use whenever designing or adding a new layer component,
  driver, discovery node, compiler pass, connector endpoint, Pydantic schema,
  or multi-file feature to prevent vibe architecting and cross-layer coupling.
---

# Spec-Driven & Contract-First Discipline

Never jump straight into implementation code for a driver, discovery engine, compiler, or connector. Lock the contract and vertical slice first.

## Workflow

1. **Identify the layer and slice**
   - Check module boundaries in [layer-contracts.md](./references/layer-contracts.md).
   - Confirm the change is a **single vertical slice** (one cohesive capability + its tests, ideally one layer or a thin end-to-end seam). If the task spans multiple unrelated slices, split it and confirm scope before coding.

2. **Check existing code & dependencies first**
   - Search the repo for existing schemas, error codes, and helpers before creating new files.
   - Verify every external library is in the approved stack in `AGENTS.md`. Do **not** silently add new libraries or duplicate functionality (e.g., wrapping Stagehand's cache with a second ad-hoc cache).

3. **Lock Pydantic contracts before writing logic**
   - Define or update the exact Pydantic v2 models (`ConfigDict(extra="forbid", frozen=True)` where appropriate) for:
     - Inputs & preconditions (including required route/session state)
     - Outputs & **data provenance** (`source_url`, `fetched_at`, `tier`, `schema_version`, optional `mode`/`cache_ttl`)
     - Explicit result envelope / error codes (no untyped `dict[str, Any]` returns across layers)
   - Write the `Protocol` / abstract interface for the boundary so tests can use fakes/mocks without live browsers.

4. **Check for hidden coupling**
   - Ensure Layer 0/1 compiled skills never import discovery, LangGraph, LLM SDKs, or MCP/FastAPI.
   - Ensure Layer 4 connectors never return Playwright objects, raw HTML/DOM handles, or CDP dicts.

5. **Write failing contract/unit tests, then implement**
   - List 3–5 concrete acceptance tests for the slice (happy path + at least 2 edge/error cases).
   - Implement only what is needed to pass those tests cleanly.
   - Run the verification loop (`autonomous-verification-loop`) before claiming completion.

## Output Checklist (Before Editing Implementation Files)

- Target layer(s) and exact files to create/modify
- Locked Pydantic input/output/error schemas
- Boundary invariants verified (no forbidden imports, no duplicate helpers)
- Acceptance test cases for this slice
