---
name: ast-safe-codegen
description: >-
  Guides safe compilation of exploration traces into parameterized, zero-token
  Python skills using structured templates, multi-sample differential testing,
  AST validation, sandboxing, and canary-gated promotion. Use when building
  Layer 3 compiler passes, skill registries, or self-healing code patches.
---

# Meta-Programming & Safe Code Generation

The Layer 3 "Sleep Cycle" generates executable Python code. Treat all LLM-assisted or trace-derived code as **untrusted** until it passes deterministic parameterization, AST validation, sandboxed execution, and canary regression checks.

## 1. Template / IR-First Compilation (Never Raw String Dumps)

- Compile raw traces into a typed Intermediate Representation (`SkillIR` / Pydantic model) first: parameters, target route template, HTTP/locator steps, extractor mappings, and assertions.
- Render executable Python from strict Jinja/AST templates—not free-form f-strings or raw LLM code blobs.
- Compiled Tier 0/1 skills must be **pure, self-contained, zero-token modules**: they may import only approved runtime helpers (`httpx`, `selectolax`, `pydantic`, `playwright.async_api`, repo runtime contracts) — never `langgraph`, `stagehand`, LLM clients, `mcp`, or `fastapi`.

## 2. Multi-Sample Differential Parameterization

Never generalize a skill from a single trace (e.g., hardcoding `"TCS"`):
1. Require **at least 2–3 distinct canary inputs** (e.g., `"TCS"`, `"INFY"`, `"HDFCBANK"`).
2. Diff the captured requests, URLs, query params, headers, and DOM/JSON outputs across samples:
   - Values that vary directly with the input become typed function parameters (`ticker: str`).
   - Constants stay template literals.
   - Structural variations (e.g., missing metric, banks vs. manufacturing table layout) become explicit schema fields (`float | None`) or branched extractors—never silent crashes or wrong-column matches.

## 3. Mandatory Python `ast` Validation Gate

Before saving or loading any generated or self-healed Python module, run an `ast.parse` validator that enforces:
- **Syntax & structure:** Exactly the expected async function signature with full type annotations and Pydantic return model.
- **Import allowlist:** Reject any `import` / `from ... import` outside an explicit per-tier allowlist (e.g., allow `httpx`, `pydantic`, `typing`, `datetime`, `selectolax`, `playwright.async_api` where tier permits).
- **Banned constructs & calls:** Reject `eval`, `exec`, `compile`, `__import__`, `open`, `subprocess`, `os.system`, `shutil`, `socket`, `pickle`, `globals`/`locals` mutation, and dynamic `getattr`/`setattr` with non-literal names.
- **Deterministic checks:** Reject `wait_for_timeout` and bare `except:` / `except Exception: pass` nodes (`ast.ExceptHandler`).
- Compute and store `code_sha256` and `ast_verified = True` on the `SkillArtifact`.

## 4. Sandbox Execution & Failure Containment

- Never run candidate or unverified skills directly inside the main orchestrator process with full privileges.
- Execute candidate skills in an isolated worker/subprocess with explicit wall-clock timeout, memory/output size cap, and restricted environment (no host secrets beyond the leased session token).
- Catch and map runtime failures to the canonical error taxonomy (`UI_DRIFT_DETECTED`, `INVALID_SCHEMA`, `TIMEOUT`, `AUTH_EXPIRED`, `RATE_LIMITED`) so one broken skill cannot crash the registry or other skills.

## 5. Canary-Gated Promotion (No Blind Hot-Swapping)

A single Pydantic type check (`pe_ratio: float`) does **not** catch silent wrong-data bugs (e.g., scraping Standalone instead of Consolidated, or the adjacent column).
- Every `SkillArtifact` starts in `DRAFT` (or `QUARANTINED` for self-healed patches).
- Promote to `VERIFIED` **only** when:
  1. AST validation passes.
  2. `mypy --strict` passes on the generated module.
  3. All canary/golden regression cases pass (expected values/ranges + cross-field invariants) across at least 2 distinct inputs.
- Preserve the previous `VERIFIED` version and emit a structured diff log on every patch so rollback is instant.

## Verification Checklist

- Unit tests prove the AST validator **rejects** disallowed imports, `eval`/`exec`, `subprocess`, bare `except: pass`, and wrong signatures.
- End-to-end compiler test generates a Tier 0/1 skill from mock multi-sample traces, verifies it executes with zero LLM calls, and rejects a drifted mock selector that returns the wrong column.
