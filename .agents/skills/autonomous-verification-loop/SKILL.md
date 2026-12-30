---
name: autonomous-verification-loop
description: >-
  Executes the run-fail-fix-prove verification loop using ruff, mypy (strict),
  pytest, and headless Playwright tests against local mock targets. Use after
  any code edit and before reporting any implementation task as complete.
---

# Autonomous Verification Loop

Never trust static reading alone. Prove every change by running the checks, reading failures, fixing root causes, and re-running until green.

## Standard Verification Command (Windows PowerShell)

Run the repository helper script from the workspace root:

```powershell
powershell -ExecutionPolicy Bypass -File .\.agents\skills\autonomous-verification-loop\scripts\verify.ps1
```

Optional flags:
- `-Target <path>` — run pytest on a narrower slice while iterating (always run the full suite once before finishing).
- `-SkipE2E` — skip Playwright tests during pure schema/AST unit iteration (never skip when touching Layer 1 or compiled UI skills).

## Manual Loop Steps

1. **Lint & format check**
   - `ruff check .`
   - `ruff format --check .`
2. **Strict static typing**
   - `mypy --strict src`
3. **Unit & integration tests**
   - `pytest` (use `-m "not e2e"` only during fast inner-loop edits; run full suite including headless Playwright E2E against the local mock app before completion).
4. **Diagnose and fix failures**
   - Read the full traceback/selector error—do not guess.
   - For Playwright failures, capture trace/DOM snapshot/console errors from the failing test before changing locators.
   - **Retry budget:** After 3 failed fix attempts on the same issue, stop and report the exact blocker, root-cause hypothesis, and output instead of thrashing.
5. **Anti-cheat rules**
   - Never delete, skip, or weaken an assertion just to turn tests green.
   - Never silence `mypy --strict` with blanket `# type: ignore` or switch parameters to `Any` unless a third-party stub truly requires a narrow, commented ignore.
   - Never run automated discovery/test loops against live anti-bot production sites (e.g., Screener, Trendlyne); use the local mock web app with deterministic DOM-drift toggles.

## Completion Report Format

Always report concisely what actually ran:
- Commands executed and exit status (`ruff`, `mypy`, `pytest`, Playwright E2E)
- Any skipped checks and the exact reason (e.g., tool not yet installed, repo scaffold not created yet)
