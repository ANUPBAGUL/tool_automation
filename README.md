# Tool_automation (`tool-engine`)

**Autonomous Tool-Discovery & Zero-Token Skill Engine** ("Hands & Eyes" core).

Instead of burning LLM tokens on every browser click like a generic Playwright MCP server, `tool-engine` records minimal demos, discovers the cheapest reliable data exit (preferring Tier `0` API/SSR/hydration over Tier `1` Playwright scripts), compiles **AST-linted, canary-verified, zero-token Python skills**, detects silent wrong-data drift (e.g., `column_swap`), and exports a single `CapabilityManifest` to **MCP `2026-07-28`**, **FastAPI/OpenAPI**, and a typed **Python SDK**.

See [AGENTS.md](./AGENTS.md) for engineering rules and [plan.md](./plan.md) for locked decisions & roadmap.

---

## Architecture (4 Decoupled Layers)

| Layer | Package | Responsibility |
| :--- | :--- | :--- |
| **Layer 1: Drivers & Safety** | `src/tool_engine/driver/`, `security.py` | Playwright/CDP capture, SSRF & redirect blocking, secret redaction, `SessionLeasePool`, dedicated-profile `ByoBrowserCdpProvider` |
| **Layer 2: Discovery** | `src/tool_engine/discovery/` | 1-shot demo recorder/denoiser + bounded LangGraph gap explorer with 3-class action gate & prompt-injection fencing |
| **Layer 3: Compiler & Runtime** | `src/tool_engine/compiler/` | `SkillIR` multi-sample differ, AST lint gate, Tier `0`/`1` code emitter, isolated subprocess runner, content-addressed registry, canary/dual-witness gate, circuit-breaker healing |
| **Layer 4: Connectors** | `src/tool_engine/connectors/`, `telemetry.py` | Single `CapabilityManifest` → stateless MCP `2026-07-28` (`TasksExtension`), FastAPI/OpenAPI, Python SDK, correlation-tracked cost ledger |

---

## Quick Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,connectors,discovery]"
.\.venv\Scripts\python.exe -m playwright install chromium
```

Verify the full test suite (ruff, mypy strict, pytest + headless Chromium mock E2E):

```powershell
powershell -ExecutionPolicy Bypass -File .\.agents\skills\autonomous-verification-loop\scripts\verify.ps1
```

Optional Gemini LLM proposer setup (used only with `--use-gemini` at compile/heal time; replay remains 0 LLM tokens):

```powershell
Copy-Item .env.example .env
# Open .env locally and replace the placeholder with your real GEMINI_API_KEY
```

---

## Onboarding Any New Web Application (`tool-engine` CLI)

> Note: Replace `.\.venv\Scripts\tool-engine.exe` with `.\.venv\Scripts\python.exe -m tool_engine.cli` if running from a source checkout without reinstalling console scripts.

1. **Scaffold a target folder** (ignored by git so live app data/traces never commit):
   ```powershell
   .\.venv\Scripts\tool-engine.exe init-target my_portal --base-url https://example.com
   ```
   Copy/adapt [templates/target_config.example.json](./templates/target_config.example.json) if you need `byo_cdp` auth against a **dedicated** automation Chrome profile (never your daily browser).

2. **Record a 1-shot redacted demo bundle:**
   ```powershell
   .\.venv\Scripts\tool-engine.exe record `
     --config targets\my_portal\target.json `
     --steps targets\my_portal\demos\steps.example.json `
     --bundle-id demo_sample_1 `
     --output-dir targets\my_portal\demos
   ```

3. **Compile, AST-lint, canary-verify, and publish to the content-addressed registry:**
   ```powershell
   .\.venv\Scripts\tool-engine.exe compile `
     targets\my_portal\demos\demo_sample_1.json `
     targets\my_portal\demos\demo_sample_2.json `
     --skill-id get_quote `
     --registry-dir targets\my_portal\registry `
     --canary-file targets\my_portal\canaries.json `
     --promote
   ```

4. **Replay at 0 LLM tokens (with telemetry verification):**
   ```powershell
   .\.venv\Scripts\tool-engine.exe replay `
     --app-id my_portal `
     --skill-id get_quote `
     --args '{"ticker": "TCS"}' `
     --registry-dir targets\my_portal\registry
   ```

5. **Serve over FastAPI/OpenAPI or stateless MCP `2026-07-28`:**
   ```powershell
   .\.venv\Scripts\tool-engine.exe serve `
     --manifest targets\my_portal\manifest.json `
     --registry-dir targets\my_portal\registry `
     --protocol mcp `
     --port 8080
   ```

---

## Safety & Current Scope Notes

- **Authorized targets only:** Respect each target's Terms of Service and rate limits. Never bypass CAPTCHA/anti-bot gates.
- **3-class action gate:** `PERSISTENT_SIDE_EFFECT` actions (`delete`, `submit`, `pay`, `logout`, etc.) are hard-blocked during autonomous discovery.
- **Sandbox boundary:** Local CLI replays run inside an isolated subprocess (`sandbox.py`); wrap untrusted production skills in a locked-down container/Docker runtime.
- **Desktop apps (e.g., DJI Studio, Photoshop):** Planned separately under **Stage 5** behind the same Layer 1 driver contracts.
