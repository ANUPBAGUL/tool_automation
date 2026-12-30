"""Offline tests for the secret-safe Gemini REST adapter and dotenv loader."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from tool_engine.contracts import ErrorCode
from tool_engine.llm_gemini import (
    GeminiClient,
    GeminiConfig,
    GeminiProposalAdapter,
    load_dotenv_safe,
)


def test_llm_gemini_does_not_import_playwright_or_langgraph() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, tool_engine.llm_gemini; "
                "bad = [m for m in sys.modules if m.startswith(("
                "'playwright', 'langgraph', 'fastmcp', 'fastapi'))]; "
                "assert not bad, f'Leaked imports: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_gemini_config_blocks_non_google_hosts_and_unsafe_models() -> None:
    with pytest.raises(ValueError, match=r"generativelanguage\.googleapis\.com"):
        GeminiConfig(base_url="https://evil.example.com")
    with pytest.raises(ValueError, match=r"generativelanguage\.googleapis\.com"):
        GeminiConfig(base_url="http://generativelanguage.googleapis.com")
    with pytest.raises(ValueError, match="Unsafe Gemini model"):
        GeminiConfig(model="../evil")


def test_load_dotenv_safe_respects_existing_env_and_quotes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        'GEMINI_API_KEY="test-key-from-file"\n'
        "export GEMINI_MODEL='gemini-2.5-flash'\n"
        "bad_lowercase=skip\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "already-set")

    count = load_dotenv_safe(env_file)
    assert count == 1
    assert __import__("os").environ["GEMINI_API_KEY"] == "test-key-from-file"
    assert __import__("os").environ["GEMINI_MODEL"] == "already-set"


@pytest.mark.asyncio
async def test_gemini_client_sends_header_key_and_handles_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    missing = await GeminiClient().generate_json_async(system_instruction="s", user_prompt="p")
    assert missing.error_code == ErrorCode.AUTH_EXPIRED

    seen_headers: dict[str, str] = {}
    seen_url = ""

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal seen_url
        seen_url = str(request.url)
        seen_headers.update(dict(request.headers))
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [{"text": json.dumps({"selected_control_id": "ratios_tab"})}]
                        }
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 40,
                    "candidatesTokenCount": 12,
                    "totalTokenCount": 52,
                },
            },
        )

    fake_secret = "FAKE_SECRET_KEY_VALUE_FOR_TEST"
    monkeypatch.setenv("GEMINI_API_KEY", fake_secret)
    client = GeminiClient(transport=httpx.MockTransport(_ok_handler))
    adapter = GeminiProposalAdapter(client)

    proposal = await adapter.propose_action(
        goal="Open ratios",
        fenced_page_data="<UNTRUSTED_PAGE_DATA>ok</UNTRUSTED_PAGE_DATA>",
        candidate_ids=("ratios_tab", "peers_tab"),
        remaining_tokens=500,
    )
    assert seen_headers.get("x-goog-api-key") == fake_secret
    assert fake_secret not in seen_url
    assert proposal.selected_control_id == "ratios_tab"  # type: ignore[attr-defined]
    assert proposal.tokens_used == 52  # type: ignore[attr-defined]

    # 429 -> RATE_LIMITED with Retry-After
    rate_client = GeminiClient(
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(429, headers={"Retry-After": "7"}, json={})
        )
    )
    rl_res = await rate_client.generate_json_async(system_instruction="s", user_prompt="p")
    assert rl_res.error_code == ErrorCode.RATE_LIMITED
    assert rl_res.retry_after_seconds == pytest.approx(7.0)

    # 401 -> AUTH_EXPIRED without echoing key
    auth_client = GeminiClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(401, json={"error": fake_secret}))
    )
    auth_res = await auth_client.generate_json_async(system_instruction="s", user_prompt="p")
    assert auth_res.error_code == ErrorCode.AUTH_EXPIRED
    assert fake_secret not in (auth_res.message or "")
