"""Offline tests for the secret-safe OpenCode (OpenAI-compatible) REST adapter."""

from __future__ import annotations

import json
import subprocess
import sys

import httpx
import pytest

from tool_engine.contracts import ErrorCode
from tool_engine.llm_opencode import (
    OpenCodeClient,
    OpenCodeConfig,
    OpenCodeProposalAdapter,
)


def test_llm_opencode_does_not_import_playwright_or_langgraph() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, tool_engine.llm_opencode; "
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


def test_opencode_config_blocks_non_opencode_hosts_and_unsafe_models() -> None:
    with pytest.raises(ValueError, match=r"opencode\.ai"):
        OpenCodeConfig(base_url="https://evil.example.com")
    with pytest.raises(ValueError, match=r"opencode\.ai"):
        OpenCodeConfig(base_url="http://opencode.ai/inference/openai")
    with pytest.raises(ValueError, match="Unsafe OpenCode model"):
        OpenCodeConfig(model="../evil")


@pytest.mark.asyncio
async def test_opencode_client_bearer_header_and_error_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OPENCODE_API_KEY", raising=False)
    monkeypatch.delenv("OPENCODE_MODEL", raising=False)
    missing_key = await OpenCodeClient().generate_json_async(
        system_instruction="s", user_prompt="p"
    )
    assert missing_key.error_code == ErrorCode.AUTH_EXPIRED

    fake_secret = "FAKE_OPENCODE_SECRET_VALUE"
    monkeypatch.setenv("OPENCODE_API_KEY", fake_secret)
    missing_model = await OpenCodeClient().generate_json_async(
        system_instruction="s",
        user_prompt="p",
    )
    assert missing_model.error_code == ErrorCode.INVALID_SCHEMA

    monkeypatch.setenv("OPENCODE_MODEL", "deepseek-v4.1-flash")
    seen_headers: dict[str, str] = {}
    seen_url = ""

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal seen_url
        seen_url = str(request.url)
        seen_headers.update(dict(request.headers))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({"selected_control_id": "ratios_tab"}),
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 30,
                    "completion_tokens": 10,
                    "total_tokens": 40,
                },
            },
        )

    client = OpenCodeClient(transport=httpx.MockTransport(_ok_handler))
    adapter = OpenCodeProposalAdapter(client)

    proposal = await adapter.propose_action(
        goal="Open ratios",
        fenced_page_data="<UNTRUSTED_PAGE_DATA>ok</UNTRUSTED_PAGE_DATA>",
        candidate_ids=("ratios_tab", "peers_tab"),
        remaining_tokens=500,
    )
    assert seen_headers.get("authorization") == f"Bearer {fake_secret}"
    assert seen_url == "https://opencode.ai/inference/go/openai/v1/chat/completions"
    assert fake_secret not in seen_url
    assert proposal.selected_control_id == "ratios_tab"  # type: ignore[attr-defined]
    assert proposal.tokens_used == 40  # type: ignore[attr-defined]

    # Env override to non-opencode host is SSRF-blocked
    monkeypatch.setenv("OPENCODE_BASE_URL", "https://evil.example.com")
    blocked_res = await client.generate_json_async(system_instruction="s", user_prompt="p")
    assert blocked_res.error_code == ErrorCode.SCOPE_VIOLATION
    monkeypatch.delenv("OPENCODE_BASE_URL", raising=False)

    # 429 -> RATE_LIMITED with Retry-After
    rl_client = OpenCodeClient(
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(429, headers={"Retry-After": "9"}, json={})
        )
    )
    rl_res = await rl_client.generate_json_async(system_instruction="s", user_prompt="p")
    assert rl_res.error_code == ErrorCode.RATE_LIMITED
    assert rl_res.retry_after_seconds == pytest.approx(9.0)

    # 401 -> AUTH_EXPIRED without echoing key
    auth_client = OpenCodeClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(401, json={"error": fake_secret}))
    )
    auth_res = await auth_client.generate_json_async(system_instruction="s", user_prompt="p")
    assert auth_res.error_code == ErrorCode.AUTH_EXPIRED
    assert fake_secret not in (auth_res.message or "")
