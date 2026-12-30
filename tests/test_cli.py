"""Tests for the reusable ``tool-engine`` CLI boilerplate."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from tests.mock_app.server import running_mock_server
from tool_engine.cli import TargetConfig, main
from tool_engine.contracts import ActionClass, CapturedRequestResponse, RawTraceEvent
from tool_engine.discovery.models import DemoBundle, DemoConfirmation, ParameterLabel
from tool_engine.discovery.recorder import save_demo_bundle


def test_cli_does_not_eagerly_import_playwright_or_connectors() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, tool_engine.cli; "
                "bad = [m for m in sys.modules if m.startswith(("
                "'playwright', 'fastmcp', 'fastapi', 'uvicorn', 'langgraph'))]; "
                "assert not bad, f'Leaked imports: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_cli_init_target_scaffolds_valid_config(tmp_path: Path) -> None:
    rc = main(
        [
            "init-target",
            "sample_app",
            "--base-url",
            "https://example.com",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    target_dir = tmp_path / "sample_app"
    cfg = TargetConfig.model_validate_json((target_dir / "target.json").read_bytes())
    assert cfg.app_id == "sample_app"
    assert cfg.url_policy.allowed_hosts == ("example.com",)
    assert (target_dir / "demos" / "steps.example.json").is_file()
    assert (target_dir / "manifest.json").is_file()

    # Refuses overwriting non-empty directory without --force
    assert (
        main(
            [
                "init-target",
                "sample_app",
                "--base-url",
                "https://example.com",
                "--output-dir",
                str(tmp_path),
            ]
        )
        == 2
    )


def test_cli_compile_promote_and_zero_token_replay_e2e(tmp_path: Path, capsys: object) -> None:
    with running_mock_server() as base_url:
        demos_dir = tmp_path / "demos"
        registry_dir = tmp_path / "registry"

        import httpx

        def _bundle(bundle_id: str, ticker: str) -> Path:
            api_url = f"{base_url}/api/company/{ticker}/ratios?mode=consolidated"
            resp = httpx.get(api_url, trust_env=False, timeout=5.0)
            resp.raise_for_status()
            bundle = DemoBundle(
                bundle_id=bundle_id,
                app_id="mock_cli_app",
                domain_allowlist=("127.0.0.1",),
                created_at=datetime.now(UTC),
                confirmation=DemoConfirmation(
                    skill_name="get_quote",
                    target_description="Fetch quote JSON",
                    parameters=(
                        ParameterLabel(
                            name="ticker",
                            sample_value=ticker,
                            description="Company ticker symbol",
                        ),
                    ),
                ),
                events=(
                    RawTraceEvent(
                        trace_id=bundle_id,
                        step_index=0,
                        timestamp=datetime.now(UTC),
                        action_class=ActionClass.READ,
                        canonical_route="/company/{param_1}/",
                        structural_hash="h_company",
                        dom_changed=True,
                        route_changed=True,
                        network_events=(
                            CapturedRequestResponse(
                                method="GET",
                                url_template="/api/company/{param_1}/ratios?mode=consolidated",
                                status_code=200,
                                content_type="application/json",
                                body_sample=resp.text,
                            ),
                        ),
                    ),
                ),
            )
            return save_demo_bundle(bundle, demos_dir)

        b1 = _bundle("demo_tcs", "TCS")
        b2 = _bundle("demo_infy", "INFY")

        canary_file = tmp_path / "canaries.json"
        canary_file.write_text(
            json.dumps({"static_kwargs": {"base_url": base_url}}),
            encoding="utf-8",
        )

        # Compile + canary verify + promote via CLI
        rc_comp = main(
            [
                "compile",
                str(b1),
                str(b2),
                "--skill-id",
                "get_quote",
                "--registry-dir",
                str(registry_dir),
                "--canary-file",
                str(canary_file),
                "--promote",
            ]
        )
        assert rc_comp == 0
        comp_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
        assert comp_out["status"] == "VERIFIED"
        assert comp_out["promoted"] is True
        assert comp_out["tier"] == 0

        # Replay active skill in sandbox at 0 LLM tokens via CLI
        rc_rep = main(
            [
                "replay",
                "--app-id",
                "mock_cli_app",
                "--skill-id",
                "get_quote",
                "--registry-dir",
                str(registry_dir),
                "--args",
                json.dumps({"ticker": "TCS", "base_url": base_url}),
            ]
        )
        assert rc_rep == 0
        rep_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
        assert rep_out["error_code"] == "OK"
        assert rep_out["zero_token_replay_verified"] is True
        assert rep_out["tier_used"] == 0
