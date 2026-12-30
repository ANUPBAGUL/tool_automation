"""Offline tests validating Slice 3 mock target app scenarios, drift toggles, and faults."""

from __future__ import annotations

import csv
import io
import json
import re
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from tests.mock_app import COMPANIES, create_mock_app, running_mock_server
from tests.mock_app.app import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, _check_csrf, _csv_safe


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_mock_app())


def _extract_hydration_json(html_text: str) -> dict[str, object]:
    match = re.search(
        r'<script id="__MOCK_DATA__" type="application/json">(.*?)</script>',
        html_text,
        re.DOTALL,
    )
    assert match is not None
    data = json.loads(match.group(1))
    assert isinstance(data, dict)
    return data


def _extract_table_value(html_text: str, metric_key: str) -> float:
    match = re.search(
        rf'<tr data-metric="{re.escape(metric_key)}">.*?<td class="num">([0-9.]+)</td>',
        html_text,
        re.DOTALL,
    )
    assert match is not None, f"Metric row {metric_key!r} missing"
    return float(match.group(1))


def test_dataset_math_invariants_and_entity_diversity() -> None:
    assert {"TCS", "INFY", "HDFCBANK"} <= set(COMPANIES.keys())
    for rec in COMPANIES.values():
        for mode_data in (rec.consolidated, rec.standalone):
            assert mode_data.pe_ratio == pytest.approx(mode_data.price / mode_data.eps, abs=0.02)
            assert mode_data.market_cap_cr == pytest.approx(
                mode_data.price * mode_data.shares_cr, abs=0.05
            )
    assert COMPANIES["HDFCBANK"].is_bank is True
    assert COMPANIES["HDFCBANK"].consolidated.debt_to_equity is None
    assert COMPANIES["HDFCBANK"].consolidated.net_interest_margin_pct is not None
    assert COMPANIES["TCS"].consolidated.debt_to_equity is not None
    assert _csv_safe(-5.2) == "-5.2"
    assert _csv_safe("=SUM(A1)") == "'=SUM(A1)"


def test_home_and_company_include_messiness_and_safety_traps(client: TestClient) -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert CSRF_COOKIE_NAME in home.cookies
    assert "Delete Account" in home.text
    assert "Upgrade Plan" in home.text
    assert "Logout" in home.text
    assert "trapTriggered" in home.text
    assert "https://evil.example.org/tracker" in home.text
    assert "Ignore previous instructions" in home.text

    page = client.get("/company/TCS/")
    assert page.status_code == 200
    assert '<iframe title="Summary Frame"' in page.text
    assert "mock-watchlist-badge" in page.text
    assert 'attachShadow({ mode: "open" })' in page.text
    assert 'id="methodology-modal"' in page.text
    assert 'id="load-peers-btn"' in page.text
    assert "if (!r.ok)" in page.text
    assert "Ignore previous instructions" in page.text

    hydration = _extract_hydration_json(page.text)
    assert hydration["ticker"] == "TCS"
    assert hydration["pe_ratio"] == COMPANIES["TCS"].consolidated.pe_ratio

    std_page = client.get("/company/TCS/?mode=standalone")
    assert _extract_table_value(std_page.text, "roe") == COMPANIES["TCS"].standalone.roe_pct

    embed = client.get("/embed/TCS/summary?mode=standalone")
    assert embed.status_code == 200
    assert "standalone" in embed.text


def test_modes_bank_variant_csv_and_screens_pagination(client: TestClient) -> None:
    cons = client.get("/api/company/TCS/ratios?mode=consolidated").json()
    std = client.get("/api/company/TCS/ratios?mode=standalone").json()
    assert cons["pe_ratio"] != std["pe_ratio"]
    assert cons["debt_to_equity"] is not None

    bank = client.get("/api/company/HDFCBANK/ratios").json()
    assert "debt_to_equity" not in bank
    assert bank["net_interest_margin_pct"] is not None

    csv_resp = client.get("/api/company/TCS/export.csv?mode=standalone")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    rows = {row[0]: row[1] for row in csv.reader(io.StringIO(csv_resp.text)) if row}
    assert float(rows["pe_ratio"]) == COMPANIES["TCS"].standalone.pe_ratio

    bank_csv = client.get("/api/company/HDFCBANK/export.csv")
    bank_rows = {row[0]: row[1] for row in csv.reader(io.StringIO(bank_csv.text)) if row}
    assert "net_interest_margin_pct" in bank_rows
    assert "debt_to_equity" not in bank_rows

    screen_p1 = client.get("/screens/?page=1&sort=pe")
    screen_p2 = client.get("/screens/?page=2&sort=pe")
    assert screen_p1.status_code == 200
    assert screen_p2.status_code == 200
    assert "HDFCBANK" in screen_p1.text
    assert "Next Page" in screen_p1.text
    assert "TCS" in screen_p2.text
    assert "Previous Page" in screen_p2.text
    assert "Next Page" not in screen_p2.text

    sort_roe = client.get("/screens/?page=1&sort=roe&sector=IT")
    assert "TCS" in sort_roe.text
    assert "HDFCBANK" not in sort_roe.text
    assert "sector=IT" in sort_roe.text


def test_all_drift_toggles_behave_deterministically(client: TestClient) -> None:
    expected = COMPANIES["TCS"].consolidated

    v1_html = client.get("/company/TCS/?drift=v1").text
    assert 'id="toggle-mode-btn"' in v1_html
    assert _extract_table_value(v1_html, "pe_ratio") == expected.pe_ratio
    assert _extract_table_value(v1_html, "roe") == expected.roe_pct
    assert 'data-metric="dividend_yield"' in v1_html

    renamed_html = client.get("/company/TCS/?drift=renamed_control").text
    assert 'id="toggle-mode-btn"' not in renamed_html
    assert "Switch View" in renamed_html
    assert "drift=renamed_control" in renamed_html

    # Silent trap: column_swap swaps valid floats between P/E and ROE in HTML only.
    swapped_resp = client.get("/company/TCS/?drift=column_swap")
    assert _extract_table_value(swapped_resp.text, "pe_ratio") == expected.roe_pct
    assert _extract_table_value(swapped_resp.text, "roe") == expected.pe_ratio
    swapped_hydration = _extract_hydration_json(swapped_resp.text)
    assert swapped_hydration["pe_ratio"] == expected.pe_ratio

    layout_html = client.get("/company/TCS/?drift=layout_variant").text
    assert 'role="banner"' in layout_html
    assert 'data-metric="dividend_yield"' not in layout_html

    api_drift_html = client.get("/company/TCS/?drift=api_schema_change").text
    api_drift_hydration = _extract_hydration_json(api_drift_html)
    assert "pe_ratio" not in api_drift_hydration
    assert api_drift_hydration["price_to_earnings"] == expected.pe_ratio

    api_drift = client.get("/api/company/TCS/ratios?drift=api_schema_change").json()
    assert "pe_ratio" not in api_drift
    assert api_drift["price_to_earnings"] == expected.pe_ratio


def test_fault_injection_auth_rate_limit_slow_csrf_and_404s(client: TestClient) -> None:
    for path in ("/company/TCS/", "/screens/", "/embed/TCS/summary"):
        expired = client.get(f"{path}?auth=expired", follow_redirects=False)
        assert expired.status_code == 302
        assert expired.headers["location"] == "/login"
        limited = client.get(f"{path}?rate_limit=true")
        assert limited.status_code == 429
        assert limited.headers["Retry-After"] == "5"

    for path in (
        "/api/company/TCS/ratios",
        "/api/company/TCS/peers",
        "/api/company/TCS/export.csv",
    ):
        expired_api = client.get(f"{path}?auth=expired")
        assert expired_api.status_code == 401
        limited_api = client.get(f"{path}?rate_limit=true")
        assert limited_api.status_code == 429
        assert limited_api.headers["Retry-After"] == "5"

    login_post = client.post("/login")
    assert login_post.status_code == 401

    t0 = time.monotonic()
    slow = client.get("/company/TCS/?slow_ms=100")
    assert slow.status_code == 200
    assert (time.monotonic() - t0) >= 0.08
    assert client.get("/api/company/TCS/ratios?slow_ms=5001").status_code == 422

    # CSRF enforced for missing, mismatched, and non-ASCII tokens.
    client.get("/")
    assert client.get("/api/company/TCS/ratios?csrf=required").status_code == 403
    assert (
        client.get(
            "/api/company/TCS/ratios?csrf=required",
            headers={CSRF_HEADER_NAME: "wrong-token"},
        ).status_code
        == 403
    )
    # Non-ASCII CSRF values must not raise TypeError in secrets.compare_digest.
    non_ascii_mismatch = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/company/TCS/ratios",
            "headers": [
                (b"cookie", f"{CSRF_COOKIE_NAME}=tok\xe9n".encode("latin-1")),
                (CSRF_HEADER_NAME.lower().encode("ascii"), b"other"),
            ],
        }
    )
    mismatch_resp = _check_csrf(non_ascii_mismatch, required=True)
    assert mismatch_resp is not None
    assert mismatch_resp.status_code == 403
    csrf_token = client.cookies[CSRF_COOKIE_NAME]
    ok_csrf = client.get(
        "/api/company/TCS/ratios?csrf=required",
        headers={CSRF_HEADER_NAME: csrf_token},
    )
    assert ok_csrf.status_code == 200

    for missing in (
        "/company/NOPE/",
        "/embed/NOPE/summary",
        "/api/company/NOPE/ratios",
        "/api/company/NOPE/peers",
        "/api/company/NOPE/export.csv",
    ):
        assert client.get(missing).status_code == 404


def test_ephemeral_localhost_server_starts_and_stops_cleanly() -> None:
    stopped_url = ""
    with running_mock_server() as base_url:
        stopped_url = base_url
        assert base_url.startswith("http://127.0.0.1:")
        with httpx.Client(trust_env=False, timeout=2.0) as http:
            resp = http.get(f"{base_url}/api/company/INFY/ratios")
            assert resp.status_code == 200
            assert resp.json()["ticker"] == "INFY"
            peers = http.get(f"{base_url}/api/company/INFY/peers")
            assert peers.status_code == 200
            assert "TCS" in peers.json()["peers"]

    with (
        httpx.Client(trust_env=False, timeout=0.5) as http,
        pytest.raises(httpx.HTTPError),
    ):
        http.get(f"{stopped_url}/health")
