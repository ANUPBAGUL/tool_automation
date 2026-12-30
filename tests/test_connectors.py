"""Tests for Layer 4 single-manifest connectors (MCP 2026-07-28, FastAPI, Python SDK)."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from datetime import UTC, datetime

import httpx
import pytest
from fastmcp import Client
from fastmcp_tasks import call_tool_task

from tool_engine.connectors import (
    ERROR_HTTP_STATUS,
    ConnectorRuntime,
    LeaseCheckoutResult,
    LeaseHandle,
    SkillSdkClient,
    build_fastapi_app,
    build_mcp_http_app,
    build_mcp_server,
    retry_after_header_value,
)
from tool_engine.contracts import (
    CapabilityManifest,
    ErrorCode,
    ExportedSkillSpec,
    Provenance,
    SkillResult,
)
from tool_engine.driver.pool import (
    LeasePoolConfig,
    ManagedSession,
    SessionLeasePool,
)
from tool_engine.driver.session import BrowserSession
from tool_engine.security import UrlPolicy


def _make_manifest() -> CapabilityManifest:
    return CapabilityManifest(
        organism_id="screener_mock",
        manifest_version="1.2.0",
        skills=(
            ExportedSkillSpec(
                name="get_quote",
                description="Fetch current quote for a ticker.",
                input_json_schema={
                    "type": "object",
                    "properties": {
                        "ticker": {"type": "string", "minLength": 1},
                        "mode": {"type": "string", "enum": ["consolidated", "standalone"]},
                    },
                    "required": ["ticker"],
                    "additionalProperties": False,
                },
                output_json_schema={
                    "type": "object",
                    "properties": {
                        "ticker": {"type": "string"},
                        "price": {"type": "number"},
                        "mode": {"type": "string"},
                    },
                    "required": ["ticker", "price"],
                    "additionalProperties": False,
                },
                read_only=True,
                destructive=False,
                tier=0,
                extraction_mode="api",
                p95_latency_ms=120,
                async_task=False,
            ),
            ExportedSkillSpec(
                name="export_history",
                description="Run a slower multi-page historical export.",
                input_json_schema={
                    "type": "object",
                    "properties": {"ticker": {"type": "string", "minLength": 1}},
                    "required": ["ticker"],
                    "additionalProperties": False,
                },
                output_json_schema={
                    "type": "object",
                    "properties": {"rows": {"type": "integer", "minimum": 0}},
                    "required": ["rows"],
                    "additionalProperties": False,
                },
                read_only=True,
                destructive=False,
                tier=1,
                extraction_mode="ui_script",
                p95_latency_ms=2500,
                async_task=True,
            ),
        ),
    )


def _ok_provenance(tier: int = 0) -> Provenance:
    if tier == 0:
        return Provenance(
            source_url="http://127.0.0.1/api/quote",
            fetched_at=datetime.now(UTC),
            tier_used=0,
            extraction_mode="api",
            schema_version="1.2.0",
        )
    return Provenance(
        source_url="http://127.0.0.1/ui/export",
        fetched_at=datetime.now(UTC),
        tier_used=1,
        extraction_mode="ui_script",
        schema_version="1.2.0",
    )


class _FakeManagedSession:
    def __init__(self, idx: int) -> None:
        self.idx = idx
        self.reset_count = 0
        self.closed = False
        self.session: BrowserSession = None  # type: ignore[assignment]

    async def reset(self, reset_url: str) -> bool:
        self.reset_count += 1
        return reset_url == "about:blank"

    async def close(self) -> None:
        self.closed = True


class _FakeManagedFactory:
    def __init__(self) -> None:
        self.created: list[_FakeManagedSession] = []

    async def create(
        self,
        app_id: str,
        url_policy: UrlPolicy,
        *,
        timeout_ms: int = 10_000,
    ) -> ManagedSession:
        del app_id, url_policy, timeout_ms
        managed = _FakeManagedSession(len(self.created) + 1)
        self.created.append(managed)
        return managed


class _PoolLeaseAdapter:
    """Host-side bridge adapting Layer 1 ``SessionLeasePool`` to Layer 4 ``LeaseManager``."""

    def __init__(self, pool: SessionLeasePool, url_policy: UrlPolicy) -> None:
        self._pool = pool
        self._url_policy = url_policy

    async def checkout(
        self,
        app_id: str,
        *,
        lease_id: str | None = None,
        timeout_s: float = 10.0,
    ) -> LeaseCheckoutResult:
        res = await self._pool.checkout_pinned(
            app_id,
            self._url_policy,
            lease_id=lease_id,
            timeout_s=timeout_s,
        )
        if res.error_code != ErrorCode.OK or res.lease is None:
            return LeaseCheckoutResult(error_code=res.error_code, message=res.message)
        return LeaseCheckoutResult(
            error_code=ErrorCode.OK,
            lease=LeaseHandle(lease_id=res.lease.lease_id, opaque=res.lease),
        )

    async def checkin(self, lease_id: str) -> None:
        await self._pool.checkin_pinned(lease_id)

    async def release(self, lease_id: str, *, taint: bool = False) -> bool:
        return await self._pool.release_pinned(lease_id, taint=taint)


def test_connectors_do_not_import_playwright_or_lower_layers() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, tool_engine.connectors; "
                "bad = [m for m in sys.modules if m.startswith(("
                "'playwright', 'tool_engine.driver', 'tool_engine.discovery', "
                "'tool_engine.compiler', 'langgraph'))]; "
                "assert not bad, f'Forbidden imports leaked: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


@pytest.mark.asyncio
async def test_mcp_2026_07_28_annotations_structured_output_and_tasks() -> None:
    manifest = _make_manifest()

    async def executor(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        del lease
        if spec.name == "get_quote":
            ticker = str(payload["ticker"])
            if ticker == "BOOM":
                raise RuntimeError("secret stack trace /etc/passwd")
            return SkillResult(
                error_code=ErrorCode.OK,
                data={"ticker": ticker, "price": 4123.5, "mode": str(payload.get("mode", "c"))},
                provenance=_ok_provenance(0),
                skill_id=spec.name,
                tier_used=0,
            )
        await asyncio.sleep(0.05)
        return SkillResult(
            error_code=ErrorCode.OK,
            data={"rows": 42},
            provenance=_ok_provenance(1),
            skill_id=spec.name,
            tier_used=1,
        )

    runtime = ConnectorRuntime(manifest, executor)
    server = build_mcp_server(runtime)

    async with Client(server, mode="2026-07-28") as client:
        assert client.protocol_version == "2026-07-28"
        tools = {tool.name: tool for tool in await client.list_tools()}
        assert set(tools) == {"get_quote", "export_history"}

        quote_tool = tools["get_quote"]
        assert quote_tool.annotations is not None
        assert quote_tool.annotations.read_only_hint is True
        assert quote_tool.annotations.destructive_hint is False
        assert quote_tool.annotations.idempotent_hint is True
        assert quote_tool.annotations.open_world_hint is True
        assert quote_tool.output_schema is not None

        ok_res = await client.call_tool("get_quote", {"ticker": "TCS", "mode": "consolidated"})
        assert ok_res.is_error is False
        assert ok_res.structured_content is not None
        assert ok_res.structured_content["error_code"] == "OK"
        assert ok_res.structured_content["data"]["price"] == 4123.5

        bad_schema = await client.call_tool(
            "get_quote",
            {"ticker": "TCS", "extra": 1},
            raise_on_error=False,
        )
        assert bad_schema.is_error is True
        assert bad_schema.structured_content is not None
        assert bad_schema.structured_content["error_code"] == "INVALID_SCHEMA"
        # Raw failing values must not be echoed in validation error messages
        secret_enum_probe = await client.call_tool(
            "get_quote",
            {"ticker": "TCS", "mode": "TOP_SECRET_VALUE_XYZ"},
            raise_on_error=False,
        )
        assert secret_enum_probe.is_error is True
        assert "TOP_SECRET_VALUE_XYZ" not in str(secret_enum_probe.structured_content)

        masked = await client.call_tool(
            "get_quote",
            {"ticker": "BOOM"},
            raise_on_error=False,
        )
        assert masked.is_error is True
        assert masked.structured_content is not None
        assert masked.structured_content["error_code"] == "TRANSIENT_NETWORK_ERROR"
        assert "/etc/passwd" not in str(masked.structured_content)
        assert "RuntimeError" not in str(masked.structured_content)

        # Background task lifecycle via fastmcp-tasks TasksExtension
        task = await call_tool_task(client, "export_history", {"ticker": "INFY"})
        assert task.task_id
        status = await task.status()
        assert status.status in {"working", "completed"}
        task_result = await task.result()
        assert task_result.is_error is False
        assert task_result.structured_content is not None
        assert task_result.structured_content["data"] == {"rows": 42}


@pytest.mark.asyncio
async def test_mcp_stateless_http_server_discover() -> None:
    manifest = _make_manifest()

    async def executor(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        del lease
        return SkillResult(
            error_code=ErrorCode.OK,
            data={"ticker": str(payload.get("ticker", "TCS")), "price": 100.0},
            provenance=_ok_provenance(0),
            skill_id=spec.name,
            tier_used=0,
        )

    runtime = ConnectorRuntime(manifest, executor)
    http_app = build_mcp_http_app(runtime)

    async with http_app.router.lifespan_context(http_app):
        transport = httpx.ASGITransport(app=http_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/mcp",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    "MCP-Protocol-Version": "2026-07-28",
                    "mcp-method": "server/discover",
                },
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                        }
                    },
                },
            )
    assert resp.status_code == 200
    body = resp.json()
    result = body["result"]
    assert "2026-07-28" in result["supportedVersions"]
    caps = result["capabilities"]
    assert "io.modelcontextprotocol/tasks" in caps["extensions"]
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "screener_mock-mcp"
    assert "screener_mock" in result["instructions"]
    assert "mcp-session-id" not in {k.lower() for k in resp.headers}


@pytest.mark.asyncio
async def test_fastapi_openapi_and_exact_error_status_mapping() -> None:
    manifest = _make_manifest()
    code_by_ticker: dict[str, ErrorCode] = {
        "OK": ErrorCode.OK,
        "BAD": ErrorCode.INVALID_SCHEMA,
        "AUTH": ErrorCode.AUTH_EXPIRED,
        "SCOPE": ErrorCode.SCOPE_VIOLATION,
        "RATE": ErrorCode.RATE_LIMITED,
        "TIME": ErrorCode.TIMEOUT,
        "DRIFT": ErrorCode.UI_DRIFT_DETECTED,
        "CANARY": ErrorCode.CANARY_FAILED,
        "NET": ErrorCode.TRANSIENT_NETWORK_ERROR,
    }

    async def executor(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        del lease
        ticker = str(payload["ticker"])
        code = code_by_ticker[ticker]
        if code == ErrorCode.OK:
            return SkillResult(
                error_code=ErrorCode.OK,
                data={"ticker": ticker, "price": 99.5},
                provenance=_ok_provenance(0),
                skill_id=spec.name,
                tier_used=0,
            )
        return SkillResult(
            error_code=code,
            message=f"Simulated {code.value}",
            skill_id=spec.name,
            tier_used=0,
            retry_after_seconds=12.2 if code == ErrorCode.RATE_LIMITED else None,
        )

    runtime = ConnectorRuntime(manifest, executor)
    app = build_fastapi_app(runtime)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        openapi = (await client.get("/openapi.json")).json()
        assert "/skills/get_quote" in openapi["paths"]
        assert "/skills/export_history" in openapi["paths"]
        quote_post = openapi["paths"]["/skills/get_quote"]["post"]
        req_schema = quote_post["requestBody"]["content"]["application/json"]["schema"]
        assert req_schema["properties"]["ticker"]["type"] == "string"
        assert set(quote_post["responses"]) >= {
            "200",
            "401",
            "403",
            "422",
            "429",
            "502",
            "503",
            "504",
        }

        for ticker, code in code_by_ticker.items():
            resp = await client.post("/skills/get_quote", json={"ticker": ticker})
            assert resp.status_code == ERROR_HTTP_STATUS[code]
            body = resp.json()
            assert body["error_code"] == code.value
            if code == ErrorCode.RATE_LIMITED:
                assert resp.headers.get("retry-after") == "13"

        bad_json = await client.post(
            "/skills/get_quote",
            content=b"{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert bad_json.status_code == 422
        assert bad_json.json()["error_code"] == "INVALID_SCHEMA"


@pytest.mark.asyncio
async def test_parallel_pool_isolation_pinning_and_taint_eviction() -> None:
    manifest = _make_manifest()
    policy = UrlPolicy(allowed_hosts=("127.0.0.1",), allow_http_localhost=True)
    factory = _FakeManagedFactory()
    pool = SessionLeasePool(
        LeasePoolConfig(max_size=2, acquire_timeout_s=2.0),
        factory=factory,
    )
    adapter = _PoolLeaseAdapter(pool, policy)

    in_use_leases: set[str] = set()
    collisions = 0
    max_concurrent = 0

    async def executor(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        nonlocal collisions, max_concurrent
        assert lease is not None
        if lease.lease_id in in_use_leases:
            collisions += 1
        in_use_leases.add(lease.lease_id)
        max_concurrent = max(max_concurrent, len(in_use_leases))
        try:
            await asyncio.sleep(0.05)
            ticker = str(payload["ticker"])
            if ticker == "EXPIRED":
                return SkillResult(
                    error_code=ErrorCode.AUTH_EXPIRED,
                    message="Session expired",
                    skill_id=spec.name,
                    tier_used=0,
                )
            return SkillResult(
                error_code=ErrorCode.OK,
                data={"ticker": ticker, "price": 123.4},
                provenance=_ok_provenance(0),
                skill_id=spec.name,
                tier_used=0,
            )
        finally:
            in_use_leases.discard(lease.lease_id)

    runtime = ConnectorRuntime(manifest, executor, lease_manager=adapter)
    sdk = SkillSdkClient(runtime)
    server = build_mcp_server(runtime)

    try:
        # 6 parallel requests against size-2 pool: zero collisions, bounded concurrency <= 2
        async with Client(server, mode="2026-07-28") as mcp_client:
            results = await asyncio.gather(
                *[sdk.invoke("get_quote", {"ticker": f"T{i}"}) for i in range(4)],
                mcp_client.call_tool("get_quote", {"ticker": "M1"}),
                mcp_client.call_tool("get_quote", {"ticker": "M2"}),
            )
        assert collisions == 0
        assert max_concurrent <= 2
        assert len(factory.created) <= 2
        for item in results[:4]:
            assert item.error_code == ErrorCode.OK  # type: ignore[union-attr]

        # Pinned multi-step handoff returns lease_id, reuses same lease, and releases cleanly
        step1 = await sdk.invoke("get_quote", {"ticker": "TCS"}, pin_lease=True)
        assert step1.error_code == ErrorCode.OK
        assert step1.lease_id is not None
        pinned_id = step1.lease_id

        step2 = await sdk.invoke("get_quote", {"ticker": "INFY"}, lease_id=pinned_id)
        assert step2.error_code == ErrorCode.OK
        assert step2.lease_id == pinned_id

        # Tainting error on pinned lease evicts it and clears lease_id
        tainted = await sdk.invoke("get_quote", {"ticker": "EXPIRED"}, lease_id=pinned_id)
        assert tainted.error_code == ErrorCode.AUTH_EXPIRED
        assert tainted.lease_id is None
        stats = pool.stats()
        assert stats.tainted_evictions >= 1
    finally:
        await pool.close_all()


@pytest.mark.asyncio
async def test_connector_security_hardening_and_edge_cases() -> None:
    # 1. Remote $ref SSRF rejected at runtime construction time
    ssrf_manifest = CapabilityManifest(
        organism_id="evil_app",
        manifest_version="1.0.0",
        skills=(
            ExportedSkillSpec(
                name="fetch_meta",
                description="SSRF probe schema.",
                input_json_schema={"$ref": "http://169.254.169.254/latest/meta-data/"},
                output_json_schema={"type": "object"},
                read_only=True,
                destructive=False,
                tier=0,
                extraction_mode="api",
                p95_latency_ms=10,
            ),
        ),
    )

    async def noop_exec(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        del spec, payload, lease
        return SkillResult(error_code=ErrorCode.OK, data={})

    with pytest.raises(ValueError, match="anti-SSRF"):
        ConnectorRuntime(ssrf_manifest, noop_exec)

    # 2. Reserved management tool name collision rejected when pinned leases enabled
    class _StubLeaseManager:
        def __init__(self) -> None:
            self.released: list[tuple[str, bool]] = []
            self.fail_checkin = False
            self.fail_release = False

        async def checkout(
            self,
            app_id: str,
            *,
            lease_id: str | None = None,
            timeout_s: float = 10.0,
        ) -> LeaseCheckoutResult:
            del app_id, timeout_s
            return LeaseCheckoutResult(
                error_code=ErrorCode.OK,
                lease=LeaseHandle(lease_id=lease_id or "L-1"),
            )

        async def checkin(self, lease_id: str) -> None:
            del lease_id
            if self.fail_checkin:
                raise RuntimeError("checkin exploded")

        async def release(self, lease_id: str, *, taint: bool = False) -> bool:
            if self.fail_release:
                raise RuntimeError("secret db password")
            self.released.append((lease_id, taint))
            return True

    collision_manifest = CapabilityManifest(
        organism_id="coll",
        manifest_version="1.0.0",
        skills=(
            ExportedSkillSpec(
                name="release_session_lease",
                description="Collides with reserved management tool.",
                input_json_schema={"type": "object"},
                output_json_schema={"type": "object"},
                read_only=True,
                destructive=False,
                tier=0,
                extraction_mode="api",
                p95_latency_ms=10,
            ),
        ),
    )
    with pytest.raises(ValueError, match="collides"):
        ConnectorRuntime(collision_manifest, noop_exec, lease_manager=_StubLeaseManager())

    # 3. retry_after_header_value clamps absurd values and drops invalid floats
    assert retry_after_header_value(1e308) == "86400"
    assert retry_after_header_value(float("nan")) is None
    assert retry_after_header_value(float("inf")) is None
    assert retry_after_header_value(-5.0) is None
    assert retry_after_header_value(0.0) == "0"

    # 4. NaN/Inf rejected on both SDK input and executor output (+ taint release)
    manifest = _make_manifest()
    stub_lm = _StubLeaseManager()

    async def edge_exec(
        spec: ExportedSkillSpec,
        payload: dict[str, object],
        lease: LeaseHandle | None,
    ) -> SkillResult[dict[str, object]]:
        del lease
        ticker = str(payload["ticker"])
        if ticker == "NAN_OUT":
            return SkillResult(
                error_code=ErrorCode.OK,
                data={"ticker": "X", "price": float("nan")},
                provenance=_ok_provenance(0),
                skill_id=spec.name,
                tier_used=0,
            )
        if ticker == "SLOW":
            await asyncio.sleep(0.5)
        if ticker == "NON_TAINT_ERR":
            return SkillResult(
                error_code=ErrorCode.SCOPE_VIOLATION,
                message="blocked route",
                skill_id=spec.name,
                tier_used=0,
            )
        return SkillResult(
            error_code=ErrorCode.OK,
            data={"ticker": ticker, "price": 10.0},
            provenance=_ok_provenance(0),
            skill_id=spec.name,
            tier_used=0,
        )

    runtime = ConnectorRuntime(manifest, edge_exec, lease_manager=stub_lm)
    sdk = SkillSdkClient(runtime)

    nan_out = await sdk.invoke("get_quote", {"ticker": "NAN_OUT"})
    assert nan_out.error_code == ErrorCode.INVALID_SCHEMA
    assert stub_lm.released[-1] == ("L-1", True)

    timed_out = await sdk.invoke("get_quote", {"ticker": "SLOW"}, timeout_s=0.05)
    assert timed_out.error_code == ErrorCode.TIMEOUT
    assert stub_lm.released[-1] == ("L-1", True)

    bad_kw = await sdk.invoke("get_quote", {"ticker": "TCS"}, lease_id="   ")
    assert bad_kw.error_code == ErrorCode.INVALID_SCHEMA

    # Non-tainting error on pinned lease keeps and returns lease_id
    retained = await sdk.invoke("get_quote", {"ticker": "NON_TAINT_ERR"}, pin_lease=True)
    assert retained.error_code == ErrorCode.SCOPE_VIOLATION
    assert retained.lease_id == "L-1"

    # Failing checkin falls back to taint-release without overwriting primary OK response
    stub_lm.fail_checkin = True
    fallback = await sdk.invoke("get_quote", {"ticker": "TCS"}, pin_lease=True)
    assert fallback.error_code == ErrorCode.OK
    assert stub_lm.released[-1] == ("L-1", True)
    stub_lm.fail_checkin = False

    # 5. FastAPI body size cap, RecursionError, non-dict JSON, NaN, and release error masking
    app = build_fastapi_app(runtime, max_request_body_bytes=128)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health")).json()["status"] == "ok"
        assert (await client.get("/manifest")).json()["organism_id"] == "screener_mock"
        assert (
            await client.post(
                "/skills/get_quote",
                content=b'{"ticker": "' + b"A" * 200 + b'"}',
                headers={"Content-Type": "application/json"},
            )
        ).status_code == 413
        assert (
            await client.post(
                "/skills/get_quote",
                content=b'{"ticker": "TCS", "x": NaN}',
                headers={"Content-Type": "application/json"},
            )
        ).status_code == 422
        assert (
            await client.post(
                "/skills/get_quote",
                content=b'["not-an-object"]',
                headers={"Content-Type": "application/json"},
            )
        ).status_code == 422
        # Check openAPI 200 response embeds typed data & provenance schemas
        openapi = (await client.get("/openapi.json")).json()
        ok_schema = openapi["paths"]["/skills/get_quote"]["post"]["responses"]["200"]["content"][
            "application/json"
        ]["schema"]
        assert "properties" in ok_schema
        assert "provenance" in ok_schema["properties"]

        stub_lm.fail_release = True
        rel_err = await client.post("/leases/L-1/release")
        assert rel_err.status_code == 503
        assert "secret db password" not in rel_err.text
        assert rel_err.json()["error_code"] == "TRANSIENT_NETWORK_ERROR"

    # 6. MCP release_session_lease conforms to its output schema on error & masks exceptions
    server = build_mcp_server(runtime)
    async with Client(server, mode="2026-07-28") as mcp_client:
        bad_rel = await mcp_client.call_tool(
            "release_session_lease",
            {"lease_id": "   "},
            raise_on_error=False,
        )
        assert bad_rel.is_error is True
        assert bad_rel.structured_content is not None
        assert bad_rel.structured_content["error_code"] == "INVALID_SCHEMA"
        assert "released" in bad_rel.structured_content

        fail_rel = await mcp_client.call_tool(
            "release_session_lease",
            {"lease_id": "L-1"},
            raise_on_error=False,
        )
        assert fail_rel.is_error is True
        assert fail_rel.structured_content is not None
        assert fail_rel.structured_content["error_code"] == "TRANSIENT_NETWORK_ERROR"
        assert "secret db password" not in str(fail_rel.structured_content)

    # 7. Deeply nested JSON (RecursionError) caught safely on larger body limit
    app_big = build_fastapi_app(runtime, max_request_body_bytes=64_000)
    transport_big = httpx.ASGITransport(app=app_big)
    async with httpx.AsyncClient(transport=transport_big, base_url="http://test") as client:
        nested = b"[" * 5000 + b"]" * 5000
        resp = await client.post(
            "/skills/get_quote",
            content=nested,
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 422
        assert resp.json()["error_code"] == "INVALID_SCHEMA"
