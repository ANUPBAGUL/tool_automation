"""Stateless MCP 2026-07-28 server generator backed by ``CapabilityManifest``.

Uses FastMCP v4 with ``TasksExtension()`` registered explicitly so skills
marked ``async_task=True`` expose durable background task handles via
``io.modelcontextprotocol/tasks`` without tying up HTTP connections.
"""

from __future__ import annotations

import json
from typing import Any

from fastmcp import FastMCP
from fastmcp.server.http import StarletteWithLifespan
from fastmcp.tools.base import Tool, ToolResult
from fastmcp.utilities.tasks import TaskConfig
from fastmcp_tasks import TasksExtension
from mcp_types import TextContent, ToolAnnotations

from tool_engine.connectors.base import (
    MAX_LEASE_ID_LEN,
    RELEASE_LEASE_TOOL_NAME,
    ConnectorRuntime,
    build_tool_input_schema,
    build_tool_output_schema,
)
from tool_engine.contracts import ErrorCode, ExportedSkillSpec


class _ManifestSkillTool(Tool):
    """FastMCP ``Tool`` adapter delegating directly to ``ConnectorRuntime``."""

    _runtime: ConnectorRuntime
    _spec: ExportedSkillSpec

    def __init__(
        self,
        *,
        runtime: ConnectorRuntime,
        spec: ExportedSkillSpec,
        register_tasks: bool,
    ) -> None:
        annotations = ToolAnnotations(
            title=spec.name.replace("_", " ").title(),
            read_only_hint=spec.read_only,
            destructive_hint=spec.destructive,
            idempotent_hint=spec.read_only,
            open_world_hint=True,
        )
        task_config = (
            TaskConfig(mode="optional")
            if (spec.async_task and register_tasks)
            else TaskConfig(mode="forbidden")
        )
        super().__init__(
            name=spec.name,
            description=spec.description,
            parameters=build_tool_input_schema(
                spec,
                include_lease_args=runtime.allow_pinned_leases,
            ),
            output_schema=build_tool_output_schema(spec),
            annotations=annotations,
            task_config=task_config,
        )
        object.__setattr__(self, "_runtime", runtime)
        object.__setattr__(self, "_spec", spec)

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        response = await self._runtime.invoke(self._spec.name, dict(arguments), surface="mcp")
        structured = response.model_dump(mode="json", exclude_none=True)
        return ToolResult(
            content=[TextContent(type="text", text=json.dumps(structured, sort_keys=True))],
            structured_content=structured,
            is_error=response.error_code != ErrorCode.OK,
        )


class _ReleaseLeaseTool(Tool):
    """Explicit lease-release helper for stateful multi-step stateless-MCP flows."""

    _runtime: ConnectorRuntime

    def __init__(self, *, runtime: ConnectorRuntime) -> None:
        super().__init__(
            name=RELEASE_LEASE_TOOL_NAME,
            description="Release a pinned browser session lease created by a prior tool call.",
            parameters={
                "type": "object",
                "properties": {
                    "lease_id": {"type": "string", "minLength": 1, "maxLength": MAX_LEASE_ID_LEN},
                    "taint": {"type": "boolean", "default": False},
                },
                "required": ["lease_id"],
                "additionalProperties": False,
            },
            output_schema={
                "type": "object",
                "properties": {
                    "error_code": {
                        "type": "string",
                        "enum": [code.value for code in ErrorCode],
                    },
                    "lease_id": {"type": "string"},
                    "released": {"type": "boolean"},
                    "message": {"type": ["string", "null"]},
                },
                "required": ["error_code", "lease_id", "released"],
                "additionalProperties": False,
            },
            annotations=ToolAnnotations(
                title="Release Session Lease",
                read_only_hint=False,
                destructive_hint=False,
                idempotent_hint=True,
                open_world_hint=False,
            ),
        )
        object.__setattr__(self, "_runtime", runtime)

    async def run(self, arguments: dict[str, Any]) -> ToolResult:
        raw_lease_id = arguments.get("lease_id")
        raw_taint = arguments.get("taint", False)
        if not isinstance(raw_lease_id, str) or not raw_lease_id.strip():
            payload: dict[str, object] = {
                "error_code": ErrorCode.INVALID_SCHEMA.value,
                "lease_id": "invalid",
                "released": False,
                "message": "lease_id must be a non-empty string",
            }
            return ToolResult(
                content=[TextContent(type="text", text=json.dumps(payload))],
                structured_content=payload,
                is_error=True,
            )
        if not isinstance(raw_taint, bool):
            payload = {
                "error_code": ErrorCode.INVALID_SCHEMA.value,
                "lease_id": raw_lease_id.strip()[:MAX_LEASE_ID_LEN],
                "released": False,
                "message": "taint must be a boolean",
            }
            return ToolResult(
                content=[TextContent(type="text", text=json.dumps(payload))],
                structured_content=payload,
                is_error=True,
            )
        result = await self._runtime.release_lease(raw_lease_id, taint=raw_taint)
        structured = result.model_dump(mode="json", exclude_none=True)
        return ToolResult(
            content=[TextContent(type="text", text=json.dumps(structured))],
            structured_content=structured,
            is_error=result.error_code != ErrorCode.OK,
        )


def build_mcp_server(
    runtime: ConnectorRuntime,
    *,
    server_name: str | None = None,
    instructions: str | None = None,
    register_tasks: bool = True,
) -> FastMCP:
    """Build a stateless MCP ``2026-07-28`` server from ``runtime.manifest``."""
    name = server_name or f"{runtime.manifest.organism_id}-mcp"
    desc = instructions or (
        f"Manifest-generated tools for '{runtime.manifest.organism_id}' "
        f"(v{runtime.manifest.manifest_version})."
    )
    server = FastMCP(
        name=name,
        version=runtime.manifest.manifest_version,
        instructions=desc,
        description=desc,
        mask_error_details=True,
    )
    if register_tasks:
        server.add_extension(TasksExtension())

    for spec in runtime.list_skills():
        server.add_tool(
            _ManifestSkillTool(
                runtime=runtime,
                spec=spec,
                register_tasks=register_tasks,
            )
        )

    if runtime.allow_pinned_leases:
        server.add_tool(_ReleaseLeaseTool(runtime=runtime))

    return server


def build_mcp_http_app(
    runtime: ConnectorRuntime,
    *,
    server_name: str | None = None,
    instructions: str | None = None,
    register_tasks: bool = True,
    path: str = "/mcp",
) -> StarletteWithLifespan:
    """Build a stateless Streamable HTTP ASGI app serving MCP ``2026-07-28``."""
    server = build_mcp_server(
        runtime,
        server_name=server_name,
        instructions=instructions,
        register_tasks=register_tasks,
    )
    return server.http_app(
        path=path,
        stateless_http=True,
        json_response=True,
        transport="streamable-http",
    )


__all__ = ["build_mcp_http_app", "build_mcp_server"]
