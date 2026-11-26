"""The gateway's connection to the protected system's MCP server."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
import mcp.types as types
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

log = logging.getLogger(__name__)

# The MCP SDK's own defaults: long reads, because a server may hold a response stream open.
MCP_HTTP_TIMEOUT = httpx.Timeout(30.0, read=300.0)


@dataclass(frozen=True)
class ToolResult:
    """An upstream result plus convenient accessors. ``raw`` is passed back to the agent untouched."""

    raw: types.CallToolResult

    @classmethod
    def error(cls, message: str) -> ToolResult:
        return cls(types.CallToolResult(content=[types.TextContent(type="text", text=message)], isError=True))

    @classmethod
    def of(cls, data: dict[str, Any]) -> ToolResult:
        """A successful result shaped like the ones MCP servers return for dict-valued tools."""
        text = json.dumps(data, indent=2, ensure_ascii=False)
        return cls(types.CallToolResult(content=[types.TextContent(type="text", text=text)], structuredContent=data, isError=False))

    @property
    def is_error(self) -> bool:
        return bool(self.raw.isError)

    @property
    def text(self) -> str:
        return "\n".join(block.text for block in self.raw.content if isinstance(block, types.TextContent))

    @property
    def data(self) -> Any:
        """Structured content if present, else the text parsed as JSON, else None."""
        if self.raw.structuredContent is not None:
            return self.raw.structuredContent
        try:
            return json.loads(self.text)
        except (json.JSONDecodeError, ValueError):
            return None

    def for_journal(self) -> dict[str, Any]:
        data = None if self.is_error else self.data
        return {"data": data} if data is not None else {"text": self.text}


class Upstream(Protocol):
    async def list_tools(self) -> list[types.Tool]: ...
    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolResult: ...


class McpUpstream:
    """Wraps an initialised MCP ClientSession (HTTP in production, in-memory in tests)."""

    def __init__(self, session: ClientSession) -> None:
        self._session = session

    async def list_tools(self) -> list[types.Tool]:
        return (await self._session.list_tools()).tools

    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolResult:
        try:
            return ToolResult(await self._session.call_tool(name, args))
        except Exception as exc:  # transport failure: report it as a tool error, never crash the gateway
            log.exception("upstream call %s failed", name)
            return ToolResult.error(f"Blast Radius: upstream call failed: {exc}")


@asynccontextmanager
async def connect_http(url: str, headers: dict[str, str] | None = None) -> AsyncIterator[McpUpstream]:
    async with (
        httpx.AsyncClient(headers=headers, timeout=MCP_HTTP_TIMEOUT) as http,
        streamable_http_client(url, http_client=http) as (read, write, _session_id),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        yield McpUpstream(session)
