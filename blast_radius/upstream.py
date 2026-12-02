"""The gateway's connection to the protected system's MCP server."""

from __future__ import annotations

import asyncio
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
    unavailable: bool = False  # the system could not be reached: this says nothing about its records

    @classmethod
    def error(cls, message: str) -> ToolResult:
        return cls(types.CallToolResult(content=[types.TextContent(type="text", text=message)], isError=True))

    @classmethod
    def unreachable(cls, why: str) -> ToolResult:
        text = f"Blast Radius: the system is not reachable right now ({why}); nothing was confirmed. Try again shortly."
        return cls(types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True), unavailable=True)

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
            log.warning("upstream call %s failed: %r", name, exc)
            return ToolResult.unreachable(type(exc).__name__)


@asynccontextmanager
async def connect_http(url: str, headers: dict[str, str] | None = None) -> AsyncIterator[McpUpstream]:
    async with (
        httpx.AsyncClient(headers=headers, timeout=MCP_HTTP_TIMEOUT) as http,
        streamable_http_client(url, http_client=http) as (read, write, _session_id),
        ClientSession(read, write) as session,
    ):
        await session.initialize()
        yield McpUpstream(session)


class ReconnectingUpstream:
    """One MCP connection that is re-made after the system restarts or the network drops.

    Each connection lives in its own task, so its failure never takes the gateway down. Calls are never
    retried here: a write whose answer was lost may have landed, and only the agent or operator can decide."""

    def __init__(self, url: str, headers: dict[str, str] | None = None, *, call_timeout: float = 20, connect_timeout: float = 5) -> None:
        self._url, self._headers = url, headers
        self._call_timeout, self._connect_timeout = call_timeout, connect_timeout
        self._lock = asyncio.Lock()
        self._current: McpUpstream | None = None
        self._task: asyncio.Task[None] | None = None
        self._closing = asyncio.Event()

    async def _serve(self, ready: asyncio.Future[McpUpstream]) -> None:
        try:
            async with connect_http(self._url, self._headers) as upstream:
                if not ready.done():
                    ready.set_result(upstream)
                await self._closing.wait()
        except Exception as exc:
            log.warning("upstream connection lost: %r", exc)
        finally:
            if not ready.done():
                ready.set_exception(ConnectionError("could not connect"))

    async def connect(self) -> tuple[McpUpstream, asyncio.Task[None]]:
        async with self._lock:
            if self._current is not None and self._task is not None and not self._task.done():
                return self._current, self._task
            self._current = None
            ready: asyncio.Future[McpUpstream] = asyncio.get_running_loop().create_future()
            task = self._task = asyncio.create_task(self._serve(ready))
            try:
                self._current = await asyncio.wait_for(ready, self._connect_timeout)
            except (TimeoutError, ConnectionError):
                task.cancel()
                raise ConnectionError("could not connect") from None
            return self._current, task

    async def _race(self, work: asyncio.Task[Any], connection: asyncio.Task[None]) -> Any:
        """Wait for an answer, but not longer than the connection lives."""
        try:
            await asyncio.wait({work, connection}, timeout=self._call_timeout, return_when=asyncio.FIRST_COMPLETED)
            if work.done():
                return work.result()
            raise ConnectionError("connection lost" if connection.done() else "no answer in time")
        finally:
            if not work.done():
                work.cancel()

    async def list_tools(self) -> list[types.Tool]:
        upstream, connection = await self.connect()
        return await self._race(asyncio.create_task(upstream.list_tools()), connection)

    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolResult:
        try:
            upstream, connection = await self.connect()
            return await self._race(asyncio.create_task(upstream.call_tool(name, args)), connection)
        except Exception as exc:
            return ToolResult.unreachable(str(exc) or type(exc).__name__)

    async def aclose(self) -> None:
        self._closing.set()
        if self._task is not None:
            await asyncio.wait({self._task}, timeout=5)
            self._task.cancel()
