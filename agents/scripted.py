"""A plain MCP client acting as one agent. It knows nothing about Blast Radius beyond a URL and a key,
which is the whole integration cost for a real agent system: change the tool URL, give each agent a key."""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from types import TracebackType
from typing import Any

import httpx
import mcp.types as types
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def dev_key(agent_id: str) -> str:
    """Local-demo keys matching the hashes in config/agents.toml. Never use outside a demo."""
    return f"br-dev-{agent_id}"


class AgentToolError(RuntimeError):
    """The tool (or the gateway) returned an error."""


class GatewayAgent:
    def __init__(self, agent_id: str, key: str, gateway_url: str) -> None:
        self.agent_id = agent_id
        self._key = key
        self._url = gateway_url
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None

    async def __aenter__(self) -> GatewayAgent:
        self._stack = AsyncExitStack()
        try:
            http = await self._stack.enter_async_context(httpx.AsyncClient(
                headers={"Authorization": f"Bearer {self._key}"}, timeout=httpx.Timeout(30.0, read=300.0)
            ))
            read, write, _ = await self._stack.enter_async_context(streamable_http_client(self._url, http_client=http))
            self._session = await self._stack.enter_async_context(ClientSession(read, write))
            await self._session.initialize()
        except BaseException:
            await self._stack.aclose()
            raise
        return self

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        if self._stack is not None:
            await self._stack.aclose()

    async def list_tools(self) -> list[str]:
        return [tool.name for tool in (await self._require_session().list_tools()).tools]

    async def list_tools_full(self) -> list[types.Tool]:
        return list((await self._require_session().list_tools()).tools)

    async def call(self, tool: str, args: dict[str, Any]) -> Any:
        result = await self._require_session().call_tool(tool, args)
        text = "\n".join(block.text for block in result.content if isinstance(block, types.TextContent))
        if result.isError:
            raise AgentToolError(text)
        if result.structuredContent is not None:
            return result.structuredContent
        try:
            return json.loads(text)
        except ValueError:
            return text

    def _require_session(self) -> ClientSession:
        if self._session is None:
            raise RuntimeError("use 'async with GatewayAgent(...)' before calling tools")
        return self._session
