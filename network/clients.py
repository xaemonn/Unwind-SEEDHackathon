"""The two connections an agent has: the model (OpenAI-compatible) and its tools (MCP)."""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from types import TracebackType
from typing import Any

import anyio
import httpx
import mcp.types as types
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

RESULT_CHARS = 2500  # tool results handed back to the model are trimmed: tokens are scarce


class ModelError(RuntimeError):
    pass


class ModelClient:
    def __init__(self, http: httpx.AsyncClient, gateway: str, key: str, model: str, task: str) -> None:
        self._http = http
        self._url = f"{gateway}/v1/chat/completions"
        self._headers = {"Authorization": f"Bearer {key}", "X-Task-Id": task}
        self._model = model

    async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"model": self._model, "messages": messages}
        if tools:
            body["tools"] = tools
        last = ""
        for attempt in range(4):
            response = await self._http.post(self._url, json=body, headers=self._headers, timeout=120)
            if response.status_code == 200:
                return response.json()["choices"][0]["message"]
            last = response.text[:300]
            if response.status_code in (429, 503):  # every provider busy: back off and try again
                await anyio.sleep(4 * (attempt + 1))
                continue
            break
        raise ModelError(f"model call failed: {last}")


class ToolBox:
    """An MCP session to the gateway as one agent, exposing only that agent's tools to its model."""

    def __init__(self, gateway: str, key: str, task: str, allowed: tuple[str, ...]) -> None:
        self._url = f"{gateway}/mcp"
        self._headers = {"Authorization": f"Bearer {key}", "X-Task-Id": task}
        self._allowed = allowed
        self._stack = AsyncExitStack()
        self._session: ClientSession | None = None
        self.schemas: list[dict[str, Any]] = []
        self._names: set[str] = set()

    async def __aenter__(self) -> ToolBox:
        try:
            http = await self._stack.enter_async_context(httpx.AsyncClient(headers=self._headers, timeout=httpx.Timeout(30, read=120)))
            read, write, _ = await self._stack.enter_async_context(streamable_http_client(self._url, http_client=http))
            self._session = await self._stack.enter_async_context(ClientSession(read, write))
            await self._session.initialize()
            listed = (await self._session.list_tools()).tools
        except BaseException:
            await self._stack.aclose()
            raise
        for tool in listed:
            if tool.name in self._allowed:
                self._names.add(tool.name)
                self.schemas.append({"type": "function", "function": {
                    "name": tool.name, "description": (tool.description or "")[:300], "parameters": _clean(tool.inputSchema)}})
        return self

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        await self._stack.aclose()

    async def call(self, name: str, args: dict[str, Any]) -> tuple[bool, str]:
        if name not in self._names or self._session is None:
            return False, f"Error: you have no tool called {name}"
        result = await self._session.call_tool(name, args)
        if result.structuredContent is not None and not result.isError:
            text = json.dumps(result.structuredContent, ensure_ascii=False, separators=(",", ":"))
        else:
            text = "\n".join(b.text for b in result.content if isinstance(b, types.TextContent))
        return not result.isError, text if len(text) <= RESULT_CHARS else text[:RESULT_CHARS] + " ...(truncated)"


def _clean(schema: Any) -> Any:
    """Smaller, more portable JSON schema: no titles, and 'X or null' becomes just X."""
    if isinstance(schema, list):
        return [_clean(s) for s in schema]
    if not isinstance(schema, dict):
        return schema
    out = {}
    for key, value in schema.items():
        if key == "title" or (key == "default" and value is None):
            continue
        if key == "anyOf" and isinstance(value, list):
            options = [v for v in value if not (isinstance(v, dict) and v.get("type") == "null")]
            if len(options) == 1:
                out.update(_clean(options[0]))
                continue
        out[key] = _clean(value)
    if out.get("type") == "object" and "properties" not in out and "additionalProperties" not in out:
        out["properties"] = {}
    return out
