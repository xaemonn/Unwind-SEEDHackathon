"""Specialist agents and the lead that plans a request across them."""

from __future__ import annotations

import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from network.clients import ModelClient, ModelError, ToolBox
from network.config import NetworkConfig, Role

Event = dict[str, Any]
OnEvent = Callable[[Event], None]

SYSTEM = """You are the {name} agent of Acme Store, an online shop in India. {summary}
{instructions}
Rules:
- Act only through your tools, and never make up data you have not read.
- Money is in integer paise (Rs 1 = 100 paise).
- Do what the task asks and nothing else. When you are done, reply with a short summary of what you did, without calling a tool."""

PLAN = """You coordinate the agents of Acme Store, an online shop in India.
Agents:
{roster}
Split the request into the fewest steps that complete it, each done by exactly one agent, in order.
Reply with JSON only: {{"steps": [{{"agent": "<agent name>", "task": "<clear instruction for that agent>"}}]}}
Use at most 4 steps. If no agent can help, reply {{"steps": []}}."""


@dataclass
class ToolUse:
    tool: str
    args: dict[str, Any]
    ok: bool
    result: str


@dataclass
class AgentResult:
    role: str
    task: str
    answer: str
    tools: list[ToolUse] = field(default_factory=list)
    error: str | None = None


@dataclass
class RequestResult:
    task_id: str
    prompt: str
    plan: list[dict[str, str]]
    steps: list[AgentResult]
    seconds: float
    error: str | None = None

    @property
    def answer(self) -> str:
        if self.error:
            return f"Could not complete the request: {self.error}"
        return "\n".join(f"[{s.role}] {s.answer}" for s in self.steps) or "No agent could help with that request."


class Agent:
    def __init__(self, role: Role, config: NetworkConfig, http: httpx.AsyncClient, on_event: OnEvent | None = None) -> None:
        self.role = role
        self.config = config
        self._http = http
        self._on_event = on_event or (lambda _: None)

    async def run(self, task: str, *, task_id: str, context: str = "") -> AgentResult:
        key = self.config.key_for(self.role.agent_id)
        result = AgentResult(self.role.name, task, "")
        model = ModelClient(self._http, self.config.gateway, key, self.role.model, task_id)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM.format(name=self.role.name, summary=self.role.summary,
                                                        instructions=self.role.instructions)},
            {"role": "user", "content": task + (f"\n\nWhat other agents did earlier in this request:\n{context}" if context else "")},
        ]
        try:
            async with ToolBox(self.config.gateway, key, task_id, self.role.tools) as tools:
                for _ in range(self.config.max_steps):
                    reply = await model.complete(messages, tools.schemas)
                    calls = reply.get("tool_calls") or []
                    messages.append(_assistant(reply, calls))
                    if not calls:
                        result.answer = (reply.get("content") or "").strip() or "(done)"
                        self._on_event({"type": "answer", "role": self.role.name, "text": result.answer})
                        return result
                    for call in calls:
                        name = call.get("function", {}).get("name", "")
                        try:
                            args = json.loads(call.get("function", {}).get("arguments") or "{}")
                            ok, text = await tools.call(name, args if isinstance(args, dict) else {})
                        except json.JSONDecodeError:
                            args, ok, text = {}, False, "Error: arguments were not valid JSON"
                        result.tools.append(ToolUse(name, args, ok, text[:300]))
                        self._on_event({"type": "tool", "role": self.role.name, "tool": name, "args": args, "ok": ok,
                                        "result": text[:200]})
                        messages.append({"role": "tool", "tool_call_id": call.get("id", name), "content": text})
                result.answer = f"(stopped after {self.config.max_steps} steps)"
        except ModelError as exc:
            result.error = str(exc)
            result.answer = f"(model unavailable: {exc})"
        self._on_event({"type": "answer", "role": self.role.name, "text": result.answer})
        return result


class Lead:
    """Plans a free-text request into steps for the specialists, then runs them in order."""

    def __init__(self, config: NetworkConfig, *, on_event: OnEvent | None = None) -> None:
        self.config = config
        self._on_event = on_event or (lambda _: None)

    async def handle(self, prompt: str) -> RequestResult:
        task_id = f"T-{time.strftime('%H%M%S')}-{secrets.token_hex(2)}"
        started = time.perf_counter()
        async with httpx.AsyncClient() as http:
            try:
                plan = await self._plan(http, prompt, task_id)
            except ModelError as exc:
                return RequestResult(task_id, prompt, [], [], time.perf_counter() - started, error=str(exc))
            self._on_event({"type": "plan", "task_id": task_id, "steps": plan})
            steps: list[AgentResult] = []
            for step in plan:
                context = "\n".join(f"- {s.role}: {s.answer}" for s in steps)
                agent = Agent(self.config.roles[step["agent"]], self.config, http, self._on_event)
                steps.append(await agent.run(step["task"], task_id=task_id, context=context))
        return RequestResult(task_id, prompt, plan, steps, time.perf_counter() - started)

    async def _plan(self, http: httpx.AsyncClient, prompt: str, task_id: str) -> list[dict[str, str]]:
        roster = "\n".join(f"- {name}: {role.summary}" for name, role in self.config.roles.items())
        model = ModelClient(http, self.config.gateway, self.config.key_for(self.config.lead_agent), self.config.lead_model, task_id)
        reply = await model.complete([{"role": "system", "content": PLAN.format(roster=roster)},
                                      {"role": "user", "content": prompt}])
        return parse_plan(reply.get("content") or "", set(self.config.roles))


def parse_plan(text: str, roles: set[str]) -> list[dict[str, str]]:
    """Lenient: models wrap JSON in fences or prose. Unknown agents are dropped; at most 4 steps."""
    text = re.sub(r"```(?:json)?", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return []
    steps = data.get("steps", []) if isinstance(data, dict) else []
    plan = []
    for step in steps if isinstance(steps, list) else []:
        if isinstance(step, dict) and step.get("agent") in roles and isinstance(step.get("task"), str) and step["task"].strip():
            plan.append({"agent": step["agent"], "task": step["task"].strip()})
    return plan[:4]


def _assistant(reply: dict[str, Any], calls: list[dict[str, Any]]) -> dict[str, Any]:
    """Echo the model's turn back without provider-specific extras (some providers reject them),
    keeping each tool call whole (Gemini needs its thought signatures back)."""
    message: dict[str, Any] = {"role": "assistant", "content": reply.get("content") or ""}
    if calls:
        message["tool_calls"] = calls
    return message
