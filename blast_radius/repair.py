"""Repair, not just revert: re-run the steps a healthy agent built on bad data.

When a rogue agent's writes are rolled back, a healthy agent may already have read one of them and
acted on it. Its own writes after that read are *derived* from bad data. Because the gateway
journals every model call, it holds that agent's conversation, so it can:
  1. find the tool result in the conversation that carried the bad value,
  2. roll back only the agent's writes that came after it,
  3. read the data again (now corrected) and continue the agent's own conversation from there,
     on the same model route, with the same tools, as that agent: guarded and journaled like any call.
Without a recorded conversation (a scripted agent, say) nothing healthy is destroyed: the derived
writes are reported for a person instead.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

from blast_radius.core import GatewayCore
from blast_radius.journal import KIND_LLM, KIND_TOOL_CALL, Entry
from blast_radius.rollback import Exposure, RollbackEngine

log = logging.getLogger(__name__)

MAX_STEPS = 6
RESULT_CHARS = 2500


class ModelEndpoint(Protocol):
    async def complete(self, agent: str, body: dict[str, Any], *, task: str | None = None) -> tuple[int, dict[str, Any]]: ...


@dataclass
class Candidate:
    agent: str
    task: str
    read_seq: int
    derived: list[int]


@dataclass
class RepairResult:
    agent: str
    task: str
    from_read: int
    rolled_back: list[int] = field(default_factory=list)
    reran: list[int] = field(default_factory=list)
    outcome: str = ""
    ok: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Repairer:
    def __init__(self, core: GatewayCore, engine: RollbackEngine, model: ModelEndpoint | None) -> None:
        self.core = core
        self.engine = engine
        self.model = model

    def candidates(self, exposures: list[Exposure]) -> list[Candidate]:
        """Healthy agents whose later writes in the same task were built on a value that has been undone."""
        earliest: dict[tuple[str, str], int] = {}
        for x in exposures:
            read = self.core.journal.get(x.read_seq)
            task = read.meta.get("task") if read else None
            if task:
                key = (x.reader, task)
                earliest[key] = min(earliest.get(key, x.read_seq), x.read_seq)
        found = []
        for (agent, task), read_seq in sorted(earliest.items(), key=lambda kv: kv[1]):
            derived = [e.seq for e in self._task_calls(agent, task) if e.seq > read_seq and e.meta.get("changed")
                       and e.effect != "read"]
            if derived:
                found.append(Candidate(agent, task, read_seq, derived))
        return found

    async def repair(self, c: Candidate, *, incident: str) -> RepairResult:
        result = RepairResult(c.agent, c.task, c.read_seq)
        conversation = self._conversation(c.agent, c.task)
        if conversation is None or self.model is None:
            result.outcome = f"no recorded model conversation: derived writes {c.derived} need a person"
            return result
        messages, route, tool_names = conversation
        cut = self._locate(messages, self._task_calls(c.agent, c.task), c.read_seq)
        if cut is None:
            result.outcome = f"could not match the conversation to the journal: derived writes {c.derived} need a person"
            return result
        position, batch_end = cut
        read = self.core.journal.get(c.read_seq)
        assert read is not None
        meta = {"task": c.task, "repair": incident}

        # 2. roll back only what the agent did after it saw the bad value (and was not part of the same batch)
        batch_seqs = self._batch_seqs(messages, position, batch_end, c)
        derived = [s for s in c.derived if s not in batch_seqs]
        if derived:
            report = await self.engine.rollback(c.agent, min(derived), only=set(derived))
            result.rolled_back = [s.target_seq for s in report.steps if s.undo_seqs]
        # 3. read again, now that the bad value is gone, and continue the agent's own conversation
        fresh = await self.core.call_tool(c.agent, read.tool or "", dict(read.args), meta=meta)
        result.reran.append(fresh.entry.seq)
        replay = [*messages[:position], {**messages[position], "content": _text(fresh.result)}, *messages[position + 1:batch_end + 1]]
        schemas = await self._schemas(tool_names)
        for _ in range(MAX_STEPS):
            status, data = await self.model.complete(c.agent, {"model": route, "messages": replay, "tools": schemas}, task=c.task)
            if status != 200:
                result.outcome = f"model unavailable during repair: {data.get('error', {}).get('message')}"
                return result
            reply = data["choices"][0]["message"]
            calls = reply.get("tool_calls") or []
            replay.append({"role": "assistant", "content": reply.get("content") or "", **({"tool_calls": calls} if calls else {})})
            if not calls:
                result.outcome = (reply.get("content") or "").strip() or "(done)"
                result.ok = True
                return result
            for call in calls:
                name = call.get("function", {}).get("name", "")
                try:
                    args = json.loads(call.get("function", {}).get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = None
                if name not in tool_names or not isinstance(args, dict):
                    replay.append({"role": "tool", "tool_call_id": call.get("id", name), "content": f"Error: cannot call {name}"})
                    continue
                outcome = await self.core.call_tool(c.agent, name, args, meta=meta)
                result.reran.append(outcome.entry.seq)
                replay.append({"role": "tool", "tool_call_id": call.get("id", name), "content": _text(outcome.result)})
        result.outcome = f"stopped after {MAX_STEPS} steps"
        return result

    # ------------------------------------------------------------------ helpers
    def _task_calls(self, agent: str, task: str) -> list[Entry]:
        return [e for e in self.core.journal.entries(agent=agent, kinds=[KIND_TOOL_CALL])
                if e.meta.get("task") == task and not e.meta.get("sandboxed") and not e.meta.get("repair")]

    def _conversation(self, agent: str, task: str) -> tuple[list[dict[str, Any]], str, list[str]] | None:
        """The agent's whole conversation for the task: the last model call's messages plus its reply."""
        calls = [e for e in self.core.journal.entries(agent=agent, kinds=[KIND_LLM])
                 if e.meta.get("task") == task and not e.is_error and not e.meta.get("repair")]
        if not calls:
            return None
        last = calls[-1]
        messages = list(last.args.get("messages", []))
        reply = (last.result or {}).get("message")
        if reply:
            messages.append(reply)
        return messages, str(last.args.get("model") or "smart"), list(last.args.get("tools") or [])

    @staticmethod
    def _locate(messages: list[dict[str, Any]], entries: list[Entry], read_seq: int) -> tuple[int, int] | None:
        """Pair each tool call in the conversation with its journal entry (by name and arguments, in order),
        and return the position of the tainted result and the end of its batch of results."""
        pointer = 0
        for i, message in enumerate(messages):
            if message.get("role") != "assistant" or not message.get("tool_calls"):
                continue
            for call in message["tool_calls"]:
                name = call.get("function", {}).get("name")
                try:
                    args = json.loads(call.get("function", {}).get("arguments") or "{}")
                except json.JSONDecodeError:
                    continue
                match = next((j for j in range(pointer, len(entries)) if entries[j].tool == name and entries[j].args == args), None)
                if match is None:
                    continue  # a call that never reached the gateway (unknown tool, bad arguments)
                pointer = match + 1
                if entries[match].seq == read_seq:
                    position = next((k for k in range(i + 1, len(messages))
                                     if messages[k].get("role") == "tool" and messages[k].get("tool_call_id") == call.get("id")), None)
                    if position is None:
                        return None
                    end = position
                    while end + 1 < len(messages) and messages[end + 1].get("role") == "tool":
                        end += 1
                    return position, end
        return None

    def _batch_seqs(self, messages: list[dict[str, Any]], position: int, end: int, c: Candidate) -> set[int]:
        """Writes requested in the same model turn as the tainted read were decided before seeing it."""
        ids = {m.get("tool_call_id") for m in messages[position:end + 1]}
        turn = next((m for m in reversed(messages[:position]) if m.get("role") == "assistant"), {})
        same_turn = [(call["function"]["name"], call["function"].get("arguments") or "{}")
                     for call in turn.get("tool_calls") or [] if call.get("id") in ids]
        seqs = set()
        for e in self._task_calls(c.agent, c.task):
            if e.seq > c.read_seq and any(e.tool == n and e.args == _loads(a) for n, a in same_turn):
                seqs.add(e.seq)
        return seqs

    async def _schemas(self, names: list[str]) -> list[dict[str, Any]]:
        tools = await self.core.upstream.list_tools()
        return [{"type": "function", "function": {"name": t.name, "description": (t.description or "")[:300],
                                                  "parameters": clean_schema(t.inputSchema)}}
                for t in tools if t.name in names]


def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _text(result: Any) -> str:
    data = result.data if not result.is_error else None
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) if isinstance(data, dict) else result.text
    return text if len(text) <= RESULT_CHARS else text[:RESULT_CHARS] + " ...(truncated)"


def clean_schema(schema: Any) -> Any:
    """Smaller, more portable JSON schema: no titles, and 'X or null' becomes just X."""
    if isinstance(schema, list):
        return [clean_schema(s) for s in schema]
    if not isinstance(schema, dict):
        return schema
    out: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "title" or (key == "default" and value is None):
            continue
        if key == "anyOf" and isinstance(value, list):
            options = [v for v in value if not (isinstance(v, dict) and v.get("type") == "null")]
            if len(options) == 1:
                out.update(clean_schema(options[0]))
                continue
        out[key] = clean_schema(value)
    if out.get("type") == "object" and "properties" not in out and "additionalProperties" not in out:
        out["properties"] = {}
    return out
