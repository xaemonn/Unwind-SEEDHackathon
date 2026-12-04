"""Tool pinning: defence against MCP "rug pulls" and poisoned tool descriptions.

A model reads tool descriptions as trusted instructions. If the tool server (or whoever can change
it) rewrites a description or schema after the tools were reviewed, every agent is steered at once.
So the gateway pins each tool definition when it starts, by hash:
  * agents are always served the pinned definition, never a changed one;
  * a call to a tool whose definition changed is refused until an operator approves the change;
  * descriptions are scanned for injected instructions when pinned, and such tools are held too.
Every change and approval is journaled.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import mcp.types as types

from unwind import GATEWAY_AGENT
from unwind.journal import KIND_CONTROL, Journal, canonical_json
from unwind.policy import Policy

log = logging.getLogger(__name__)


def tool_hash(tool: types.Tool) -> str:
    body = {"name": tool.name, "description": tool.description or "", "inputSchema": tool.inputSchema}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


@dataclass
class Held:
    reason: str
    current_hash: str | None
    seq: int


class ToolPins:
    def __init__(self, journal: Journal, policy: Policy, on_change: Callable[[str, str, dict[str, Any]], None] | None = None) -> None:
        self._journal = journal
        self._policy = policy
        self._on_change = on_change
        self.pinned: dict[str, types.Tool] = {}
        self.hashes: dict[str, str] = {}
        self.held: dict[str, Held] = {}

    def pin(self, tools: list[types.Tool]) -> None:
        """Pin the definitions seen at start-up; hold any whose description reads like instructions."""
        trusted = self._trusted_before()
        for name, seq in self._held_before().items():
            self.held[name] = Held(self._journal.get(seq).meta["reason"], None, seq)  # still waiting for a person
        for tool in tools:
            digest = tool_hash(tool)
            if trusted is not None and trusted.get(tool.name) != digest[:16]:
                # Changed while the gateway was down: a restart must not launder a rug pull.
                self._hold(tool.name, "it changed while the gateway was not running",
                           {"new_description": (tool.description or "")[:500]}, digest)
                continue
            self.pinned[tool.name] = tool
            self.hashes[tool.name] = digest
            hits = [p.pattern for p in self._policy.injection_patterns if p.search(tool.description or "")]
            if hits:
                self._hold(tool.name, "its description contains text that reads like instructions to an agent",
                           {"description": (tool.description or "")[:500], "patterns": hits[:3]}, tool_hash(tool))
        self._journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
            "action": "tools_pinned", "tools": {**(trusted or {}), **{n: h[:16] for n, h in sorted(self.hashes.items())}}})

    def _held_before(self) -> dict[str, int]:
        held: dict[str, int] = {}
        for e in self._journal.entries(kinds=[KIND_CONTROL]):
            # One entry per hold comes from here; the incident's own entry has no reason of its own.
            if e.meta.get("action") == "tool_held" and str(e.meta.get("reason", "")).startswith("it did something other"):
                held[e.meta["tool"]] = e.seq
            elif e.meta.get("action") == "tool_approved":
                held.pop(e.meta["tool"], None)
        return held

    def _trusted_before(self) -> dict[str, str] | None:
        """Definitions trusted by an earlier run with this journal; None on the first run."""
        trusted: dict[str, str] | None = None
        for e in self._journal.entries(kinds=[KIND_CONTROL]):
            if e.meta.get("action") == "tools_pinned":
                trusted = dict(e.meta["tools"])
            elif e.meta.get("action") == "tool_approved" and trusted is not None:
                trusted[e.meta["tool"]] = e.meta.get("hash", "")
        return trusted

    def check(self, tools: list[types.Tool]) -> list[types.Tool]:
        """Compare what the server lists now with the pins; return what agents should see."""
        if not self.pinned:
            self.pin(tools)
        current = {t.name: t for t in tools}
        for name, tool in current.items():
            digest = tool_hash(tool)
            if name not in self.hashes:
                if name not in self.held:
                    self._hold(name, "a new tool appeared after start-up", {"description": (tool.description or "")[:500]}, digest)
            elif digest != self.hashes[name] and (name not in self.held or self.held[name].current_hash != digest):
                self._hold(name, "its definition changed after it was pinned", {
                    "old_description": (self.pinned[name].description or "")[:500],
                    "new_description": (tool.description or "")[:500]}, digest)
        # Agents see pinned definitions only, and nothing that appeared later.
        return [self.pinned[n] for n in current if n in self.pinned]

    def blocked(self, name: str) -> str | None:
        held = self.held.get(name)
        return held.reason if held else None

    def approve(self, name: str, tool: types.Tool | None, *, by: str = "operator") -> bool:
        """An operator accepts the current definition: it becomes the new pin."""
        if name not in self.held:
            return False
        self.held.pop(name)
        if tool is not None:
            self.pinned[name], self.hashes[name] = tool, tool_hash(tool)
        self._journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
            "action": "tool_approved", "tool": name, "by": by, "hash": self.hashes.get(name, "")[:16]})
        return True

    def hold(self, name: str, reason: str, evidence: dict[str, Any]) -> None:
        if name not in self.held:
            self._hold(name, reason, evidence, self.hashes.get(name))

    def _hold(self, name: str, reason: str, evidence: dict[str, Any], digest: str | None) -> None:
        entry = self._journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, tool=name, meta={
            "action": "tool_held", "tool": name, "reason": reason, "hash": (digest or "")[:16], **evidence})
        self.held[name] = Held(reason, digest, entry.seq)
        log.warning("tool %s held: %s", name, reason)
        if self._on_change is not None:
            self._on_change(name, reason, {**evidence, "journal_seq": entry.seq})
