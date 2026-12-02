"""Two things that happen on a timer.

Delayed sends: some effects can never be taken back (an email). They wait a few seconds before they
really happen, so if the agent is contained in that time they can be cancelled instead of regretted.
The agent is told the truth: "queued". Each one is sent at most once, even across a restart.

Auto-release: an agent contained by the rate limit *alone* is put back to work without waiting for a
person, but only if every call it made is on a short list of small, reversible changes, it has gone
quiet, and it has not been auto-released recently. Anything else still waits for an operator.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

from blast_radius import GATEWAY_AGENT
from blast_radius.core import CallOutcome
from blast_radius.journal import KIND_CONTROL, KIND_INTENT, KIND_TOOL_CALL, Entry
from blast_radius.manifest import ToolManifest, render
from blast_radius.policy import Severity
from blast_radius.records import is_number
from blast_radius.upstream import ToolResult

if TYPE_CHECKING:
    from blast_radius.incidents import Incident, IncidentManager

log = logging.getLogger(__name__)


class Timers:
    def __init__(self, manager: IncidentManager) -> None:
        self.manager = manager
        self.core = manager.core
        self.policy = manager.policy
        self.pending: dict[int, Entry] = {}
        self._auto_released: dict[str, float] = {}

    # ------------------------------------------------------------------ delayed sends
    def queue(self, agent: str, name: str, args: dict[str, Any], m: ToolManifest, meta: dict[str, Any]) -> CallOutcome | None:
        delay = self.policy.delays.get(name)
        if delay is None or delay.seconds <= 0:
            return None
        ctx = {"args": args, "hold_id": self.core.journal.count() + 1, "seconds": delay.seconds}
        result = ToolResult.of(render(delay.result, ctx))
        entry = self.core.journal.append(
            agent=agent, kind=KIND_TOOL_CALL, tool=name, effect=m.effect, args=args, result=result.for_journal(),
            meta={**meta, "changed": False, "delayed_until": self.manager._clock() + delay.seconds})
        self.pending[entry.seq] = entry
        return CallOutcome(result, entry)

    def cancel(self, agent: str, from_seq: int, *, reason: str) -> list[int]:
        dropped = [seq for seq, e in self.pending.items() if e.agent == agent and seq >= from_seq]
        for seq in dropped:
            del self.pending[seq]
        if dropped:
            self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
                "action": "delayed_cancelled", "subject": agent, "seqs": dropped, "reason": reason})
        return dropped

    def restore(self) -> None:
        for e in self.core.journal.entries(kinds=[KIND_TOOL_CALL, KIND_INTENT, KIND_CONTROL]):
            if e.kind == KIND_TOOL_CALL and "delayed_until" in e.meta:
                self.pending[e.seq] = e
            elif "released_from" in e.meta:  # sending had begun: never send it twice
                self.pending.pop(e.meta["released_from"], None)
            elif e.meta.get("action") == "delayed_cancelled":
                for seq in e.meta["seqs"]:
                    self.pending.pop(seq, None)

    async def send_due(self) -> None:
        for seq, e in list(self.pending.items()):
            if e.meta["delayed_until"] > self.manager._clock():
                continue
            async with self.manager._locks[e.agent]:  # decide and send in one step: no containment in between
                if seq not in self.pending or self.manager.mode(e.agent).value != "active":
                    continue  # contained or frozen: it waits, and is cancelled if the incident is confirmed
                del self.pending[seq]
                outcome = await self.core.execute_real(e.agent, e.tool or "", dict(e.args), {"released_from": seq, "delayed": True})
            if outcome.result.is_error:
                log.warning("delayed %s #%d failed: %s", e.tool, seq, outcome.result.text)

    # ------------------------------------------------------------------ auto-release
    def may_release(self, incident: Incident) -> bool:
        rule = self.policy.auto_release
        if rule is None or incident.sandbox is None or incident.status.value != "contained":
            return False
        now = self.manager._clock()
        if now - self._auto_released.get(incident.agent, float("-inf")) < rule.cooldown_seconds:
            return False
        if self.manager.mode(incident.agent).value != "forked" or self.manager._exposures.get(incident.agent):
            return False
        if any(s.detector != "rate" and s.severity >= Severity.LOW for s in incident.signals):
            return False
        if now - max(s.ts for s in incident.signals) < rule.quiet_seconds:
            return False
        # The changes that landed before the limit tripped are part of the same burst: judge them too.
        onset = self.manager._onset(incident)[0]
        calls = [*incident.sandbox.held, *self.manager.engine.targets(incident.agent, onset)]
        return len(calls) <= rule.max_calls and all(
            e.tool in rule.tools and is_number(v := e.args.get(rule.tools[e.tool][0])) and abs(v) <= rule.tools[e.tool][1]
            for e in calls)

    async def release_quiet(self) -> None:
        for incident in list(self.manager._open.values()):
            if self.may_release(incident):
                self._auto_released[incident.agent] = self.manager._clock()
                await self.manager.release(incident.id, by="policy")

    async def run(self) -> None:
        while True:
            try:
                await self.send_due()
                await self.release_quiet()
            except Exception:  # one bad item must never stop the clock
                log.exception("timer pass failed")
            await asyncio.sleep(0.5)
