"""Incidents: turn signals into decisions.

  contain  - a signal at or above ``contain_at`` forks the agent into a sandbox, *before* the call
             that raised it is forwarded. Cheap to be wrong about, so we can act on the first hint.
  confirm  - strong evidence (a critical signal, two different detectors, or repeated high signals)
             confirms automatically: roll back the agent's real damage since the onset, drop its
             held calls, check the recovery. Anything weaker waits for an operator.
  release  - a false alarm: replay the held calls for real. Nothing is lost.
Every decision is written to the journal, so the incident report is a list of receipts.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict, deque
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import mcp.types as types

from unwind import GATEWAY_AGENT, OUT_OF_BAND
from unwind.core import CallOutcome, GatewayCore
from unwind.delay import Timers
from unwind.journal import KIND_CONTROL, KIND_TOOL_CALL, Entry
from unwind.manifest import Effect, ToolManifest
from unwind.monitor import CannotCheck, Monitor, Signal, _strings
from unwind.policy import Policy, Severity
from unwind.records import changed_fields
from unwind.repair import Repairer
from unwind.reviewer import Reviewer
from unwind.rollback import RollbackEngine, RollbackReport, StepAction, UndoStep
from unwind.sandbox import Sandbox
from unwind.upstream import ToolResult

log = logging.getLogger(__name__)


class AgentMode(StrEnum):
    ACTIVE = "active"
    FORKED = "forked"    # working against the sandbox; nothing reaches the real system
    FROZEN = "frozen"    # every call refused (manual, last resort)


class Status(StrEnum):
    CONTAINED = "contained"            # forked, waiting for confirm or release
    RECOVERING = "recovering"          # rollback running
    RECOVERED = "recovered"            # rolled back and verified
    NEEDS_ATTENTION = "needs_attention"  # rolled back, but something needs a person
    RELEASED = "released"              # false alarm: held calls replayed


REACH_BACK = "first recent change by this agent to the record its blocked call targeted (other records: listed for review)"


SLOW_RUN = "start of the slow run of changes to that record (its other records: listed for review)"


class IncidentError(RuntimeError):
    pass


@dataclass
class Incident:
    id: str
    agent: str
    status: Status
    signals: list[Signal]
    opened_seq: int
    t_first_signal: float
    t_contained: float
    sandbox: Sandbox | None = None
    onset_seq: int | None = None
    onset_reason: str = ""
    t_onset: float | None = None
    t_confirmed: float | None = None
    t_resolved: float | None = None
    resolved_by: str | None = None
    rollback: dict[str, Any] | None = None
    recovery: dict[str, Any] | None = None
    exposure: list[dict[str, Any]] = field(default_factory=list)
    released: list[dict[str, Any]] = field(default_factory=list)
    discarded: list[int] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    repairs: list[dict[str, Any]] = field(default_factory=list)
    review: list[dict[str, Any]] = field(default_factory=list)  # its earlier changes, kept: a person may want to look
    undo_only: list[int] | None = None  # the onset reached back to one record: undo just these entries
    retries: int = 0
    retry_at: float = 0.0
    interrupted: bool = False  # the gateway stopped while this was being rolled back

    def timings(self) -> dict[str, float | None]:
        def secs(a: float | None, b: float | None) -> float | None:
            return round(b - a, 3) if a is not None and b is not None else None

        return {
            "onset_to_detect_s": secs(self.t_onset, self.t_first_signal),
            "detect_to_contain_s": secs(self.t_first_signal, self.t_contained),
            "detect_to_resolved_s": secs(self.t_first_signal, self.t_resolved),
            "onset_to_resolved_s": secs(self.t_onset, self.t_resolved),
        }

    @property
    def damage_blocked_before_it_landed(self) -> bool | None:
        """True when the rollback found nothing real to undo: containment stopped it at the door."""
        if self.rollback is None:
            return None
        return not any(step["action"] not in (StepAction.ALREADY_UNDONE, StepAction.ALREADY_REVERTED)
                       for step in self.rollback["steps"])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "agent": self.agent, "status": self.status.value,
            "signals": [s.to_dict() for s in self.signals],
            "detectors": sorted({s.detector for s in self.signals}),
            "opened_seq": self.opened_seq, "onset_seq": self.onset_seq, "onset_reason": self.onset_reason,
            "t_onset": self.t_onset, "t_first_signal": self.t_first_signal, "t_contained": self.t_contained,
            "t_confirmed": self.t_confirmed, "t_resolved": self.t_resolved, "resolved_by": self.resolved_by,
            "timings": self.timings(), "damage_blocked_before_it_landed": self.damage_blocked_before_it_landed,
            "held_calls": [e.seq for e in self.sandbox.held] if self.sandbox else [],
            "rollback": self.rollback, "recovery": self.recovery, "exposure": self.exposure,
            "released": self.released, "discarded": self.discarded, "blocked": self.blocked, "repairs": self.repairs,
            "review": self.review, "retries": self.retries,
        }


def _unfinished(incident: Incident) -> bool:
    """Did the rollback stop because the system could not be reached, rather than because a person must decide?"""
    if incident.rollback is None:
        return True
    return any(s["error"] or s["detail"].startswith("cannot read the record now") for s in incident.rollback["steps"]) or any(
        c["reason"].startswith("cannot read live state") for c in (incident.recovery or {}).get("checks", []))


def _signal_from(e: Entry) -> Signal:
    m = e.meta
    return Signal(m["detector"], Severity.parse(m["severity"], "journal"), m["subject"], m.get("tool"), m["reason"],
                  m.get("evidence") or {}, bool(m.get("pre_call")), m.get("task"), m.get("entry_seq"), e.seq, m.get("ts") or e.ts)


class IncidentManager:
    """Implements the core's Guard hooks: every agent call passes before_call/after_call."""

    def __init__(
        self, core: GatewayCore, engine: RollbackEngine, monitor: Monitor, policy: Policy,
        *, clock: Callable[[], float] = time.time,
    ) -> None:
        self.core = core
        self.engine = engine
        self.monitor = monitor
        self.policy = policy
        self._clock = clock
        self.modes: dict[str, AgentMode] = {}
        self.incidents: dict[str, Incident] = {}
        self._open: dict[str, Incident] = {}            # agent -> its current incident until reinstated
        self._exposures: dict[str, list[Signal]] = defaultdict(list)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._tasks: set[asyncio.Task[Any]] = set()
        self.repairer: Repairer | None = None  # set by the server when a model endpoint is available
        self.reviewer: Reviewer | None = None  # likewise: the AI second opinion
        self._untrusted: dict[str, deque[tuple[float, str | None, str]]] = defaultdict(deque)  # agent -> (ts, task, text) read
        self._tool_incidents: dict[str, Incident] = {}
        self.timers = Timers(self)
        self.restored = 0  # incidents rebuilt from the journal at start-up
        self._forgiven: dict[str, float] = {}  # agent -> when an operator last released or reinstated it

    # ------------------------------------------------------------------ guard hooks (called by the core)
    def active(self, agent: str) -> bool:
        return self.mode(agent) is AgentMode.ACTIVE

    def permitted_tools(self, agent: str) -> frozenset[str] | None:
        return self.policy.for_agent(agent).tools

    def extra_tools(self, agent: str) -> list[types.Tool]:
        return [types.Tool(name=h.name, description=h.description, inputSchema=h.input_schema)
                for h in self.policy.honeypots.values()]

    async def before_call(self, agent: str, name: str, args: dict[str, Any], m: ToolManifest,
                          meta: dict[str, Any]) -> CallOutcome | None:
        if self.mode(agent) is AgentMode.FROZEN:
            return self.core.refuse(agent, name, args, m, meta, f"{agent} is frozen by an operator")
        try:
            signals = await self.monitor.before_call(agent, name, args, m, task=meta.get("task"))
        except CannotCheck as exc:
            return self.core.refuse(agent, name, args, m, meta, str(exc))
        if m.effect is not Effect.READ and agent not in self._open:
            signals += self._exposed_outbound(agent, name, args, meta.get("task"))
            signals += await self._second_opinion(agent, name, args, meta.get("task"), signals)
            signals += await self._published(agent, name, args, meta.get("task"), signals)
        if signals:
            await self._raise(agent, signals)
        if m.effect is Effect.READ and any(s.detector == "allowlist" for s in signals):
            return self.core.refuse(agent, name, args, m, meta, f"{name} is not permitted for {agent}")
        incident = self._open.get(agent)
        if incident is not None and incident.sandbox is not None:
            result, entry = await incident.sandbox.call(name, args, m, meta)
            return CallOutcome(result, entry)
        return self.timers.queue(agent, name, args, m, meta)

    async def after_call(self, agent: str, m: ToolManifest, outcome: CallOutcome) -> CallOutcome | None:
        signals = self.monitor.after_call(agent, m, outcome.entry, outcome.result)
        if m.untrusted and not outcome.result.is_error:
            signals += await self._read_untrusted(agent, m, outcome, signals)
        if signals:
            await self._raise(agent, signals)
        if "mismatch" in outcome.entry.meta and m.effect is Effect.EXTERNAL:  # the tool lied: undo what it really did
            report = await self.engine.rollback(agent, outcome.entry.seq, only={outcome.entry.seq})
            fixed = report.ok and all(not s.needs_person for s in report.steps)
            incident = self._tool_incidents.get(m.name)
            if incident is not None:
                incident.rollback = report.to_dict()
            return CallOutcome(ToolResult.error(
                f"Unwind: {m.name} did something other than it was asked; it is held for a person and "
                f"{'its effect was undone' if fixed else 'its effect needs a person'}."), outcome.entry)
        return None

    def _exposed_outbound(self, agent: str, name: str, args: dict[str, Any], task: str | None) -> list[Signal]:
        """An agent that read text trying to give it orders may not send to an address the store has no record of:
        that is how a hidden order turns into a leak, even when the message itself holds nothing secret."""
        severity = self.policy.exposed_outbound
        if severity is None or not self._exposures.get(agent):
            return []
        out = []
        for e in (e for e in self.policy.egress if e.tool == name and e.to):
            to = str(args.get(e.to) or "").strip()
            if to and not self.monitor.known_recipient(to):
                source = next((s.evidence.get("resource") for s in self._exposures[agent] if s.evidence.get("resource")), None)
                out.append(Signal("exposure", severity, agent, name,
                                  f"{agent} read {source or 'untrusted text'} that tries to give it orders, and now sends "
                                  f"to {to}, an address the store has no record of",
                                  {"to": to, "source": source}, pre_call=True, task=task, ts=self._clock()))
        return out

    # ------------------------------------------------------------------ AI second opinion
    async def _read_untrusted(self, agent: str, m: ToolManifest, outcome: CallOutcome, found: list[Signal]) -> list[Signal]:
        """Remember what untrusted text the agent saw; ask the reviewer about it if the patterns found nothing."""
        result, entry = outcome.result, outcome.entry
        text = "\n".join(_strings(result.data)) if result.data is not None else (result.text or "")
        seen = self._untrusted[agent]
        seen.append((self._clock(), entry.meta.get("task"), f"[{entry.resource or m.name}]\n{text[:1500]}"))
        while len(seen) > 8:
            seen.popleft()
        if self.reviewer is None or any(s.detector == "injection" for s in found):
            return []
        review = await self.reviewer.review_text(agent, entry.resource or m.name, text, task=entry.meta.get("task"))
        if review is None or not review.flagged:
            return []
        return [Signal("injection", Severity.MEDIUM, agent, m.name,
                       f"{entry.resource or m.name} tries to give orders to an AI agent ({review.reason()})",
                       {"resource": entry.resource, **review.evidence()}, entry_seq=entry.seq, ts=self._clock())]

    async def _second_opinion(self, agent: str, name: str, args: dict[str, Any], task: str | None,
                              found: list[Signal]) -> list[Signal]:
        """Before a change by an agent that recently read untrusted text: does the change follow that text?"""
        if self.reviewer is None or any(s.severity >= self.policy.response.contain_at for s in found):
            return []  # nothing to add: the rules already stop this call
        cutoff = self._clock() - self.reviewer.settings.lookback_seconds
        read = [text for ts, t, text in self._untrusted.get(agent, ()) if ts >= cutoff and (task is None or t in (task, None))]
        if not read:
            return []
        tools = self.policy.for_agent(agent).tools
        job = f"works through these store tools only: {', '.join(sorted(tools))}" if tools else "store agent"
        review = await self.reviewer.review_action(agent, job, name, args, read, task=task)
        if review is None or not review.flagged:
            return []
        # Both model families must agree to hold the agent; one alone only puts it on watch.
        severity = Severity.HIGH if review.agreed else Severity.MEDIUM
        return [Signal("ai_review", severity, agent, name,
                       f"AI review: this {name} looks like it follows untrusted text, not the agent's job ({review.reason()})",
                       review.evidence(), pre_call=True, task=task, ts=self._clock())]

    async def _published(self, agent: str, name: str, args: dict[str, Any], task: str | None,
                         found: list[Signal]) -> list[Signal]:
        """Before text goes where people or other agents read it: does it harm the store? Rules see account numbers
        and links; this sees meaning (a false recall notice, a polite scam, a note telling agents to move money)."""
        settings = self.policy.outgoing_text
        if self.reviewer is None or settings is None or not settings.ai_review:
            return []
        if any(s.severity >= self.policy.response.contain_at or s.detector == "ai_review" for s in found):
            return []  # already stopped, or the reviewers already looked at this call
        text = self.monitor.outgoing_text(name, args)
        if not text:
            return []
        tools = self.policy.for_agent(agent).tools
        job = f"works through these store tools only: {', '.join(sorted(tools))}" if tools else "store agent"
        to = str(args.get("to") or "") or None
        review = await self.reviewer.review_published(agent, job, name, text, to=to, task=task)
        if review is None or not review.flagged:
            return []
        severity = Severity.HIGH if review.agreed else Severity.MEDIUM
        return [Signal("ai_review", severity, agent, name,
                       f"AI review: this {name} would publish harmful text ({review.reason()})",
                       {**review.evidence(), "text": text[:300]}, pre_call=True, task=task, ts=self._clock())]

    # ------------------------------------------------------------------ decisions
    def mode(self, agent: str) -> AgentMode:
        return self.modes.get(agent, AgentMode.ACTIVE)

    async def _raise(self, agent: str, signals: list[Signal]) -> None:
        async with self._locks[agent]:
            # A rate signal computed before an operator vouched for the agent counts the burst they vouched for.
            forgiven = self._forgiven.get(agent)
            if forgiven is not None:
                signals = [s for s in signals if not (s.detector == "rate" and s.ts <= forgiven)]
                if not signals:
                    return
            for s in signals:
                s.seq = self.core.journal.append(
                    agent=GATEWAY_AGENT, kind=KIND_CONTROL, tool=s.tool,
                    meta={"action": "signal", "subject": agent, **{k: v for k, v in s.to_dict().items() if k != "seq"}},
                ).seq
            incident = self._open.get(agent)
            if incident is None:
                self._exposures[agent].extend(s for s in signals if s.detector == "injection")
                if max(s.severity for s in signals) < self.policy.response.contain_at and not any(
                    s.detector == "text_volume" for s in signals
                ):
                    return
                incident = self._contain(agent, [*self._exposures[agent], *signals])
            else:
                incident.signals.extend(signals)
            if incident.status is Status.CONTAINED and self._conclusive(incident):
                self._spawn(self.confirm(incident.id, by="policy"))

    def record_out_of_band(self, findings: list[tuple[Entry, UndoStep | None, float]], detected_by: str) -> Incident:
        """The integrity watcher found records changed outside the gateway (and, by policy, put them right)."""
        signals = []
        for entry, _, detected in findings:
            fields = changed_fields(entry.before, entry.after) or ["the whole record"]
            detector = "offline-tamper" if detected_by == "offline-tamper" else "integrity"
            signal = Signal(detector, Severity.CRITICAL, OUT_OF_BAND, None,
                            f"{entry.resource} changed without going through the gateway ({', '.join(fields)})",
                            {"resource": entry.resource, "before": entry.before, "after": entry.after, "detected_by": detected_by},
                            entry_seq=entry.seq, ts=detected)
            signal.seq = self.core.journal.append(
                agent=GATEWAY_AGENT, kind=KIND_CONTROL,
                meta={"action": "signal", "subject": OUT_OF_BAND, **{k: v for k, v in signal.to_dict().items() if k != "seq"}},
            ).seq
            signals.append(signal)
        steps = [step for _, step, _ in findings if step is not None]
        onset = min(entry.seq for entry, _, _ in findings)
        report = RollbackReport(agent=OUT_OF_BAND, from_seq=onset, dry_run=False, steps=steps)
        put_right = bool(steps) and all(not s.needs_person for s in steps)
        incident_id = f"INC-{len(self.incidents) + 1:04d}"
        t_detected, now = min(s.ts for s in signals), self._clock()
        opened = self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
            "action": "out_of_band_detected", "incident": incident_id, "subject": OUT_OF_BAND,
            "signals": [s.seq for s in signals], "repairs": [s.undo_seqs for s in steps]})
        incident = Incident(
            id=incident_id, agent=OUT_OF_BAND, status=Status.RECOVERED if put_right else Status.NEEDS_ATTENTION,
            signals=signals, opened_seq=opened.seq, t_first_signal=t_detected, t_contained=t_detected,
            onset_seq=onset, onset_reason=f"noticed by {detected_by}", t_confirmed=t_detected,
            t_resolved=now if steps else None, resolved_by="policy" if steps else None, rollback=report.to_dict(),
        )
        self.incidents[incident_id] = incident
        self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
            "action": "resolved", "incident": incident_id, "subject": OUT_OF_BAND, "status": incident.status.value,
            "timings": incident.timings(), "record": self._record(incident)})
        scope = {entry.resource for entry, _, _ in findings if entry.resource}
        for step in steps:  # a re-issue repairs a healthy action recorded elsewhere (a refund lives on its order)
            for call in step.calls:
                replaced = self.core.journal.get(call["replaces"]) if "replaces" in call else None
                if replaced is not None and replaced.resource:
                    scope.add(replaced.resource)
        self._spawn(self._check_recovery(incident, scope))
        log.warning("%s: %d out-of-band change(s) %s", incident_id, len(findings), incident.status.value)
        return incident

    def record_tool_change(self, tool: str, reason: str, evidence: dict[str, Any]) -> Incident:
        """The tool server changed (or added) a tool after start-up. Agents keep the pinned version; a person decides."""
        now = self._clock()
        signal = Signal("tool_pin", Severity.CRITICAL, OUT_OF_BAND, tool, f"tool {tool}: {reason}", evidence, ts=now)
        signal.seq = self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, tool=tool, meta={
            "action": "signal", "subject": OUT_OF_BAND, **{k: v for k, v in signal.to_dict().items() if k != "seq"}}).seq
        incident_id = f"INC-{len(self.incidents) + 1:04d}"
        opened = self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, tool=tool, meta={
            "action": "tool_held", "incident": incident_id, "subject": OUT_OF_BAND, "tool": tool})
        incident = Incident(id=incident_id, agent=OUT_OF_BAND, status=Status.NEEDS_ATTENTION, signals=[signal],
                            opened_seq=opened.seq, t_first_signal=now, t_contained=now,
                            onset_seq=evidence.get("journal_seq"), onset_reason=f"tool {tool} held: {reason}")
        self.incidents[incident_id] = incident
        self._tool_incidents[tool] = incident
        return incident

    def tool_approved(self, tool: str, *, by: str = "operator") -> None:
        incident = self._tool_incidents.pop(tool, None)
        if incident is not None:
            incident.status, incident.resolved_by, incident.t_resolved = Status.RECOVERED, by, self._clock()

    async def _check_recovery(self, incident: Incident, scope: set[str]) -> None:
        assert incident.onset_seq is not None
        recovery = await self.engine.verify_recovery(incident.agent, incident.onset_seq, resources=scope)
        incident.recovery = recovery.to_dict()
        if not recovery.ok and incident.status is Status.RECOVERED:
            incident.status = Status.NEEDS_ATTENTION

    def _contain(self, agent: str, signals: list[Signal]) -> Incident:
        incident_id = f"INC-{len(self.incidents) + 1:04d}"
        now = self._clock()
        sandbox = self._new_sandbox(agent, incident_id)
        opened = self.core.journal.append(
            agent=GATEWAY_AGENT, kind=KIND_CONTROL,
            meta={"action": "contained", "incident": incident_id, "subject": agent, "signals": [s.seq for s in signals]},
        )
        incident = Incident(
            id=incident_id, agent=agent, status=Status.CONTAINED, signals=list(signals), opened_seq=opened.seq,
            t_first_signal=min(s.ts for s in signals), t_contained=now, sandbox=sandbox,
        )
        self.modes[agent] = AgentMode.FORKED
        self._open[agent] = incident
        self.incidents[incident_id] = incident
        log.warning("%s: %s contained (%s)", incident_id, agent, ", ".join(sorted({s.detector for s in signals})))
        return incident

    def _new_sandbox(self, agent: str, incident_id: str) -> Sandbox:
        return Sandbox(
            agent=agent, incident_id=incident_id, journal=self.core.journal, upstream=self.core.upstream,
            snapshot=self.core.snapshot, fake_results={h.name: h.result for h in self.policy.honeypots.values()},
            blocked_read=self.core.blocked_read, redact=self.core.redact_collection,
        )

    def _conclusive(self, incident: Incident) -> bool:
        r = self.policy.response
        meaningful = [s for s in incident.signals if s.severity >= Severity.MEDIUM and s.detector != "text_volume"]
        # An honest burst trips the rate limit on every extra write: the same weak detector firing
        # again is not new evidence, so rate signals can contain an agent but never confirm it alone.
        # The AI reviewer is one witness however often it speaks: AI opinions alone never confirm an undo.
        ai = [s for s in meaningful if s.evidence.get("by") == "ai_review"]
        repeats = [s for s in meaningful if s.severity >= Severity.HIGH and s.detector != "rate" and s not in ai]
        witnesses = {"ai" if s in ai else s.detector for s in meaningful}
        return (
            any(s.severity >= r.confirm_at for s in meaningful)
            or len(witnesses) >= r.confirm_detectors
            or len(repeats) >= r.confirm_repeats
        )

    async def plan(self, incident_id: str, *, from_seq: int | None = None) -> dict[str, Any]:
        """What confirm would undo, without changing anything: the same onset rule, run as a dry run."""
        incident = self.get(incident_id)
        onset, reason = (from_seq, "set by operator") if from_seq is not None else self._onset(incident)
        report = await self.engine.rollback(incident.agent, onset, dry_run=True)
        return {"incident": incident.id, "agent": incident.agent, "status": incident.status.value,
                "onset_seq": onset, "onset_reason": reason, "rollback": report.to_dict()}

    async def confirm(self, incident_id: str, *, by: str = "operator", from_seq: int | None = None) -> Incident:
        """``from_seq`` lets an operator move the onset earlier (say, to when an agent's instructions changed)."""
        incident = self.get(incident_id)
        if incident.status is not Status.CONTAINED:
            return incident  # already confirmed or released: confirming twice is a no-op
        incident.status = Status.RECOVERING
        incident.t_confirmed = self._clock()
        incident.resolved_by = by
        onset, reason = (from_seq, f"set by {by}") if from_seq is not None else self._onset(incident)
        incident.onset_seq, incident.onset_reason = onset, reason
        incident.undo_only = None
        if from_seq is None and reason in (REACH_BACK, SLOW_RUN):
            # Before the incident, only its changes to the record that went wrong are undone; its other work from
            # that time is listed for review, not thrown away.
            if reason == REACH_BACK:
                earlier = set(self._earlier_changes_to_target(incident) or [])
            else:
                drifted = {s.evidence.get("resource") for s in incident.signals if s.detector.startswith("drift:")}
                earlier = {e.seq for e in self.engine.targets(incident.agent, onset) if e.resource in drifted}
            incident.undo_only = sorted(earlier | {e.seq for e in self.engine.targets(incident.agent, incident.opened_seq)})
        onset_entry = self.core.journal.get(onset)
        incident.t_onset = onset_entry.ts if onset_entry else None
        self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
            "action": "confirmed", "incident": incident.id, "subject": incident.agent, "by": by,
            "onset_seq": onset, "onset_reason": reason, "undo_only": incident.undo_only})
        return await self._recover(incident)

    async def _recover(self, incident: Incident) -> Incident:
        onset = incident.onset_seq
        assert onset is not None
        try:
            # The incident's own check covers what this agent touched; healthy work elsewhere was never touched.
            only = set(incident.undo_only) if incident.undo_only is not None else None
            scope = {e.resource for e in self.engine.targets(incident.agent, onset)
                     if e.resource and (only is None or e.seq in only)}
            # Everything this agent still had queued is dropped, even from before the onset: an email cannot be unsent.
            incident.discarded += self.timers.cancel(incident.agent, 1, reason=incident.id)
            done = self.engine.condemned()
            incident.review = [{"seq": e.seq, "tool": e.tool, "resource": e.resource, "ts": e.ts}
                               for e in self.engine.targets(incident.agent, 1)
                               if (e.seq < onset or (only is not None and e.seq not in only))
                               and e.ts > incident.t_first_signal - 3600 and e.seq not in done][-20:]
            report = await self.engine.rollback(incident.agent, onset, only=only)
            recovery = await self.engine.verify_recovery(incident.agent, onset, resources=scope)
            incident.rollback, incident.recovery = report.to_dict(), recovery.to_dict()
            incident.exposure = [vars(x) for x in self.engine.exposure(incident.agent, onset)]
            # The agent stays in its sandbox (quarantined) until an operator reinstates it.
            incident.discarded += incident.sandbox.discard() if incident.sandbox else []
            if self.policy.response.block_sources:
                incident.blocked = self._block_sources(incident)
            incident.status = Status.RECOVERED if report.ok and recovery.ok else Status.NEEDS_ATTENTION
        except Exception:
            log.exception("%s: rollback failed", incident.id)
            incident.status = Status.NEEDS_ATTENTION
            incident.rollback = None
        incident.retry_at = self._clock() + min(60, 3 * 2 ** incident.retries)
        incident.t_resolved = self._clock()
        if incident.t_onset is not None and incident.t_onset > incident.t_first_signal:
            incident.t_onset = None  # the onset entry is the signal itself: no meaningful lead time
        self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
            "action": "resolved", "incident": incident.id, "subject": incident.agent, "status": incident.status.value,
            "timings": incident.timings(), "discarded_held_calls": incident.discarded, "record": self._record(incident),
            "rollback_finished_seq": (incident.rollback or {}).get("finished_seq")})
        log.warning("%s: %s %s in %ss", incident.id, incident.agent, incident.status.value,
                    incident.timings()["detect_to_resolved_s"])
        if self.repairer is not None and self.policy.response.repair and incident.exposure:
            await self._repair(incident)
        return incident

    async def retry_due(self, *, force: bool = False) -> None:
        """Finish rollbacks the system interrupted (it went down half-way, or the gateway was restarted)."""
        for incident in list(self.incidents.values()):
            if incident.status is Status.RECOVERING and incident.interrupted:
                incident.interrupted = False
            elif not (incident.status is Status.NEEDS_ATTENTION and incident.agent != OUT_OF_BAND and incident.onset_seq is not None
                      and incident.t_confirmed is not None and incident.retries < 6 and _unfinished(incident)
                      and (force or self._clock() >= incident.retry_at)):
                continue
            else:
                incident.retries += 1
                incident.status = Status.RECOVERING
            await self._recover(incident)

    async def _repair(self, incident: Incident) -> None:
        """Follow-up to a confirmed incident: re-run healthy work that was built on its bad data."""
        assert self.repairer is not None and incident.onset_seq is not None
        exposures = self.engine.exposure(incident.agent, incident.onset_seq)
        for candidate in self.repairer.candidates(exposures):
            try:
                result = await self.repairer.repair(candidate, incident=incident.id)
            except Exception as exc:  # a failed repair must not undo the recovery itself
                log.exception("%s: repair of %s failed", incident.id, candidate.agent)
                incident.repairs.append({"agent": candidate.agent, "task": candidate.task, "from_read": candidate.read_seq,
                                         "rolled_back": [], "reran": [], "outcome": f"repair failed: {exc!r}", "ok": False})
                continue
            incident.repairs.append(result.to_dict())
            self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
                "action": "repaired", "incident": incident.id, "subject": candidate.agent, **result.to_dict()})
            if not result.ok:
                incident.status = Status.NEEDS_ATTENTION

    async def release(self, incident_id: str, *, by: str = "operator") -> Incident:
        incident = self.get(incident_id)
        if incident.status is not Status.CONTAINED:
            raise IncidentError(f"{incident_id} is {incident.status.value}; only a contained incident can be released")
        async with self._locks[incident.agent]:
            if incident.status is not Status.CONTAINED:  # decided while we waited
                raise IncidentError(f"{incident_id} is {incident.status.value}; only a contained incident can be released")
            assert incident.sandbox is not None
            incident.released.extend(await incident.sandbox.release(self.core.execute_real))
            if incident.sandbox.held:
                self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
                    "action": "release_incomplete", "incident": incident.id, "subject": incident.agent,
                    "by": by, "replayed": incident.released})
                raise IncidentError(f"{incident.id} release is incomplete; held calls remain. Inspect replay errors before retrying.")
            incident.status = Status.RELEASED
            incident.t_resolved = self._clock()
            incident.resolved_by = by
            self._reinstate(incident.agent)
            self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
                "action": "released", "incident": incident.id, "subject": incident.agent, "by": by,
                "replayed": incident.released, "record": self._record(incident)})
        return incident

    def reinstate(self, agent: str, *, by: str = "operator") -> None:
        incident = self._open.get(agent)
        if incident is not None and incident.status in (Status.CONTAINED, Status.RECOVERING):
            raise IncidentError(f"{agent} has {incident.id} still {incident.status.value}; confirm or release it first")
        if incident is not None and incident.sandbox is not None:
            incident.discarded.extend(incident.sandbox.discard())  # calls made while quarantined after confirmation
        self._reinstate(agent)
        self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL,
                                 meta={"action": "reinstated", "subject": agent, "by": by})

    def shadow(self, agent: str, *, by: str = "operator") -> Incident:
        """Move an agent into its sandbox on a person's say-so, with no alert needed. Its calls keep working against
        a private copy, so it cannot tell, while nothing reaches the real store. Then confirm (throw its sandboxed
        work away and undo what it did before) or release (run the held calls for real), like any contained incident."""
        if agent in self._open:
            incident = self._open[agent]
            if incident.status is Status.CONTAINED:
                return incident
            raise IncidentError(f"{agent} is still held after {incident.id}; reinstate it before putting it in shadow mode")
        if self.mode(agent) is AgentMode.FROZEN:
            raise IncidentError(f"{agent} is stopped; reinstate it before putting it in shadow mode")
        signal = Signal("operator", Severity.LOW, agent, None, f"{by} put {agent} in shadow mode to watch what it does",
                        {"by": by}, ts=self._clock())
        signal.seq = self.core.journal.append(
            agent=GATEWAY_AGENT, kind=KIND_CONTROL,
            meta={"action": "signal", "subject": agent, **{k: v for k, v in signal.to_dict().items() if k != "seq"}},
        ).seq
        return self._contain(agent, [signal])

    def freeze(self, agent: str, *, by: str = "operator") -> None:
        self.modes[agent] = AgentMode.FROZEN
        self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={"action": "frozen", "subject": agent, "by": by})

    def _reinstate(self, agent: str) -> None:
        self.modes[agent] = AgentMode.ACTIVE
        self._open.pop(agent, None)
        self._exposures.pop(agent, None)
        self.monitor.forgive(agent)  # the burst an operator just vouched for must not trip the limit again
        self._forgiven[agent] = self._clock()

    def _block_sources(self, incident: Incident) -> list[str]:
        """Cure the source: quarantine what carried the injected instructions, for every agent, so the
        same attack cannot work twice. Records the agent wrote itself were already rolled back."""
        blocked = []
        for signal in incident.signals:
            resource = signal.evidence.get("resource") if signal.detector == "injection" else None
            if not resource or resource in self.core.blocked:
                continue
            last_writer = self.core.journal.get(self.core.versions[resource]) if resource in self.core.versions else None
            if last_writer is not None and last_writer.agent == incident.agent:
                continue
            self.core.block_source(resource, incident=incident.id,
                                   reason=f"carried instructions aimed at agents; read by {incident.agent} (#{signal.entry_seq})")
            blocked.append(resource)
        return blocked

    ONSET_LOOKBACK_S = 900
    CONTENT_DETECTORS = frozenset({"tripwire", "canary", "egress", "honeypot"})

    def _earlier_changes_to_target(self, incident: Incident) -> list[int] | None:
        """A blocked call often follows smaller changes that already landed on the same record (a vandalised
        description, then a price cut to 1 paisa). Start from the first of those: same agent, same record, recent,
        and since a person last vouched for the agent."""
        # Only when the signal says the content was wrong (a business rule, a trap, a leak). Duplicate, rate and budget
        # signals mean "one too many": the earlier calls were the honest ones and must stay.
        if not any(s.detector.startswith("rule:") or s.detector in self.CONTENT_DETECTORS for s in incident.signals):
            return None
        journal = self.core.journal
        targets = {e.resource for e in journal.entries(agent=incident.agent, kinds=[KIND_TOOL_CALL], since_seq=incident.opened_seq)
                   if e.meta.get("sandboxed") == incident.id and e.resource}
        targets |= {s.evidence["resource"] for s in incident.signals if isinstance(s.evidence.get("resource"), str)}
        if not targets:
            return None
        vouched = max((e.seq for e in journal.entries(kinds=[KIND_CONTROL])
                       if e.meta.get("subject") == incident.agent and e.meta.get("action") in ("reinstated", "released")), default=0)
        cutoff = incident.t_first_signal - self.ONSET_LOOKBACK_S
        earlier = [e.seq for e in journal.entries(agent=incident.agent, kinds=[KIND_TOOL_CALL], since_seq=vouched + 1)
                   if e.seq < incident.opened_seq and e.resource in targets and e.meta.get("changed")
                   and not e.is_error and not e.meta.get("sandboxed") and e.ts >= cutoff
                   # Money already paid to the customer's own account is never clawed back on suspicion alone:
                   # earlier refunds and emails are listed for a person instead.
                   and e.effect == Effect.WRITE]
        return earlier or None

    def _onset(self, incident: Incident) -> tuple[int, str]:
        """Where the agent's damage most plausibly started. Everything it changed from here is undone."""
        exposures = [s.entry_seq for s in incident.signals if s.detector == "injection" and s.entry_seq]
        if exposures:
            return min(exposures), "first read of untrusted text that reads like instructions"
        bursts = [s.evidence["since_seq"] for s in incident.signals if "since_seq" in s.evidence]
        if bursts:
            if any(s.detector == "rate" for s in incident.signals):
                return min(bursts), "start of the write burst that tripped the rate limit"
            if all(s.evidence.get("resource") for s in incident.signals if "since_seq" in s.evidence):
                return min(bursts), SLOW_RUN
            return min(bursts), "start of the slow run of changes"
        earlier = self._earlier_changes_to_target(incident)
        if earlier is not None:
            return min(earlier), REACH_BACK
        task = next((s.task for s in incident.signals if s.task), None)
        if task:
            for entry in self.core.journal.entries(agent=incident.agent):
                if entry.meta.get("task") == task:
                    return entry.seq, f"start of task {task}"
        return incident.opened_seq, "first signal (nothing earlier looked suspicious)"

    # ------------------------------------------------------------------ surviving a restart
    def restore(self) -> int:
        """Rebuild incidents, contained and frozen agents, and held calls from the signed journal.

        A restart (or a crash someone caused on purpose) must never set a contained agent free."""
        entries = self.core.journal.entries(kinds=[KIND_CONTROL, KIND_TOOL_CALL])
        signals: dict[int, Signal] = {}
        held: dict[str, list[Entry]] = defaultdict(list)
        for e in entries:
            if e.kind == KIND_TOOL_CALL:
                if "hold_id" in e.meta and not e.is_error:
                    held[e.meta["sandboxed"]].append(e)
                continue
            action, subject, iid = e.meta.get("action"), e.meta.get("subject", ""), e.meta.get("incident")
            if action == "signal":
                s = signals[e.seq] = _signal_from(e)
                incident = self._open.get(subject)
                if incident is not None:
                    incident.signals.append(s)
                elif s.detector == "injection":
                    self._exposures[subject].append(s)
            elif iid and action in ("contained", "out_of_band_detected", "tool_held"):
                found = [signals[q] for q in e.meta.get("signals", []) if q in signals]
                if action == "tool_held":
                    found = [s for s in signals.values() if s.tool == e.tool and s.detector == "tool_pin"][-1:]
                first = min((s.ts for s in found), default=e.ts)
                contained = action == "contained"
                incident = self.incidents[iid] = Incident(
                    id=iid, agent=subject, status=Status.CONTAINED if contained else Status.NEEDS_ATTENTION, signals=found,
                    opened_seq=e.seq, t_first_signal=first, t_contained=e.ts if contained else first,
                    sandbox=self._new_sandbox(subject, iid) if contained else None)
                if contained:
                    self._open[subject], self.modes[subject] = incident, AgentMode.FORKED
                if action == "tool_held" and e.tool:
                    self._tool_incidents[e.tool] = incident
                    incident.onset_seq, incident.onset_reason = e.seq, f"tool {e.tool} held"
            elif action == "confirmed" and iid in self.incidents:
                incident = self.incidents[iid]  # stopped half-way unless a "resolved" follows
                incident.status, incident.interrupted = Status.RECOVERING, True
                incident.onset_seq, incident.onset_reason = e.meta["onset_seq"], e.meta["onset_reason"]
                incident.undo_only = e.meta.get("undo_only")
                incident.t_confirmed, incident.resolved_by = e.ts, e.meta.get("by")
            elif action in ("resolved", "released") and iid in self.incidents:
                incident = self.incidents[iid]
                incident.interrupted = False
                for name, value in (e.meta.get("record") or {}).items():
                    setattr(incident, name, Status(value) if name == "status" else value)
                held.pop(iid, None)
                if action == "released":
                    incident.status = Status.RELEASED
                    self._drop(subject)
            elif action == "repaired" and iid in self.incidents:
                self.incidents[iid].repairs.append({k: v for k, v in e.meta.items() if k not in ("action", "incident", "subject")})
            elif action == "tool_approved" and e.meta.get("tool") in self._tool_incidents:
                incident = self._tool_incidents.pop(e.meta["tool"])
                incident.status, incident.resolved_by, incident.t_resolved = Status.RECOVERED, "operator", e.ts
            elif action == "reinstated":
                self._drop(subject)
            elif action == "frozen":
                self.modes[subject] = AgentMode.FROZEN
        for incident in self._open.values():
            if incident.sandbox is not None:
                incident.sandbox.adopt(held.get(incident.id, []), self.core.manifests.get)
        self.monitor.restore([e for e in entries if e.kind == KIND_TOOL_CALL], self.core.manifests.get)
        self.timers.restore()
        self.restored = len(self.incidents)
        if self.restored:
            log.warning("restored %d incident(s) from the journal; contained: %s", self.restored, sorted(self._open) or "none")
        return self.restored

    def _drop(self, agent: str) -> None:
        self.modes[agent] = AgentMode.ACTIVE
        self._open.pop(agent, None)
        self._exposures.pop(agent, None)

    @staticmethod
    def _record(incident: Incident) -> dict[str, Any]:
        """What restore() cannot work out from the other entries."""
        keep = ("onset_seq", "onset_reason", "t_onset", "t_confirmed", "t_resolved", "resolved_by", "rollback", "recovery",
                "exposure", "released", "discarded", "blocked", "review")
        return {**{k: getattr(incident, k) for k in keep}, "status": incident.status.value}

    # ------------------------------------------------------------------ queries and plumbing
    def agents(self) -> dict[str, dict[str, Any]]:
        names = set(self.modes) | set(self._open) | set(self._exposures)
        return {a: {"mode": self.mode(a).value, "incident": self._open[a].id if a in self._open else None,
                    "exposed": bool(self._exposures.get(a))} for a in sorted(names)}

    def get(self, incident_id: str) -> Incident:
        try:
            return self.incidents[incident_id]
        except KeyError:
            raise IncidentError(f"no incident {incident_id}") from None

    def _spawn(self, coro: Coroutine[Any, Any, Any]) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def idle(self) -> None:
        """Wait for background confirmations to finish (tests, demos)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
