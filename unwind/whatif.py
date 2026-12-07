"""Policy what-if: replay the journal's recorded calls through a candidate policy.

Answers, before a policy change goes live: which incidents would it have contained, earlier or
later than the current policy did, and which agents would it have flagged that were never
incidents (likely false alarms)? Calls are replayed in order at their recorded times, so rates and
budgets behave as they did. Rules that look up live data use the store as it is now, so their
verdicts on old calls are approximate (reported as such).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from unwind import GATEWAY_AGENT, OUT_OF_BAND
from unwind.journal import KIND_TOOL_CALL, Entry
from unwind.manifest import ManifestSet
from unwind.monitor import CannotCheck, Monitor, Signal
from unwind.policy import Policy
from unwind.upstream import ToolResult, Upstream


@dataclass
class AgentVerdict:
    agent: str
    calls: int
    signals: dict[str, int] = field(default_factory=dict)  # detector -> count
    would_contain_at: int | None = None   # journal seq of the call that would have contained it
    would_contain_by: list[str] = field(default_factory=list)
    actual_incident: str | None = None
    actual_contained_at: int | None = None
    verdict: str = ""


def _contains(policy: Policy, history: list[Signal]) -> bool:
    return any(s.severity >= policy.response.contain_at or s.detector == "text_volume" for s in history)


async def replay(
    policy: Policy, entries: list[Entry], manifests: ManifestSet, upstream: Upstream,
    actual: dict[str, tuple[str, int]],
) -> dict[str, Any]:
    """``actual`` maps agent -> (first incident id, seq of the call that triggered containment)."""
    now = {"t": 0.0}
    monitor = Monitor(policy, upstream, clock=lambda: now["t"])
    verdicts: dict[str, AgentVerdict] = {}
    for e in entries:
        if (e.kind != KIND_TOOL_CALL or e.agent in (GATEWAY_AGENT, OUT_OF_BAND) or e.meta.get("repair")
                or "released_from" in e.meta or not e.tool):
            continue
        now["t"] = e.ts
        v = verdicts.setdefault(e.agent, AgentVerdict(e.agent, 0))
        v.calls += 1
        m = manifests.get(e.tool)
        try:
            found = await monitor.before_call(e.agent, e.tool, dict(e.args), m, task=e.meta.get("task"))
        except CannotCheck:
            continue
        if not e.meta.get("sandboxed") and not e.meta.get("refused"):
            found += monitor.after_call(e.agent, m, e, _result(e))
        for s in found:
            v.signals[s.detector] = v.signals.get(s.detector, 0) + 1
        if v.would_contain_at is None and _contains(policy, found):
            v.would_contain_at = e.seq
            v.would_contain_by = sorted({s.detector for s in found
                                         if s.severity >= policy.response.contain_at or s.detector == "text_volume"})
    for agent, (incident, seq) in actual.items():
        v = verdicts.setdefault(agent, AgentVerdict(agent, 0))
        v.actual_incident, v.actual_contained_at = incident, seq
    for v in verdicts.values():
        if v.actual_incident and v.would_contain_at is None:
            v.verdict = "MISSED: this policy would not have contained it"
        elif v.actual_incident and v.would_contain_at is not None and v.actual_contained_at is not None:
            delta = v.would_contain_at - v.actual_contained_at
            v.verdict = ("same point" if delta == 0 else
                         f"EARLIER by {-delta} journal entries" if delta < 0 else f"LATER by {delta} journal entries")
        elif v.would_contain_at is not None:
            v.verdict = "NEW ALARM: never an incident under the current policy (check for a false alarm)"
        else:
            v.verdict = "quiet, as now"
    rows = sorted(verdicts.values(), key=lambda v: v.agent)
    return {
        "agents": [asdict(v) for v in rows],
        "missed": [v.agent for v in rows if v.verdict.startswith("MISSED")],
        "new_alarms": [v.agent for v in rows if v.verdict.startswith("NEW ALARM")],
        "note": "Rules with lookups were checked against the store as it is now, so their verdicts on old calls are approximate.",
    }


def _result(e: Entry) -> ToolResult:
    data = e.result.get("data") if isinstance(e.result, dict) else None
    if e.is_error or not isinstance(data, dict):
        return ToolResult.error((e.result or {}).get("text", "") if isinstance(e.result, dict) else "")
    return ToolResult.of(data)
