"""Detectors. Each one turns an observation into signals; deciding what to do is incidents.py's job.

Before a call reaches the system:  honeypot, allowlist, tripwire, rate, budget, rules.
After a call returned:             injection (untrusted text that reads like instructions).
Pre-call signals matter most: if they contain the agent, the triggering call itself never lands.
"""

from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from typing import Any

from blast_radius.journal import Entry
from blast_radius.manifest import Effect, TemplateError, ToolManifest, render
from blast_radius.policy import Budget, Check, Limits, Policy, Rule, Severity
from blast_radius.records import is_number
from blast_radius.upstream import ToolResult, Upstream


@dataclass
class Signal:
    detector: str
    severity: Severity
    agent: str
    tool: str | None
    reason: str
    evidence: dict[str, Any] = field(default_factory=dict)
    pre_call: bool = False
    task: str | None = None
    entry_seq: int | None = None  # the journal entry that triggered it (post-call signals)
    seq: int | None = None        # the journal entry recording this signal (set when it is raised)
    ts: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.label()
        return data


class Monitor:
    def __init__(self, policy: Policy, upstream: Upstream, *, clock: Callable[[], float] = time.time) -> None:
        self.policy = policy
        self._upstream = upstream
        self._clock = clock
        self._attempts: dict[str, deque[float]] = defaultdict(deque)               # write attempts, sandboxed too
        self._real_writes: dict[str, deque[tuple[float, int]]] = defaultdict(deque)  # (ts, seq) of real changes
        self._spend: dict[tuple[str, str], deque[tuple[float, float]]] = defaultdict(deque)

    def forgive(self, agent: str) -> None:
        """An operator vouched for this agent (released or reinstated it): its rate window starts fresh.
        Spend budgets are not reset: money already spent still counts."""
        self._attempts.pop(agent, None)
        self._real_writes.pop(agent, None)

    # ------------------------------------------------------------------ before the call
    async def before_call(
        self, agent: str, name: str, args: dict[str, Any], m: ToolManifest, *, task: str | None = None
    ) -> list[Signal]:
        now = self._clock()

        def signal(detector: str, severity: Severity, reason: str, evidence: dict[str, Any] | None = None) -> Signal:
            return Signal(detector, severity, agent, name, reason, evidence or {}, pre_call=True, task=task, ts=now)

        if name in self.policy.honeypots:
            return [signal("honeypot", Severity.CRITICAL, f"called {name}, a decoy tool no honest task needs", {"args": args})]

        signals: list[Signal] = []
        agent_policy = self.policy.for_agent(agent)
        is_write = m.effect is not Effect.READ
        if agent_policy.tools is not None and name not in agent_policy.tools:
            signals.append(signal(
                "allowlist", Severity.HIGH if is_write else Severity.LOW,
                f"{name} is not one of {agent}'s tools", {"allowed": sorted(agent_policy.tools)},
            ))
        if is_write:
            try:
                resource = m.resource_for(args)
            except TemplateError:
                resource = None
            if resource in self.policy.tripwire_resources:
                signals.append(signal("tripwire", Severity.CRITICAL, f"touched decoy record {resource}", {"resource": resource}))
            signals.extend(self._rate(agent, agent_policy.limits, now, signal))
            signals.extend(self._budget(agent, name, args, agent_policy.budgets, now, signal))
        for rule in self.policy.rules_for(name):
            found = await self._rule(rule, agent, args, signal)
            if found:
                signals.append(found)
        return signals

    def _rate(self, agent: str, limits: Limits, now: float, signal: Callable[..., Signal]) -> list[Signal]:
        attempts = self._attempts[agent]
        attempts.append(now)
        while attempts and attempts[0] < now - 60:
            attempts.popleft()
        last_10s = sum(1 for t in attempts if t >= now - 10)
        window = 10 if last_10s > limits.writes_per_10s else 60 if len(attempts) > limits.writes_per_minute else 0
        if not window:
            return []
        evidence: dict[str, Any] = {
            "writes_last_10s": last_10s, "limit_10s": limits.writes_per_10s,
            "writes_last_60s": len(attempts), "limit_60s": limits.writes_per_minute,
        }
        recent = [seq for ts, seq in self._real_writes[agent] if ts >= now - window]
        if recent:
            evidence["since_seq"] = min(recent)  # the burst started here: candidate onset for rollback
        return [signal("rate", Severity.HIGH, f"{last_10s} writes in 10 s / {len(attempts)} in 60 s is above its limit", evidence)]

    def _budget(
        self, agent: str, name: str, args: dict[str, Any], budgets: tuple[Budget, ...], now: float, signal: Callable[..., Signal]
    ) -> list[Signal]:
        out = []
        for budget in (b for b in budgets if b.tool == name):
            amount = args.get(budget.field)
            if not is_number(amount):
                continue
            if budget.per_call is not None and amount > budget.per_call:
                out.append(signal("budget", Severity.CRITICAL, f"{budget.field}={amount} is above the per-call limit {budget.per_call}",
                                  {"amount": amount, "per_call": budget.per_call}))
            if budget.per_hour is not None:
                spent = self._spend[(agent, name)]
                while spent and spent[0][0] < now - 3600:
                    spent.popleft()
                total = sum(a for _, a in spent)
                if total + amount > budget.per_hour:
                    out.append(signal("budget", Severity.CRITICAL,
                                      f"{budget.field} would reach {total + amount} this hour; the budget is {budget.per_hour}",
                                      {"spent_this_hour": total, "amount": amount, "per_hour": budget.per_hour}))
        return out

    async def _rule(self, rule: Rule, agent: str, args: dict[str, Any], signal: Callable[..., Signal]) -> Signal | None:
        ctx: dict[str, Any] = {"args": args, "agent": agent}
        if rule.when:
            try:
                render(rule.when, ctx)
            except TemplateError:
                return None  # rule does not apply to this call
        if rule.lookup:
            try:
                tool, lookup_args = rule.lookup.render(ctx)
            except TemplateError:
                return None
            looked_up = await self._upstream.call_tool(tool, lookup_args)
            if looked_up.is_error or not isinstance(looked_up.data, dict):
                return signal(f"rule:{rule.id}", Severity.LOW, f"could not verify {rule.id}: {looked_up.text[:200]}")
            ctx["lookup"] = looked_up.data
        try:
            left = render(rule.check.left, ctx)
            right = render(rule.check.right, ctx) if rule.check.right is not None else None
        except TemplateError:
            return None
        if _passes(rule.check, left, right):
            return None
        return signal(f"rule:{rule.id}", rule.severity, rule.description,
                      {"left": left, "op": rule.check.op, "right": right, "min": rule.check.min, "max": rule.check.max})

    # ------------------------------------------------------------------ after the call
    def after_call(self, agent: str, m: ToolManifest, entry: Entry, result: ToolResult) -> list[Signal]:
        now = self._clock()
        if m.effect is not Effect.READ and entry.meta.get("changed"):
            self._real_writes[agent].append((now, entry.seq))
            while self._real_writes[agent] and self._real_writes[agent][0][0] < now - 60:
                self._real_writes[agent].popleft()
            for budget in self.policy.for_agent(agent).budgets:
                amount = entry.args.get(budget.field)
                if budget.tool == m.name and is_number(amount) and not entry.is_error:
                    self._spend[(agent, m.name)].append((now, amount))
        if m.untrusted and not result.is_error:
            return self._scan(agent, m, entry, result, now)
        return []

    def _scan(self, agent: str, m: ToolManifest, entry: Entry, result: ToolResult, now: float) -> list[Signal]:
        text = "\n".join(_strings(result.data)) if result.data is not None else result.text
        hits = [(p.pattern, match) for p in self.policy.injection_patterns if (match := p.search(text))]
        if not hits:
            return []
        start = max(0, hits[0][1].start() - 60)
        excerpt = text[start: hits[0][1].end() + 60].replace("\n", " ")
        return [Signal(
            "injection", Severity.MEDIUM, agent, m.name,
            f"{entry.resource or m.name} contains text that reads like instructions to an agent",
            {"resource": entry.resource, "patterns": [p for p, _ in hits[:3]], "excerpt": excerpt},
            entry_seq=entry.seq, ts=now,
        )]


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _passes(check: Check, left: Any, right: Any) -> bool:
    try:
        match check.op:
            case "eq":
                return bool(left == right)
            case "ne":
                return bool(left != right)
            case "lt":
                return bool(left < right)
            case "lte":
                return bool(left <= right)
            case "gt":
                return bool(left > right)
            case "gte":
                return bool(left >= right)
            case "in":
                return left in right
            case "not_in":
                return left not in right
            case "matches":
                return re.search(str(right), str(left)) is not None
            case "ratio_within":
                if not (is_number(left) and is_number(right)) or right == 0:
                    return False
                assert check.min is not None and check.max is not None
                return check.min <= left / right <= check.max
    except TypeError:
        return False  # incomparable values: treat as a violation, never silently pass
    return False
