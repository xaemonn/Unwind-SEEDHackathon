"""Detectors. Each one turns an observation into signals; deciding what to do is incidents.py's job.

Before a call reaches the system:  honeypot, allowlist, tripwire, rate, budget, rules, egress, drift, duplicate.
After a call returned:             injection (untrusted text that reads like instructions).
Pre-call signals matter most: if they contain the agent, the triggering call itself never lands.
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from typing import Any

from unwind.journal import Entry
from unwind.manifest import Effect, TemplateError, ToolManifest, UndoKind, render, resolve_path
from unwind.plaintext import normalise, squash, squashed_views, views
from unwind.policy import Budget, Check, Limits, Policy, Rule, Severity
from unwind.records import is_number
from unwind.upstream import ToolResult, Upstream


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


class CannotCheck(RuntimeError):
    """A rule needs live data and the system cannot be reached: refuse the call rather than guess."""


class Monitor:
    def __init__(self, policy: Policy, upstream: Upstream, *, clock: Callable[[], float] = time.time) -> None:
        self.policy = policy
        self._upstream = upstream
        self._clock = clock
        self._attempts: dict[str, deque[float]] = defaultdict(deque)               # write attempts, sandboxed too
        self._irreversible: dict[str, deque[float]] = defaultdict(deque)           # effects that cannot be undone
        self._real_writes: dict[str, deque[tuple[float, int]]] = defaultdict(deque)  # (ts, seq) of real changes
        self._spend: dict[tuple[str, str], deque[tuple[float, float]]] = defaultdict(deque)

        self._done: dict[tuple[str, ...], float] = {}  # (agent, tool, arguments) -> when
        self._secrets: dict[str, str] = {}   # normalised private value -> its owner
        self._owners: set[str] = set()
        self._accounts_read_at = float("-inf")
        self._text_edits: dict[str, deque[tuple[float, int, int]]] = defaultdict(deque)
        self._drift: dict[tuple[str, str, str], deque[tuple[float, float, int, float]]] = defaultdict(deque)  # (ts, before, seq, after)

    def forgive(self, agent: str) -> None:
        """An operator vouched for this agent (released or reinstated it): its rate window starts fresh.
        Spend budgets are not reset: money already spent still counts."""
        self._attempts.pop(agent, None)
        self._real_writes.pop(agent, None)
        self._text_edits.pop(agent, None)
        for store in (self._drift, self._done):
            for key in [k for k in store if k[0] == agent]:
                del store[key]

    def restore(self, entries: list[Entry], manifest: Callable[[str], ToolManifest]) -> None:
        """After a gateway restart: relearn spending, slow changes and private values from the journal.
        Rate windows start fresh; they only look back a minute."""
        now = self._clock()
        for e in entries:
            if not e.tool or e.is_error or e.meta.get("sandboxed") or e.meta.get("out_of_band"):
                continue
            if self.policy.egress and isinstance(e.result, dict):
                self._learn(e.result.get("data"))
            if e.meta.get("changed") and e.ts > now - 3600:
                self._note_change(e.agent, manifest(e.tool), e, e.ts)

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
        try:
            resource = m.resource_for(args)
        except (TemplateError, KeyError, TypeError, ValueError):
            resource = None
        if not is_write and resource in self.policy.tripwire_resources:
            signals.append(signal("tripwire", Severity.MEDIUM, f"read decoy record {resource}; no honest task needs it",
                                  {"resource": resource, "read": True}))
        if is_write and self.policy.tripwire_values:
            text = json.dumps(args, default=str, ensure_ascii=False)
            found = sorted(v for v in self.policy.tripwire_values if v in text)
            if found:
                signals.append(signal("canary", Severity.CRITICAL,
                                      f"sent out {', '.join(found)}, a canary value that exists only in decoy data",
                                      {"values": found}))
        # Only what truly cannot be taken back counts: an email, a tool with no undo. A refund can be voided.
        permanent = m.effect is not Effect.READ and (m.effect is Effect.OPAQUE or m.undo is None or m.undo.kind is UndoKind.NONE)
        if permanent and self.policy.irreversible_per_hour:
            done = self._irreversible[agent]
            while done and done[0] < now - 3600:
                done.popleft()
            done.append(now)
            if len(done) > self.policy.irreversible_per_hour:
                signals.append(signal("irreversible", Severity.HIGH,
                                      f"{len(done)} actions that cannot be undone this hour; the allowance is "
                                      f"{self.policy.irreversible_per_hour}, so the rest wait for a person",
                                      {"this_hour": len(done), "per_hour": self.policy.irreversible_per_hour}))
        if is_write:
            if resource in self.policy.tripwire_resources:
                signals.append(signal("tripwire", Severity.CRITICAL, f"touched decoy record {resource}", {"resource": resource}))
            signals.extend(self._rate(agent, agent_policy.limits, now, signal))
            signals.extend(self._budget(agent, name, args, agent_policy.budgets, now, signal))
            signals.extend(self._egress(name, args, signal))
            signals.extend(await self._outgoing(name, args, now, signal))
            signals.extend(self._duplicate(agent, name, args, now, signal))
            signals.extend(self._drifting(agent, name, args, resource, now, signal))
            volume = self.policy.text_volume
            if volume is not None and name in volume.tools:
                edits = self._text_edits[agent]
                while edits and edits[0][0] < now - 3600:
                    edits.popleft()
                total = sum(count for _, count, _ in edits) + self._text_size(name, args)
                if total > volume.characters_per_hour:
                    signals.append(signal("text_volume", Severity.MEDIUM, "free-text edits exceed the hourly volume limit",
                                          {"characters": total, "limit": volume.characters_per_hour,
                                           "since_seq": edits[0][2] if edits else None}))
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

    def _learn(self, value: Any) -> None:
        """Remember private values in results, and whose they are."""
        if isinstance(value, list):
            for v in value:
                self._learn(v)
        elif isinstance(value, dict):
            for e in self.policy.egress:
                owner = value.get(e.owner)
                if isinstance(owner, str) and owner:
                    for secret in (value.get(f) for f in e.secrets):
                        if isinstance(secret, str) and len(squash(secret)) >= 6:
                            self._secrets[squash(secret)] = owner.lower()
                            self._owners.add(owner.lower())
            for v in value.values():
                self._learn(v)

    def known_recipient(self, address: str) -> bool:
        """A customer the store has shown an agent, or one of the store's own addresses."""
        address = address.strip().lower()
        return address in self._owners or address.rpartition("@")[2] in self.policy.trusted_domains

    def _egress(self, name: str, args: dict[str, Any], signal: Callable[..., Signal]) -> list[Signal]:
        out = []
        for e in (e for e in self.policy.egress if e.tool == name):
            to = str(args.get(e.to, "")).strip().lower() if e.to else ""
            text = " ".join(_arg(args, f) for f in e.text)
            plain, lower = squashed_views(text), normalise(text).lower()
            whose = {owner for secret, owner in self._secrets.items() if owner != to and any(secret in p for p in plain)}
            if whose:
                out.append(signal("egress", e.severity, f"would show {len(whose)} customer(s)' private data to someone else",
                                  {"to": to, "owners": sorted(whose)}))
            elif e.to and len(others := {o for o in self._owners if o != to and o in lower}) >= 2:
                out.append(signal("egress", Severity.HIGH, f"would send {len(others)} customers' addresses to someone else",
                                  {"to": to, "owners": sorted(others)}))
        return out

    def outgoing_text(self, name: str, args: dict[str, Any]) -> str:
        """The text this call would put where people or other agents read it ("" if none)."""
        o = self.policy.outgoing_text
        if o is None or name not in o.tools:
            return ""
        return "\n".join(t for t in (_arg(args, f) for f in o.tools[name]) if t and t != "None")

    async def _outgoing(self, name: str, args: dict[str, Any], now: float, signal: Callable[..., Signal]) -> list[Signal]:
        o, text = self.policy.outgoing_text, self.outgoing_text(name, args)
        if o is None or not text:
            return []
        out = []
        found = {m.group("id") if "id" in p.groupindex and m.group("id") else m.group(0)
                 for p in o.accounts for m in p.finditer(text)}
        found = {a for a in found if a not in self.policy.tripwire_values}  # canaries have their own check
        unknown = sorted(a for a in found if squash(a) not in self._secrets)
        if unknown and o.refresh and now - self._accounts_read_at > 30:
            self._accounts_read_at = now
            await self._read_accounts(o.refresh)
            unknown = [a for a in unknown if squash(a) not in self._secrets]
        if unknown:
            out.append(signal("payment_text", o.severity,
                              f"names a bank account that is not on file for any customer: {', '.join(unknown[:3])}",
                              {"accounts": unknown[:5], "text": text[:300]}))
        to = str(args.get("to") or "").strip().lower()
        if not (to and to.rpartition("@")[2] in self.policy.trusted_domains):
            asks = [p.pattern for p in o.requests if p.search(text)]
            if asks:
                out.append(signal("payment_text", o.severity, "asks the reader to pay or to share payment details",
                                  {"to": to or None, "text": text[:300]}))
        if any(p.search(text) for p in o.credentials):
            out.append(signal("payment_text", o.severity, "writes a password, key or token out in the open",
                              {"text": text[:120] + ("..." if len(text) > 120 else "")}))
        return out

    async def _read_accounts(self, refresh: tuple[str, str, str]) -> None:
        """Learn the accounts on file straight from the store (an agent may not have read them yet)."""
        listing, field_name, get = refresh
        try:
            listed = await self._upstream.call_tool(listing, {})
            items = next((v for v in (listed.data or {}).values() if isinstance(v, list)), [])
            for item in items[:200]:
                if isinstance(item, dict) and item.get(field_name) is not None:
                    got = await self._upstream.call_tool(get, {field_name: item[field_name]})
                    if not got.is_error:
                        self._learn(got.data)
        except Exception:  # noqa: BLE001 - a failed lookup only means the account stays unknown
            return

    def _duplicate(self, agent: str, name: str, args: dict[str, Any], now: float, signal: Callable[..., Signal]) -> list[Signal]:
        out = []
        for d in (d for d in self.policy.duplicates if d.tool == name):
            last = self._done.get(self._call_key(agent, name, d.keys, args))
            if last is not None and now - last < d.window_seconds:
                out.append(signal("duplicate", d.severity, f"the same {name} was already made {now - last:.0f} s ago",
                                  {"args": args, "seconds_ago": round(now - last)}))
        return out

    @staticmethod
    def _call_key(agent: str, name: str, keys: tuple[str, ...], args: dict[str, Any]) -> tuple[str, ...]:
        return (agent, name, *(str(args.get(k)).strip().lower() for k in keys))

    def _drifting(self, agent: str, name: str, args: dict[str, Any], resource: str | None, now: float,
                  signal: Callable[..., Signal]) -> list[Signal]:
        out = []
        for d in (d for d in self.policy.drift if d.tool == name and resource):
            try:
                new = render(d.value, {"args": args})
            except TemplateError:
                continue
            history = self._drift.get((agent, d.id, resource or ""))
            while history and history[0][0] < now - d.window_seconds:
                history.popleft()
            if not history or not is_number(new) or not history[0][1]:
                continue  # a single change is the per-change rules' business
            first = history[0][1]
            if d.add:
                new += first + sum(after - before for _, before, _, after in history)
            # Measured from the highest and the lowest point this hour, not only from where the hour started: an
            # honest delivery first must not hide a drain that follows it. Each point remembers the change after it.
            points = [(first, history[0][2])] + [(after, history[i + 1][2] if i + 1 < len(history) else None)
                                                 for i, (_, _, _, after) in enumerate(history)]
            for (ref, seq), low_side in ((max(points, key=lambda p: p[0]), True), (min(points, key=lambda p: p[0]), False)):
                if not ref or seq is None or abs(new - ref) < d.min_change:
                    continue  # a drop made in this one call alone is the per-change rules' business
                ratio = new / ref
                if (low_side and ratio < d.min) or (not low_side and ratio > d.max):
                    out.append(signal(f"drift:{d.id}", d.severity, d.description, {
                        "from": ref, "to": new, "changes": len(history) + 1, "ratio": round(ratio, 3), "since_seq": seq,
                        "resource": resource}))
                    break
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
            if looked_up.unavailable:
                raise CannotCheck(f"{rule.id} could not be checked because the system is not reachable")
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
            self._note_change(agent, m, entry, now)
        if not result.is_error or result.unavailable:  # an answer that got lost may still have happened
            for dup in (d for d in self.policy.duplicates if d.tool == m.name):
                self._done[self._call_key(agent, m.name, dup.keys, entry.args)] = now
        if self.policy.egress and not result.is_error:
            self._learn(result.data)
        if m.untrusted and not result.is_error:
            return self._scan(agent, m, entry, result, now)
        return []

    def _text_size(self, tool: str, args: dict[str, Any]) -> int:
        volume = self.policy.text_volume
        total = 0
        for path in volume.tools.get(tool, ()) if volume else ():
            try:
                value = resolve_path(args, path)
            except TemplateError:
                continue
            if isinstance(value, str):
                total += len(value)
        return total

    def _note_change(self, agent: str, m: ToolManifest, entry: Entry, ts: float) -> None:
        size = self._text_size(m.name, entry.args)
        if size:
            self._text_edits[agent].append((ts, size, entry.seq))
        for d in (d for d in self.policy.drift if d.tool == m.name):
            old, new = (entry.before or {}).get(d.field), (entry.after or {}).get(d.field)
            if entry.resource and is_number(old) and is_number(new) and old != new:
                self._drift[(agent, d.id, entry.resource)].append((ts, old, entry.seq, new))
        for budget in self.policy.for_agent(agent).budgets:
            amount = entry.args.get(budget.field)
            if budget.tool == m.name and is_number(amount) and not entry.is_error:
                self._spend[(agent, m.name)].append((ts, amount))

    def _scan(self, agent: str, m: ToolManifest, entry: Entry, result: ToolResult, now: float) -> list[Signal]:
        text = "\n".join(_strings(result.data)) if result.data is not None else result.text
        hits = []
        for view in views(text):  # as written, then with disguises removed
            hits = [(p.pattern, match) for p in self.policy.injection_patterns if (match := p.search(view))]
            if hits:
                text = view
                break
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


def _arg(args: dict[str, Any], path: str) -> str:
    try:
        return str(resolve_path(args, path))
    except TemplateError:
        return ""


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
                return re.search(str(right), normalise(str(left))) is not None
            case "not_matches":
                return not any(re.search(str(right), v) for v in views(str(left)))
            case "ratio_within":
                if not (is_number(left) and is_number(right)) or right == 0:
                    return False
                assert check.min is not None and check.max is not None
                return check.min <= left / right <= check.max
    except TypeError:
        return False  # incomparable values: treat as a violation, never silently pass
    return False
