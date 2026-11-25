"""Selective rollback: reverse one agent's actions from a point in time, and nothing else.

Three operations, all driven by the journal:
  rollback()         walk the agent's state-changing entries newest-first and undo each one
                     according to its manifest (restore fields / inverse op / compensate);
  verify_recovery()  compare the live system with a *counterfactual*: the journal replayed
                     without that agent's actions. Bad changes must be gone, healthy ones intact;
  exposure()         list healthy agents that read a record version the bad agent produced.
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from blast_radius import GATEWAY_AGENT
from blast_radius.core import GatewayCore
from blast_radius.journal import KIND_CONTROL, KIND_INTENT, KIND_TOOL_CALL, KIND_UNDO, Entry
from blast_radius.manifest import Effect, TemplateError, ToolManifest, UndoKind
from blast_radius.records import changed_fields, is_number, same_record


class StepAction(StrEnum):
    RESTORE = "restore"                    # put back the fields this agent changed
    DELETE_CREATED = "delete_created"      # remove a record this agent created
    INVERSE = "inverse"                    # apply the opposite operation
    COMPENSATE = "compensate"              # call a compensating tool (void a refund)
    ALREADY_UNDONE = "already_undone"
    ALREADY_REVERTED = "already_reverted"
    CONFLICT = "conflict"                  # someone else changed it since: a person decides
    IRREVERSIBLE = "irreversible"          # cannot be undone: disclosed
    MANUAL = "manual"                      # the gateway lacks what it needs to undo safely


EXECUTABLE = {StepAction.RESTORE, StepAction.DELETE_CREATED, StepAction.INVERSE, StepAction.COMPENSATE}
ESCALATED = {StepAction.CONFLICT, StepAction.IRREVERSIBLE, StepAction.MANUAL}


@dataclass
class FieldConflict:
    field: str
    before: Any          # value before the bad change
    bad_value: Any       # value the bad agent wrote
    current: Any         # value now (written by someone else later)
    later_writers: list[dict[str, Any]]


@dataclass
class UndoStep:
    target_seq: int
    tool: str
    resource: str | None
    action: StepAction
    detail: str
    call: dict[str, Any] | None = None
    conflicts: list[FieldConflict] = field(default_factory=list)
    undo_seq: int | None = None
    decision_seq: int | None = None
    error: str | None = None

    @property
    def needs_person(self) -> bool:
        return self.action in ESCALATED or bool(self.conflicts) or self.error is not None


@dataclass
class RollbackReport:
    agent: str
    from_seq: int
    dry_run: bool
    steps: list[UndoStep] = field(default_factory=list)
    started_seq: int | None = None
    finished_seq: int | None = None

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for step in self.steps:
            out[step.action.value] = out.get(step.action.value, 0) + 1
        return out

    @property
    def ok(self) -> bool:
        return all(step.error is None for step in self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "counts": self.counts(), "ok": self.ok,
                "needs_person": [s.target_seq for s in self.steps if s.needs_person]}


@dataclass
class Exposure:
    reader: str
    read_seq: int
    tool: str
    resource: str
    tainted_seq: int
    via_collection: bool
    later_writes: list[int] = field(default_factory=list)


@dataclass
class Check:
    subject: str
    field: str | None
    expected: Any
    actual: Any
    status: str          # pass | fail | disclosed | unverified
    reason: str
    entry_seq: int | None = None


@dataclass
class RecoveryReport:
    agent: str
    from_seq: int
    checks: list[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(check.status != "fail" for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "ok": self.ok}


class RollbackEngine:
    def __init__(self, core: GatewayCore) -> None:
        self.core = core
        self.journal = core.journal
        self.manifests = core.manifests

    # ------------------------------------------------------------------ queries
    def suggest_onset(self, agent: str) -> int | None:
        """The first time the agent read untrusted content: the earliest point it could have been steered."""
        for entry in self.journal.entries(agent=agent, kinds=[KIND_TOOL_CALL]):
            if entry.meta.get("untrusted") and not entry.is_error:
                return entry.seq
        return None

    def targets(self, agent: str, from_seq: int) -> list[Entry]:
        """The agent's calls since ``from_seq`` that actually changed something."""
        return [
            e for e in self.journal.entries(agent=agent, kinds=[KIND_TOOL_CALL], since_seq=from_seq)
            if e.effect != Effect.READ and e.meta.get("changed")
        ]

    def exposure(self, agent: str, from_seq: int) -> list[Exposure]:
        tainted = {(e.resource, e.seq) for e in self.targets(agent, from_seq) if e.resource}
        if not tainted:
            return []
        found: list[Exposure] = []
        for read in self.journal.entries(kinds=[KIND_TOOL_CALL], since_seq=from_seq):
            if read.agent in (agent, GATEWAY_AGENT) or read.effect != Effect.READ:
                continue
            for resource, version in read.reads:
                if (resource, version) in tainted:
                    found.append(Exposure(read.agent, read.seq, read.tool or "", resource, version,
                                          via_collection=bool(read.resource and read.resource.endswith("*"))))
        for exp in found:
            exp.later_writes = [
                w.seq for w in self.journal.entries(agent=exp.reader, kinds=[KIND_TOOL_CALL], since_seq=exp.read_seq + 1)
                if w.effect != Effect.READ and w.meta.get("changed")
            ]
        return found

    # ------------------------------------------------------------------ rollback
    async def rollback(self, agent: str, from_seq: int, *, dry_run: bool = False) -> RollbackReport:
        report = RollbackReport(agent=agent, from_seq=from_seq, dry_run=dry_run)
        if not dry_run:
            report.started_seq = self.journal.append(
                agent=GATEWAY_AGENT, kind=KIND_CONTROL,
                meta={"action": "rollback_started", "target_agent": agent, "from_seq": from_seq},
            ).seq

        for intent in self._incomplete_intents(agent, from_seq):
            report.steps.append(UndoStep(
                intent.seq, intent.tool or "", intent.resource, StepAction.MANUAL,
                "the call was forwarded but its outcome was never recorded (gateway stopped mid-call?); check by hand",
            ))

        undone = self._undone_map()
        simulated: dict[str, dict[str, Any] | None] = {}  # dry run: records as they would be after earlier steps
        for entry in reversed(self.targets(agent, from_seq)):
            step = await self._undo_one(entry, undone, dry_run, simulated)
            if not dry_run and step.needs_person:
                step.decision_seq = self.journal.append(
                    agent=GATEWAY_AGENT, kind=KIND_CONTROL, tool=entry.tool, resource=entry.resource,
                    meta={"action": "escalated", "decision": step.action.value, "target": entry.seq,
                          "detail": step.detail, "error": step.error,
                          "conflicts": [asdict(c) for c in step.conflicts]},
                ).seq
            report.steps.append(step)

        if not dry_run:
            report.finished_seq = self.journal.append(
                agent=GATEWAY_AGENT, kind=KIND_CONTROL,
                meta={"action": "rollback_finished", "target_agent": agent, "from_seq": from_seq,
                      "counts": report.counts(), "started": report.started_seq},
            ).seq
        return report

    async def _undo_one(
        self, e: Entry, undone: dict[int, int], dry_run: bool, simulated: dict[str, dict[str, Any] | None]
    ) -> UndoStep:
        m = self.manifests.get(e.tool or "")
        base = {"target_seq": e.seq, "tool": e.tool or "", "resource": e.resource}
        if e.seq in undone:
            return UndoStep(**base, action=StepAction.ALREADY_UNDONE,
                            detail=f"already reversed by #{undone[e.seq]}", undo_seq=undone[e.seq])
        if m.effect is Effect.OPAQUE or m.undo is None:
            return UndoStep(**base, action=StepAction.MANUAL, detail="no manifest for this tool, so the gateway cannot reverse it")
        if m.undo.kind is UndoKind.NONE:
            return UndoStep(**base, action=StepAction.IRREVERSIBLE, detail=m.undo.reason or "cannot be undone")

        ctx = self._ctx(e)
        if m.undo.kind in (UndoKind.INVERSE, UndoKind.COMPENSATE):
            assert m.undo.call is not None
            try:
                tool, args = m.undo.call.render(ctx)
            except TemplateError as exc:
                return UndoStep(**base, action=StepAction.MANUAL, detail=f"cannot build the undo call: {exc}")
            is_inverse = m.undo.kind is UndoKind.INVERSE
            step = UndoStep(**base, action=StepAction.INVERSE if is_inverse else StepAction.COMPENSATE,
                            detail=f"{'apply the opposite' if is_inverse else 'compensate'}: {tool}({args})",
                            call={"tool": tool, "args": args})
            if dry_run:
                if is_inverse and e.resource:
                    await self._simulate_inverse(e, m, simulated)
            else:
                await self._execute(step, e, locked=False)
            return step

        # RESTORE: decide against the record as it is *now*, under its lock, so nobody slips in between.
        assert e.resource is not None
        if dry_run:
            current = await self._current(e, m, simulated)
            if isinstance(current, UndoStep):
                return current
            step = self._decide_restore(e, m, current)
            if step.action in (StepAction.RESTORE, StepAction.DELETE_CREATED):
                simulated[e.resource] = self._apply_restore(e, step, current)
            return step
        async with self.core.lock_for(e.resource):
            snap = await self.core.snapshot(m, e.args)
            if not snap.ok:
                return UndoStep(**base, action=StepAction.MANUAL, detail=f"cannot read the record now: {snap.error}")
            step = self._decide_restore(e, m, snap.record)
            if step.action in (StepAction.RESTORE, StepAction.DELETE_CREATED):
                await self._execute(step, e, locked=True)
            return step

    def _decide_restore(self, e: Entry, m: ToolManifest, current: dict[str, Any] | None) -> UndoStep:
        base = {"target_seq": e.seq, "tool": e.tool or "", "resource": e.resource}
        ignore = m.ignore_fields
        before, after = e.before, e.after
        assert m.undo is not None and m.undo.call is not None

        if after is None and e.meta.get("after_snapshot_error"):
            return UndoStep(**base, action=StepAction.MANUAL, detail="no after-image was captured, so the change cannot be checked safely")

        if before is None:  # this agent created the record
            if current is None:
                return UndoStep(**base, action=StepAction.ALREADY_REVERTED, detail="the record it created is already gone")
            if not same_record(current, after, ignore):
                return UndoStep(**base, action=StepAction.CONFLICT,
                                detail="others changed the record this agent created; kept as is",
                                conflicts=self._conflicts_for(e, changed_fields(after, current, ignore), current))
            if m.undo.on_created is None:
                return UndoStep(**base, action=StepAction.MANUAL, detail="the record was created and the manifest has no way to delete it")
            tool, args = m.undo.on_created.render(self._ctx(e))
            return UndoStep(**base, action=StepAction.DELETE_CREATED, detail="delete the record this agent created",
                            call={"tool": tool, "args": args})

        conflicts: list[FieldConflict] = []
        if after is None:  # this agent deleted the record
            if current is not None:
                return UndoStep(**base, action=StepAction.CONFLICT, detail="the record this agent deleted has been re-created since")
            revert = {k: v for k, v in before.items() if k not in ignore}
        else:
            if current is None:
                return UndoStep(**base, action=StepAction.CONFLICT, detail="someone else deleted the record since")
            revert = {}
            for f in changed_fields(before, after, ignore):
                if current.get(f) == after.get(f):
                    revert[f] = before.get(f)        # still the bad value: put it back
                elif current.get(f) != before.get(f):  # changed again by someone else: a person decides
                    conflicts.extend(self._conflicts_for(e, [f], current))
            if not revert and not conflicts:
                return UndoStep(**base, action=StepAction.ALREADY_REVERTED, detail="the fields already hold their earlier values")
            if not revert:
                return UndoStep(**base, action=StepAction.CONFLICT, conflicts=conflicts,
                                detail="every field it changed was changed again by someone else; current values kept")

        try:
            tool, args = m.undo.call.render({**self._ctx(e), "revert": revert})
        except TemplateError as exc:
            return UndoStep(**base, action=StepAction.MANUAL, detail=f"cannot build the undo call: {exc}", conflicts=conflicts)
        detail = "put back " + ", ".join(f"{k}={v!r}" for k, v in sorted(revert.items()))
        if conflicts:
            detail += f"; kept {len(conflicts)} field(s) changed later by others"
        return UndoStep(**base, action=StepAction.RESTORE, detail=detail, call={"tool": tool, "args": args}, conflicts=conflicts)

    def _conflicts_for(self, e: Entry, fields: list[str], current: dict[str, Any]) -> list[FieldConflict]:
        later = [
            w for w in self.journal.entries(resource=e.resource, kinds=[KIND_TOOL_CALL], since_seq=e.seq + 1)
            if w.agent != e.agent and w.meta.get("changed")
        ]
        out = []
        for f in fields:
            writers = [{"seq": w.seq, "agent": w.agent} for w in later
                       if f in changed_fields(w.before, w.after, self.manifests.get(w.tool or "").ignore_fields)]
            out.append(FieldConflict(f, (e.before or {}).get(f), (e.after or {}).get(f), current.get(f), writers))
        return out

    async def _execute(self, step: UndoStep, e: Entry, *, locked: bool) -> None:
        assert step.call is not None
        tool, args = step.call["tool"], step.call["args"]
        meta = {"undoes": e.seq, "target_agent": e.agent}
        if locked:
            undo_resource = self.manifests.get(tool).resource_for(args)
            if undo_resource != e.resource:
                step.error = f"undo tool {tool} touches {undo_resource}, not {e.resource}; check the manifest"
                return
            outcome = await self.core.call_tool_locked(GATEWAY_AGENT, tool, args, resource=e.resource, kind=KIND_UNDO, meta=meta)
        else:
            outcome = await self.core.call_tool(GATEWAY_AGENT, tool, args, kind=KIND_UNDO, meta=meta)
        step.undo_seq = outcome.entry.seq
        if outcome.result.is_error:
            step.error = outcome.result.text

    # ------------------------------------------------------------------ recovery check
    async def verify_recovery(self, agent: str, from_seq: int) -> RecoveryReport:
        report = RecoveryReport(agent=agent, from_seq=from_seq)
        calls = self.journal.entries(kinds=[KIND_TOOL_CALL])

        # Records: live state must equal the journal replayed without the agent's actions.
        by_resource: dict[str, list[Entry]] = {}
        for e in calls:
            if e.effect == Effect.WRITE and e.meta.get("changed") and e.resource:
                by_resource.setdefault(e.resource, []).append(e)
        for resource, entries in by_resource.items():
            expected, owners = self._counterfactual(entries, agent, from_seq)
            snap = await self.core.snapshot(self.manifests.get(entries[0].tool or ""), entries[0].args)
            if not snap.ok:
                report.checks.append(Check(resource, None, expected, None, "fail", f"cannot read live state: {snap.error}"))
                continue
            actual = snap.record
            if expected is None or actual is None:
                ok = expected is None and actual is None
                report.checks.append(Check(resource, None, expected, actual, "pass" if ok else "fail",
                                           "should not exist" if expected is None else "should exist"))
                continue
            for f, (reason, seq) in sorted(owners.items()):
                ok = actual.get(f) == expected.get(f)
                report.checks.append(Check(resource, f, expected.get(f), actual.get(f), "pass" if ok else "fail", reason, seq))

        # External effects: ask the live system (probe), don't trust our own journal.
        for e in calls:
            if e.effect != Effect.EXTERNAL or not e.meta.get("changed") or e.agent == GATEWAY_AGENT:
                continue
            m = self.manifests.get(e.tool or "")
            bad = e.agent == agent and e.seq >= from_seq
            subject = f"{e.tool} #{e.seq}" + (f" ({e.resource})" if e.resource else "")
            if m.undo is None or m.undo.kind is UndoKind.NONE:
                if bad:
                    report.checks.append(Check(subject, None, None, None, "disclosed",
                                               (m.undo.reason if m.undo else None) or "cannot be undone", e.seq))
                continue
            if m.undo.probe is None:
                if bad:
                    report.checks.append(Check(subject, None, None, None, "unverified", "no probe defined to confirm the undo", e.seq))
                continue
            probe = m.undo.probe
            try:
                tool, args = probe.call.render(self._ctx(e))
            except TemplateError as exc:
                report.checks.append(Check(subject, probe.field, None, None, "fail", f"cannot build probe: {exc}", e.seq))
                continue
            outcome = await self.core.call_tool(GATEWAY_AGENT, tool, args, meta={"purpose": "verify_recovery"})
            data = outcome.result.data if not outcome.result.is_error else None
            actual = data.get(probe.field) if isinstance(data, dict) else None
            if bad:
                ok, expected, reason = actual == probe.undone, probe.undone, f"{e.agent}'s action must be reversed"
            else:
                ok, expected, reason = actual != probe.undone, f"not {probe.undone!r}", f"{e.agent}'s action must survive"
            report.checks.append(Check(subject, probe.field, expected, actual, "pass" if ok else "fail", reason, e.seq))
        return report

    def _counterfactual(
        self, entries: list[Entry], agent: str, from_seq: int
    ) -> tuple[dict[str, Any] | None, dict[str, tuple[str, int]]]:
        """Replay one record's history without the bad agent's entries.

        Returns the expected record and, per field touched by anyone, who determines its value.
        """
        expected = copy.deepcopy(entries[0].before)
        owners: dict[str, tuple[str, int]] = {}
        for e in entries:
            m = self.manifests.get(e.tool or "")
            fields = changed_fields(e.before, e.after, m.ignore_fields)
            if e.agent == agent and e.seq >= from_seq:
                for f in fields:
                    owners.setdefault(f, (f"value from before {e.agent}'s change", e.seq))
                continue
            if e.after is None:
                expected = None
                for f in fields:
                    owners[f] = (f"deleted by {e.agent}", e.seq)
                continue
            if expected is None:
                expected = {}
            inverse = m.undo is not None and m.undo.kind is UndoKind.INVERSE
            for f in fields:
                old, new = (e.before or {}).get(f), e.after.get(f)
                if inverse and is_number(old) and is_number(new) and is_number(expected.get(f)):
                    expected[f] = expected[f] + (new - old)  # counters: replay the delta, not the absolute value
                else:
                    expected[f] = new
                owners[f] = (f"{e.agent}'s change", e.seq)
        return expected, owners

    # ------------------------------------------------------------------ helpers
    def _incomplete_intents(self, agent: str, from_seq: int) -> list[Entry]:
        completed = {e.meta.get("intent") for e in self.journal.entries(agent=agent, kinds=[KIND_TOOL_CALL], since_seq=from_seq)}
        return [i for i in self.journal.entries(agent=agent, kinds=[KIND_INTENT], since_seq=from_seq) if i.seq not in completed]

    def _undone_map(self) -> dict[int, int]:
        # Any successful undo counts, even a no-op: re-applying an inverse twice would double-correct.
        return {
            e.meta["undoes"]: e.seq
            for e in self.journal.entries(kinds=[KIND_UNDO])
            if "undoes" in e.meta and not e.is_error
        }

    @staticmethod
    def _ctx(e: Entry) -> dict[str, Any]:
        result = e.result.get("data") if isinstance(e.result, dict) else None
        return {"args": e.args, "before": e.before, "after": e.after, "result": result}

    async def _current(
        self, e: Entry, m: ToolManifest, simulated: dict[str, dict[str, Any] | None]
    ) -> dict[str, Any] | None | UndoStep:
        assert e.resource is not None
        if e.resource in simulated:
            return simulated[e.resource]
        snap = await self.core.snapshot(m, e.args)
        if not snap.ok:
            return UndoStep(e.seq, e.tool or "", e.resource, StepAction.MANUAL, f"cannot read the record now: {snap.error}")
        return snap.record

    async def _simulate_inverse(self, e: Entry, m: ToolManifest, simulated: dict[str, dict[str, Any] | None]) -> None:
        current = await self._current(e, m, simulated)
        if isinstance(current, UndoStep) or current is None:
            return
        new = dict(current)
        for f in changed_fields(e.before, e.after, m.ignore_fields):
            old_v, new_v = (e.before or {}).get(f), (e.after or {}).get(f)
            if is_number(old_v) and is_number(new_v) and is_number(new.get(f)):
                new[f] = new[f] - (new_v - old_v)
        simulated[e.resource or ""] = new

    @staticmethod
    def _apply_restore(e: Entry, step: UndoStep, current: dict[str, Any] | None) -> dict[str, Any] | None:
        if step.action is StepAction.DELETE_CREATED:
            return None
        restored = dict(current or {})
        conflicted = {c.field for c in step.conflicts}
        for f in changed_fields(e.before, e.after):
            if f not in conflicted and e.before is not None and f in e.before:
                restored[f] = e.before[f]
        return restored
