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
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from unwind import GATEWAY_AGENT
from unwind.core import GatewayCore
from unwind.journal import KIND_CONTROL, KIND_INTENT, KIND_TOOL_CALL, KIND_UNDO, Entry
from unwind.manifest import CallTemplate, Effect, ResourceRecipe, TemplateError, ToolManifest, UndoKind, render
from unwind.records import changed_fields, is_number, same_record
from unwind.sandbox import EmulationError, asserted_fields, emulate
from verify.invariants import evaluate, load_rules

DEFAULT_RULES = Path(__file__).resolve().parents[1] / "config" / "invariants.toml"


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
    calls: list[dict[str, Any]] = field(default_factory=list)
    conflicts: list[FieldConflict] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)  # fields that cannot be put back automatically
    undo_seqs: list[int] = field(default_factory=list)
    decision_seq: int | None = None
    error: str | None = None
    values: dict[str, Any] = field(default_factory=dict)  # the fields it puts back

    @property
    def needs_person(self) -> bool:
        return self.action in ESCALATED or bool(self.conflicts) or bool(self.unresolved) or self.error is not None


@dataclass
class RollbackReport:
    agent: str
    from_seq: int
    dry_run: bool
    steps: list[UndoStep] = field(default_factory=list)
    started_seq: int | None = None
    finished_seq: int | None = None
    certificate: dict[str, Any] | None = None  # which records the repair changed, and proof the rest were left alone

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
    def __init__(self, core: GatewayCore, rules_path: Path | str | None = None) -> None:
        self.core = core
        self.rules_path = Path(rules_path or os.environ.get("BR_INVARIANTS") or DEFAULT_RULES)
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
    async def rollback(self, agent: str, from_seq: int, *, dry_run: bool = False, only: set[int] | None = None) -> RollbackReport:
        """``only`` restricts the rollback to those entries (repair undoes just the derived writes)."""
        report = RollbackReport(agent=agent, from_seq=from_seq, dry_run=dry_run)
        if not dry_run:
            report.started_seq = self.journal.append(
                agent=GATEWAY_AGENT, kind=KIND_CONTROL,
                meta={"action": "rollback_started", "target_agent": agent, "from_seq": from_seq,
                      **({"only": sorted(only)} if only is not None else {})},
            ).seq

        for intent in self._incomplete_intents(agent, from_seq):
            report.steps.append(UndoStep(
                intent.seq, intent.tool or "", intent.resource, StepAction.MANUAL,
                "the call was forwarded but its outcome was never recorded (gateway stopped mid-call?); check by hand",
            ))

        before = None if dry_run else await self._record_hashes()
        rules_before = None if dry_run else await self.check_invariants()
        undone = self._undone_map()
        bad = self._condemned((agent, from_seq, only))
        simulated: dict[str, dict[str, Any] | None] = {}  # dry run: records as they would be after earlier steps
        for entry in reversed([e for e in self.targets(agent, from_seq) if only is None or e.seq in only]):
            step = await self._undo_one(entry, undone, dry_run, simulated, bad)
            if not dry_run and step.needs_person:
                step.decision_seq = self.journal.append(
                    agent=GATEWAY_AGENT, kind=KIND_CONTROL, tool=entry.tool, resource=entry.resource,
                    meta={"action": "escalated", "decision": step.action.value, "target": entry.seq,
                          "detail": step.detail, "error": step.error,
                          "conflicts": [asdict(c) for c in step.conflicts]},
                ).seq
            report.steps.append(step)
        for step in await self._converge(agent, from_seq, only, bad, dry_run, simulated):
            report.steps.append(step)

        if not dry_run:
            report.certificate = self._certify(report, before, await self._record_hashes())
            if report.certificate is not None:
                report.certificate["business_rules"] = self._rules_delta(rules_before, await self.check_invariants())
            report.finished_seq = self.journal.append(
                agent=GATEWAY_AGENT, kind=KIND_CONTROL,
                meta={"action": "rollback_finished", "target_agent": agent, "from_seq": from_seq,
                      "counts": report.counts(), "started": report.started_seq, "certificate": report.certificate},
            ).seq
        return report

    # ------------------------------------------------------------------ repair certificate
    async def _record_hashes(self) -> dict[str, dict[str, Any]] | None:
        try:
            result = await self.core.upstream.call_tool("record_hashes", {})
        except Exception:  # an older store without the tool: the rollback goes ahead without a certificate
            return None
        return None if result.is_error or not isinstance(result.data, dict) else result.data.get("records")

    async def check_invariants(self) -> dict[str, Any] | None:
        """Business rules (config/invariants.toml) over the store's current rows. None when they cannot be checked
        (no rules file, or a store without the business_rows tool); the repair goes ahead either way."""
        if not self.rules_path.is_file():
            return None
        try:
            rules = load_rules(self.rules_path)
            result = await self.core.upstream.call_tool("business_rows", {})
        except Exception:
            return None
        if result.is_error or not isinstance(result.data, dict) or not isinstance(result.data.get("tables"), dict):
            return None
        return evaluate(rules, result.data["tables"])

    @staticmethod
    def _rules_delta(before: dict[str, Any] | None, after: dict[str, Any] | None) -> dict[str, Any] | None:
        """Which rules the repair fixed, which it left broken, and which broke while it ran."""
        if after is None:
            return None
        was = set(before["broken"]) if before else set()
        now = set(after["broken"])
        return {"ok": after["ok"], "checked": after["checked"], "fixed_by_repair": sorted(was - now),
                "still_broken": sorted(was & now), "newly_broken": sorted(now - was),
                "results": after["results"]}

    def _certify(self, report: RollbackReport, before: dict[str, dict[str, Any]] | None,
                 after: dict[str, dict[str, Any]] | None) -> dict[str, Any] | None:
        """Every record is hashed before and after the repair. A record that changed must be one the repair meant to
        put back, or one another agent changed meanwhile through the gateway (it is in the signed log). Anything
        else is an unexplained change, and the certificate says so."""
        if before is None or after is None:
            return None
        planned = {s.resource for s in report.steps if s.resource}
        meanwhile = {e.resource for e in self.journal.entries(kinds=[KIND_TOOL_CALL, KIND_UNDO], since_seq=(report.started_seq or 0) + 1)
                     if e.resource and e.agent != GATEWAY_AGENT}
        repaired, others, unexplained = [], [], []
        for key in sorted(before.keys() | after.keys()):
            b, a = before.get(key), after.get(key)
            if (b or {}).get("sha256") == (a or {}).get("sha256"):
                continue
            names = {key, (a or b or {}).get("part_of")}
            (repaired if names & planned else others if names & meanwhile else unexplained).append(key)
        untouched = sorted(k for k in before.keys() & after.keys() if before[k]["sha256"] == after[k]["sha256"])
        digest = hashlib.sha256(json.dumps([[k, before[k]["sha256"]] for k in untouched]).encode()).hexdigest()
        return {"records_checked": len(before.keys() | after.keys()), "changed_by_this_repair": repaired,
                "changed_by_other_agents_meanwhile": others, "unexplained_changes": unexplained,
                "left_alone": len(untouched), "left_alone_sha256": digest,
                "ok": not unexplained,
                "says": (f"{len(repaired)} record(s) put back; the other {len(untouched)} record(s) hash the same before "
                         f"and after" + (f"; {len(others)} changed by other agents meanwhile (in the signed log)" if others else "")
                         + (f"; {len(unexplained)} UNEXPLAINED change(s)" if unexplained else ""))}

    async def _undo_one(
        self, e: Entry, undone: dict[int, int], dry_run: bool, simulated: dict[str, dict[str, Any] | None], bad: set[int],
    ) -> UndoStep:
        m = self.manifests.get(e.tool or "")
        base = {"target_seq": e.seq, "tool": e.tool or "", "resource": e.resource}
        if e.seq in undone:
            return UndoStep(**base, action=StepAction.ALREADY_UNDONE,
                            detail=f"already reversed by #{undone[e.seq]}", undo_seqs=[undone[e.seq]])
        if e.meta.get("out_of_band"):
            if dry_run:
                return await self._out_of_band_step(e, execute=False)
            return await self.undo_out_of_band(e, lock_held=False)
        if m.effect is Effect.OPAQUE or m.undo is None:
            return UndoStep(**base, action=StepAction.MANUAL, detail="no manifest for this tool, so the gateway cannot reverse it")
        if m.undo.kind is UndoKind.NONE:
            return UndoStep(**base, action=StepAction.IRREVERSIBLE, detail=m.undo.reason or "cannot be undone")

        if m.undo.kind is UndoKind.INVERSE and any(
                u.meta.get("undoes") == e.seq and u.is_error and u.meta.get("after_snapshot_error")
                for u in self.journal.entries(kinds=[KIND_UNDO])):
            return UndoStep(**base, action=StepAction.MANUAL, detail="an earlier undo got no answer: trying again could undo it twice")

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
                            calls=[{"tool": tool, "args": args}])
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
            step = self._decide_restore(e, m, current, bad)
            if step.action in (StepAction.RESTORE, StepAction.DELETE_CREATED):
                simulated[e.resource] = self._apply_restore(e, step, current)
            return step
        async with self.core.lock_for(e.resource):
            snap = await self.core.snapshot(m, e.args)
            if not snap.ok:
                return UndoStep(**base, action=StepAction.MANUAL, detail=f"cannot read the record now: {snap.error}")
            step = self._decide_restore(e, m, snap.record, bad)
            if step.action in (StepAction.RESTORE, StepAction.DELETE_CREATED):
                await self._execute(step, e, locked=True)
            return step

    def _decide_restore(self, e: Entry, m: ToolManifest, current: dict[str, Any] | None, bad: set[int]) -> UndoStep:
        base = {"target_seq": e.seq, "tool": e.tool or "", "resource": e.resource}
        ignore = m.ignore_fields
        before, after = e.before, e.after
        assert m.undo is not None and m.undo.call is not None

        if after is None and e.meta.get("after_snapshot_error"):
            # The answer was lost. If the record is untouched it never landed; if it looks as asked, it did.
            if before is not None and same_record(current, before, ignore):
                return UndoStep(**base, action=StepAction.ALREADY_REVERTED, detail="the call never landed")
            try:
                expected = emulate(m, before, {"args": e.args})
            except (AssertionError, EmulationError, TemplateError):
                expected = None
            if expected is not None and same_record(current, expected, ignore):
                after = expected
        if after is None and e.meta.get("after_snapshot_error"):
            return UndoStep(**base, action=StepAction.MANUAL, detail="no after-image was captured, so the change cannot be checked safely")

        if before is None:  # this agent created the record
            if current is None:
                return UndoStep(**base, action=StepAction.ALREADY_REVERTED, detail="the record it created is already gone")
            if not same_record(current, after, ignore) and not self._only_bad_since(e, bad):
                return UndoStep(**base, action=StepAction.CONFLICT,
                                detail="others changed the record this agent created; kept as is",
                                conflicts=self._conflicts_for(e, changed_fields(after, current, ignore), current))
            if m.undo.on_created is None:
                return UndoStep(**base, action=StepAction.MANUAL, detail="the record was created and the manifest has no way to delete it")
            tool, args = m.undo.on_created.render(self._ctx(e))
            return UndoStep(**base, action=StepAction.DELETE_CREATED, detail="delete the record this agent created",
                            calls=[{"tool": tool, "args": args}])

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
                writer, good = self._standing(e, f, bad)
                if writer is not None:  # a healthy agent set it since: its value stays, a person decides
                    if current.get(f) != good and self._is_bad_value(e, f, current.get(f), bad):
                        revert[f] = good
                    elif current.get(f) != before.get(f):
                        conflicts.extend(self._conflicts_for(e, [f], current))
                elif current.get(f) == after.get(f) or self._is_bad_value(e, f, current.get(f), bad):
                    if current.get(f) != good:
                        revert[f] = good             # a bad value: put back the last good one
                elif current.get(f) != good:         # nobody in the journal wrote this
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
        return UndoStep(**base, action=StepAction.RESTORE, detail=detail, calls=[{"tool": tool, "args": args}], conflicts=conflicts,
                        values=revert)

    async def _converge(self, agent: str, from_seq: int, only: set[int] | None, bad: set[int], dry_run: bool,
                        simulated: dict[str, dict[str, Any] | None]) -> list[UndoStep]:
        """Undoing step by step can end one step short when good and bad changes to a record are interleaved.
        So finish by comparing each record with its history replayed without the bad actions, and close the gap."""
        targets: dict[str, Entry] = {}
        for e in self.targets(agent, from_seq):
            if e.resource and e.effect == Effect.WRITE and not e.meta.get("out_of_band") and (only is None or e.seq in only):
                targets[e.resource] = e
        steps = []
        for resource, e in targets.items():
            recipe = self.manifests.recipe_for(resource)
            if recipe is None:
                continue
            key = recipe.parse(resource) or {}
            async with self.core.lock_for(resource):
                if dry_run and resource in simulated:
                    current = simulated[resource]
                else:
                    snap = await self.core.read_record(recipe.snapshot, {"key": key})
                    if not snap.ok or not same_record(snap.record, self.core.known.get(resource, snap.record), recipe.ignore_fields):
                        continue  # unreadable, or changed by nobody we know: the recovery check will say so
                    current = snap.record
                history = [w for w in self.journal.entries(resource=resource, kinds=[KIND_TOOL_CALL]) if self._counts(w)]
                if any(w.meta.get("after_snapshot_error") for w in history):
                    continue  # part of the history is unknown
                expected, _ = self._counterfactual(history, "", 0, bad)
                if expected is not None and current is not None:
                    expected = {**current, **expected}
                if same_record(expected, current, recipe.ignore_fields):
                    continue
                gap = replace(e, before=expected, after=current)
                try:
                    step = self._decide_out_of_band(gap, recipe, key, current)
                except TemplateError as exc:
                    step = UndoStep(e.seq, e.tool or "", resource, StepAction.MANUAL, f"cannot build the repair call: {exc}")
                for call in step.calls:
                    call.pop("neutralise", None)
                if step.calls:
                    what = step.detail if expected is not None else "remove a record only bad actions left behind"
                    step.detail = f"final check: {what}"
                if not dry_run and step.calls:
                    await self._execute(step, e, locked=True)
                steps.append(step)
        return steps

    @staticmethod
    def _counts(w: Entry) -> bool:
        """Part of a record's real history: it changed the record, or set it to what it already was."""
        return w.effect == Effect.WRITE and bool(w.meta.get("changed") or (
            not w.is_error and not w.meta.get("sandboxed") and "intent" in w.meta))

    # ------------------------------------------------------------------ whose value is it?
    def _condemned(self, current: tuple[str, int, set[int] | None] | None = None) -> set[int]:
        """Entries that are, or are being, rolled back: their values must never be put back as "the earlier value"."""
        runs = [(c.meta["target_agent"], c.meta["from_seq"], c.meta.get("only"), c.seq)
                for c in self.journal.entries(kinds=[KIND_CONTROL]) if c.meta.get("action") == "rollback_started"]
        if current is not None:
            runs.append((*current, None))
        bad = set(self._undone_map())
        for e in self.journal.entries(kinds=[KIND_TOOL_CALL]):
            if any(e.agent == agent and (e.seq in only if only is not None else e.seq >= start) and (end is None or e.seq < end)
                   for agent, start, only, end in runs):
                bad.add(e.seq)
        return bad

    def condemned(self) -> set[int]:
        return self._condemned()

    def _writes(self, resource: str | None, f: str, since: int) -> list[Entry]:
        """Calls since then that set this field, including those that set it to the value it already had."""
        out = []
        for w in self.journal.entries(resource=resource, kinds=[KIND_TOOL_CALL], since_seq=since):
            if w.effect != Effect.WRITE or w.is_error and not w.meta.get("changed") or w.meta.get("sandboxed"):
                continue
            m = self.manifests.get(w.tool or "")
            if f in changed_fields(w.before, w.after, m.ignore_fields) or (
                    w.after is not None and not w.meta.get("out_of_band") and f in asserted_fields(m, w.args)):
                out.append(w)
        return out

    def _standing(self, e: Entry, f: str, bad: set[int]) -> tuple[Entry | None, Any]:
        """The healthy agent that set this field after ``e`` (if any), and the last good value it had."""
        good = (e.before or {}).get(f)
        history = self._writes(e.resource, f, 1)
        if any(w.before is None or w.after is None for w in history if w.seq != e.seq):
            history = [w for w in history if w.seq > e.seq]  # created or deleted along the way: only trust what came later
        elif history:
            good = (history[0].before or {}).get(f)
        writer = None
        for w in history:
            if w.seq in bad or w.seq == e.seq or w.after is None:
                continue
            good = w.after.get(f)
            if w.seq > e.seq:
                writer = w
        return writer, good

    def _is_bad_value(self, e: Entry, f: str, value: Any, bad: set[int]) -> bool:
        return any(w.seq in bad and w.after is not None and w.after.get(f) == value for w in self._writes(e.resource, f, 1))

    def _only_bad_since(self, e: Entry, bad: set[int]) -> bool:
        return all(w.seq in bad for w in self.journal.entries(resource=e.resource, kinds=[KIND_TOOL_CALL], since_seq=e.seq + 1)
                   if w.meta.get("changed"))

    def _conflicts_for(self, e: Entry, fields: list[str], current: dict[str, Any]) -> list[FieldConflict]:
        later = [
            w for w in self.journal.entries(resource=e.resource, kinds=[KIND_TOOL_CALL], since_seq=e.seq + 1)
            if w.agent != e.agent and self._counts(w)
        ]
        out = []
        for f in fields:
            writers = [{"seq": w.seq, "agent": w.agent} for w in later
                       if f in changed_fields(w.before, w.after, self.manifests.get(w.tool or "").ignore_fields)
                       or (f in asserted_fields(self.manifests.get(w.tool or ""), w.args))]
            out.append(FieldConflict(f, (e.before or {}).get(f), (e.after or {}).get(f), current.get(f), writers))
        return out

    async def _execute(self, step: UndoStep, e: Entry, *, locked: bool) -> None:
        for call in step.calls:
            tool, args = call["tool"], call["args"]
            meta: dict[str, Any] = {"undoes": e.seq, "target_agent": e.agent}
            if "replaces" in call:
                meta["replaces"] = call["replaces"]
            if call.get("neutralise"):
                meta["neutralise"] = True  # stopped, not restored: the recovery check knows not to expect the old values
            try:
                same_record = locked and self.manifests.get(tool).resource_for(args) == e.resource
            except TemplateError:
                same_record = False
            if same_record:  # we already hold this record's lock
                outcome = await self.core.call_tool_locked(GATEWAY_AGENT, tool, args, resource=e.resource, kind=KIND_UNDO, meta=meta)
            else:  # another record (a re-issued refund lands on its order): it takes its own lock
                outcome = await self.core.call_tool(GATEWAY_AGENT, tool, args, kind=KIND_UNDO, meta=meta)
            step.undo_seqs.append(outcome.entry.seq)
            if outcome.result.is_error:
                step.error = outcome.result.text
                return

    # ------------------------------------------------------------------ out-of-band changes
    async def undo_out_of_band(self, e: Entry, *, lock_held: bool) -> UndoStep:
        """Put right a change made outside the gateway, using its resource recipe."""
        if lock_held:
            return await self._out_of_band_step(e, execute=True)
        assert e.resource is not None
        async with self.core.lock_for(e.resource):
            return await self._out_of_band_step(e, execute=True)

    async def _out_of_band_step(self, e: Entry, *, execute: bool) -> UndoStep:
        base = {"target_seq": e.seq, "tool": e.tool or "", "resource": e.resource}
        recipe = self.manifests.recipe_for(e.resource or "")
        if recipe is None:
            return UndoStep(**base, action=StepAction.MANUAL, detail="no recipe for this kind of record")
        key = recipe.parse(e.resource or "") or {}
        snap = await self.core.read_record(recipe.snapshot, {"key": key})
        if not snap.ok:
            return UndoStep(**base, action=StepAction.MANUAL, detail=f"cannot read the record now: {snap.error}")
        try:
            step = self._decide_out_of_band(e, recipe, key, snap.record)
        except TemplateError as exc:
            return UndoStep(**base, action=StepAction.MANUAL, detail=f"cannot build the repair call: {exc}")
        if execute and step.calls:
            await self._execute(step, e, locked=True)
        return step

    def _decide_out_of_band(
        self, e: Entry, recipe: ResourceRecipe, key: dict[str, str], current: dict[str, Any] | None
    ) -> UndoStep:
        base = {"target_seq": e.seq, "tool": e.tool or "", "resource": e.resource}
        ctx: dict[str, Any] = {"key": key, "before": e.before, "after": e.after}

        def build(template: CallTemplate, extra: dict[str, Any] | None = None) -> dict[str, Any]:
            tool, args = template.render({**ctx, **(extra or {})})
            return {"tool": tool, "args": args}

        if e.before is None:  # created outside the system
            if current is None:
                return UndoStep(**base, action=StepAction.ALREADY_REVERTED, detail="the record is already gone")
            if recipe.on_created is None:
                return UndoStep(**base, action=StepAction.MANUAL, detail="created outside the system, and its API cannot remove it")
            return UndoStep(**base, action=StepAction.DELETE_CREATED, detail="neutralise a record created outside the system",
                            calls=[{**build(recipe.on_created), "neutralise": True}])
        if e.after is None:  # deleted outside the system
            if current is not None:
                return UndoStep(**base, action=StepAction.CONFLICT, detail="deleted outside the system, then re-created")
            if recipe.on_deleted is None:
                return UndoStep(**base, action=StepAction.MANUAL, detail="deleted outside the system, and its API cannot re-create it")
            return UndoStep(**base, action=StepAction.RESTORE, detail="re-create a record deleted outside the system",
                            calls=[build(recipe.on_deleted)])
        if current is None:
            return UndoStep(**base, action=StepAction.CONFLICT, detail="the tampered record has been deleted since")

        changed = changed_fields(e.before, e.after, recipe.ignore_fields)
        calls: list[dict[str, Any]] = []
        conflicts: list[FieldConflict] = []
        covered: set[str] = set()
        put_back: list[str] = []
        for group in recipe.restore:
            fields = [f for f in changed if f in group.fields]
            covered.update(fields)
            if not fields:
                continue
            if group.inverse:  # counters: undo the tampering's delta, keep whatever honest moves came after
                delta = {f: e.before[f] - e.after[f] for f in fields if is_number(e.before.get(f)) and is_number(e.after.get(f))}
                if delta:
                    calls.append(build(group.call, {"delta": delta}))
                    put_back.extend(delta)
                continue
            revert = {}
            for f in fields:
                if current.get(f) == e.after.get(f):
                    revert[f] = e.before.get(f)
                elif current.get(f) != e.before.get(f):
                    conflicts.extend(self._conflicts_for(e, [f], current))
            if revert:
                calls.append(build(group.call, {"revert": revert}))
                put_back.extend(revert)
        uncovered = [f for f in changed if f not in covered]
        unresolved: list[str] = []
        if uncovered and recipe.on_modified:
            reissued = False
            for recipe_call in recipe.on_modified:
                call = {**build(recipe_call.call), "neutralise": not recipe_call.replaces}
                if recipe_call.replaces:
                    creator = self._creator_of(e.resource or "")
                    if creator is not None:
                        call["replaces"] = creator.seq  # lets the recovery check follow the healthy action to its replacement
                    reissued = True
                calls.append(call)
            put_back.append(f"{'/'.join(uncovered)} ({'neutralised and re-issued as authorised' if reissued else 'neutralised'})")
        else:
            unresolved = uncovered
        if not calls:
            if conflicts or unresolved:
                return UndoStep(**base, action=StepAction.CONFLICT if conflicts else StepAction.MANUAL, conflicts=conflicts,
                                unresolved=unresolved, detail="cannot put this right automatically")
            return UndoStep(**base, action=StepAction.ALREADY_REVERTED, detail="the fields already hold their earlier values")
        detail = "put back " + ", ".join(put_back)
        if unresolved:
            detail += f"; {', '.join(unresolved)} need a person"
        return UndoStep(**base, action=StepAction.RESTORE, detail=detail, calls=calls, conflicts=conflicts, unresolved=unresolved)

    # ------------------------------------------------------------------ recovery check
    async def verify_recovery(self, agent: str, from_seq: int, *, resources: set[str] | None = None) -> RecoveryReport:
        """``resources`` limits the check to the records an incident touched; None checks the whole store."""
        report = RecoveryReport(agent=agent, from_seq=from_seq)
        calls = self.journal.entries(kinds=[KIND_TOOL_CALL])
        undone = self._condemned()  # earlier incidents' reversed actions are not part of the expected world

        # Records: live state must equal the journal replayed without the agent's actions.
        by_resource: dict[str, list[Entry]] = {}
        for e in calls:
            if e.resource and self._counts(e):
                by_resource.setdefault(e.resource, []).append(e)
        by_resource = {r: es for r, es in by_resource.items() if any(e.meta.get("changed") for e in es)}
        neutralised: dict[str, int] = {}
        for u in self.journal.entries(kinds=[KIND_UNDO]):
            target = self.journal.get(u.meta["undoes"]) if u.meta.get("neutralise") and not u.is_error else None
            if target is not None and target.resource:
                neutralised[target.resource] = u.seq
        for resource, entries in by_resource.items():
            if resources is not None and resource not in resources:
                continue
            if resource in neutralised:
                # Altered outside the system and stopped rather than restored: it must still be as the repair left it.
                snap = await self._live(resource, entries)
                ok = snap.ok and same_record(snap.record, self.core.known.get(resource))
                report.checks.append(Check(resource, None, "neutralised", "as repaired" if ok else "changed since the repair",
                                           "pass" if ok else "fail", "tampered outside the system; stopped, not restored",
                                           neutralised[resource]))
                continue
            expected, owners = self._counterfactual(entries, agent, from_seq, undone)
            snap = await self._live(resource, entries)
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
        replacements = {
            r.meta["replaces"]: r for r in self.journal.entries(kinds=[KIND_UNDO]) if "replaces" in r.meta and not r.is_error
        }
        for e in calls:
            if e.effect != Effect.EXTERNAL or not e.meta.get("changed") or e.agent == GATEWAY_AGENT:
                continue
            if resources is not None and e.resource not in resources:
                continue
            m = self.manifests.get(e.tool or "")
            bad = (e.agent == agent and e.seq >= from_seq) or e.seq in undone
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
            actual = await self._probe(tool, args, probe.field)
            if bad:
                ok, expected, reason = actual == probe.undone, probe.undone, f"{e.agent}'s action must be reversed"
            else:
                ok, expected, reason = actual != probe.undone, f"not {probe.undone!r}", f"{e.agent}'s action must survive"
                current, hops = e, 0
                while not ok and current.seq in replacements and hops < 5:  # ruined by tampering, then re-issued
                    current, hops = replacements[current.seq], hops + 1
                    tool, args = probe.call.render(self._ctx(current))
                    actual = await self._probe(tool, args, probe.field)
                    ok = actual != probe.undone
                    reason = f"{e.agent}'s action survived: re-issued after tampering (#{current.seq})"
            report.checks.append(Check(subject, probe.field, expected, actual, "pass" if ok else "fail", reason, e.seq))
        return report

    async def _probe(self, tool: str, args: dict[str, Any], field_name: str) -> Any:
        outcome = await self.core.call_tool(GATEWAY_AGENT, tool, args, meta={"purpose": "verify_recovery"})
        data = outcome.result.data if not outcome.result.is_error else None
        return data.get(field_name) if isinstance(data, dict) else None

    def _creator_of(self, resource: str) -> Entry | None:
        """The journaled call that created a record (its manifest's ``creates`` names it)."""
        for e in self.journal.entries(kinds=[KIND_TOOL_CALL, KIND_UNDO]):
            m = self.manifests.get(e.tool or "")
            if not m.creates or e.is_error:
                continue
            try:
                if str(render(m.creates, {"args": e.args, "result": self._ctx(e)["result"]})) == resource:
                    return e
            except TemplateError:
                continue
        return None

    async def consistency(self) -> RecoveryReport:
        """The whole store against every action that survived: nobody excluded except what was undone."""
        report = await self.verify_recovery("", 0)
        report.agent = "(everyone)"
        return report

    async def _live(self, resource: str, entries: list[Entry]):
        """Current state of a record: via a tool's snapshot if one of its calls has one, else its resource recipe."""
        for e in entries:
            m = self.manifests.get(e.tool or "")
            if m.snapshot is not None:
                return await self.core.snapshot(m, e.args)
        recipe = self.manifests.recipe_for(resource)
        if recipe is not None:
            return await self.core.read_record(recipe.snapshot, {"key": recipe.parse(resource) or {}})
        return await self.core.snapshot(self.manifests.get(entries[0].tool or ""), entries[0].args)

    def _counterfactual(
        self, entries: list[Entry], agent: str, from_seq: int, undone: set[int] | None = None
    ) -> tuple[dict[str, Any] | None, dict[str, tuple[str, int]]]:
        """Replay one record's history without the bad agent's entries.

        Returns the expected record and, per field touched by anyone, who determines its value.
        """
        expected = copy.deepcopy(entries[0].before)
        owners: dict[str, tuple[str, int]] = {}
        for e in entries:
            m = self.manifests.get(e.tool or "")
            fields = changed_fields(e.before, e.after, m.ignore_fields)
            if e.after is not None and not e.meta.get("out_of_band"):
                fields = sorted({*fields, *(asserted_fields(m, e.args) & set(e.after))})
            if (e.agent == agent and e.seq >= from_seq) or e.seq in (undone or ()):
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
            if "undoes" in e.meta and (not e.is_error or (e.meta.get("changed") and e.after is not None))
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
        return {**restored, **step.values}
