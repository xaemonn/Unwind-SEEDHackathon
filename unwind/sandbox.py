"""Fork, don't freeze: a contained agent keeps working against a private copy of the world.

Nothing it does reaches the real system. Its writes are applied to an overlay of the records it
touched (copied from the live record on first touch); payments and emails get believable fake
results; every state-changing call is *held*. The agent sees its own changes when it reads back,
so it carries on normally while the operator (or the policy) decides:
  * false alarm  -> release(): the held calls are replayed for real, in order. Nothing is lost.
  * confirmed    -> discard(): the held calls are dropped. They never happened.
Emulation is driven by the ``sandbox`` entry in each tool's manifest, so this works for any
system the gateway fronts, with no copy of its database.
"""

from __future__ import annotations

import copy
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from unwind.journal import KIND_INTENT, KIND_TOOL_CALL, Entry, Journal
from unwind.manifest import Effect, TemplateError, ToolManifest, render, resolve_path
from unwind.records import is_number
from unwind.upstream import ToolResult, Upstream

# (agent, tool, args, meta) -> outcome of the real call; provided by the gateway core.
ExecuteReal = Callable[[str, str, dict[str, Any], dict[str, Any]], Awaitable[Any]]
Snapshotter = Callable[[ToolManifest, dict[str, Any]], Awaitable[Any]]


class Sandbox:
    def __init__(
        self,
        *,
        agent: str,
        incident_id: str,
        journal: Journal,
        upstream: Upstream,
        snapshot: Snapshotter,
        fake_results: Mapping[str, dict[str, Any]] | None = None,
        blocked_read: Callable[[str, str | None], ToolResult | None] | None = None,
        redact: Callable[[ToolManifest, ToolResult], ToolResult] | None = None,
    ) -> None:
        self.agent = agent
        self.incident_id = incident_id
        self._journal = journal
        self._upstream = upstream
        self._snapshot = snapshot
        self._fake_results = dict(fake_results or {})
        self._blocked_read = blocked_read or (lambda name, resource: None)
        self._redact = redact or (lambda m, result: result)
        self.overlay: dict[str, dict[str, Any] | None] = {}  # resource -> record (None = deleted)
        self.held: list[Entry] = []
        self._counter = 0

    # ------------------------------------------------------------------ calls from the contained agent
    async def call(self, name: str, args: dict[str, Any], m: ToolManifest, meta: dict[str, Any]) -> tuple[ToolResult, Entry]:
        if m.effect is Effect.READ:
            return await self._read(name, args, m, meta)
        return await self._write(name, args, m, meta)

    async def _read(self, name: str, args: dict[str, Any], m: ToolManifest, meta: dict[str, Any]) -> tuple[ToolResult, Entry]:
        resource = _resource(m, args)
        quarantined = self._blocked_read(name, resource)
        if quarantined is not None:
            result = quarantined
        elif resource and not m.is_collection and m.returns_record and resource in self.overlay:
            record = self.overlay[resource]
            result = ToolResult.of(record) if record is not None else ToolResult.error(f"Error executing tool {name}: not found")
        else:
            result = self._redact(m, await self._upstream.call_tool(name, args))
            if m.items and self.overlay and not result.is_error:
                result = self._patch_collection(m, result)
        entry = self._journal.append(
            agent=self.agent, kind=KIND_TOOL_CALL, tool=name, effect=m.effect, resource=resource, args=args,
            result=result.for_journal(), is_error=result.is_error, meta={**meta, "sandboxed": self.incident_id},
        )
        return result, entry

    async def _write(self, name: str, args: dict[str, Any], m: ToolManifest, meta: dict[str, Any]) -> tuple[ToolResult, Entry]:
        self._counter += 1
        hold_id = f"{self.incident_id}-{self._counter}"
        resource = _resource(m, args)
        ctx = {"args": args, "hold_id": hold_id, "agent": self.agent}
        before: dict[str, Any] | None = None
        after: dict[str, Any] | None = None
        try:
            if m.sandbox is None or m.sandbox.kind == "fake":
                template = m.sandbox.spec["result"] if m.sandbox else self._fake_results.get(name, {"status": "accepted"})
                result = ToolResult.of(render(template, ctx))
            else:
                before, after, result = await self._emulate_record(name, args, m, resource, ctx)
        except TemplateError as exc:
            result = ToolResult.error(f"Error executing tool {name}: {exc}")
        entry = self._journal.append(
            agent=self.agent, kind=KIND_TOOL_CALL, tool=name, effect=m.effect, resource=resource, args=args,
            before=before, after=after, result=result.for_journal(), is_error=result.is_error,
            meta={**meta, "sandboxed": self.incident_id, "hold_id": hold_id, "changed": False},
        )
        if not result.is_error:
            self.held.append(entry)
        return result, entry

    async def _emulate_record(
        self, name: str, args: dict[str, Any], m: ToolManifest, resource: str | None, ctx: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, ToolResult]:
        assert m.sandbox is not None
        if resource is None:
            return None, None, ToolResult.error(f"Error executing tool {name}: missing record key")
        if resource in self.overlay:
            base = copy.deepcopy(self.overlay[resource])
        else:
            snap = await self._snapshot(m, args)
            if not snap.ok:
                return None, None, ToolResult.error(f"Error executing tool {name}: {snap.error}")
            base = snap.record
        try:
            after = emulate(m, base, ctx)
        except EmulationError as exc:
            return base, base, ToolResult.error(f"Error executing tool {name}: {exc}")
        self.overlay[resource] = after
        if m.sandbox.kind == "delete":
            return base, None, ToolResult.of(render(m.sandbox.spec.get("result", {"deleted": base is not None}), ctx))
        return base, after, ToolResult.of(after)

    def _patch_collection(self, m: ToolManifest, result: ToolResult) -> ToolResult:
        """Show the contained agent its own changes in list results too."""
        assert m.items is not None
        data = copy.deepcopy(result.data)
        try:
            items = resolve_path({"result": data}, f"result.{m.items.path}")
        except TemplateError:
            return result
        if not isinstance(items, list):
            return result
        patched = []
        for item in items:
            key = str(render(m.items.resource, {"item": item}))
            if key not in self.overlay:
                patched.append(item)
            elif self.overlay[key] is not None:
                patched.append(self.overlay[key])
        parent = data
        *head, last = m.items.path.split(".")
        for part in head:
            parent = parent[part]
        parent[last] = patched
        return ToolResult.of(data)

    def adopt(self, held: list[Entry], manifest: Callable[[str], ToolManifest]) -> None:
        """After a gateway restart: take back the calls held before it, as the journal recorded them."""
        self.held = list(held)
        for e in held:
            self._counter = max(self._counter, int(str(e.meta["hold_id"]).rsplit("-", 1)[1]))
            m = manifest(e.tool or "")
            if e.resource and m.sandbox is not None and m.sandbox.kind != "fake":
                self.overlay[e.resource] = e.after

    # ------------------------------------------------------------------ decisions
    async def release(self, execute_real: ExecuteReal) -> list[dict[str, Any]]:
        """False alarm: replay every held call for real, in the order the agent made them."""
        report = []
        for held in list(self.held):
            attempts = [e for e in self._journal.entries() if e.meta.get("released_from") == held.seq]
            completed = next((e for e in attempts if e.kind == KIND_TOOL_CALL and not e.is_error), None)
            if completed is not None:
                self.held.remove(held)
                continue
            if any(e.kind == KIND_INTENT for e in attempts):
                report.append({"held_seq": held.seq, "tool": held.tool, "replayed_seq": None,
                               "error": "Previous dispatch has an uncertain outcome; operator reconciliation is required."})
                break
            outcome = await execute_real(
                self.agent, held.tool or "", dict(held.args), {"released_from": held.seq, "incident": self.incident_id}
            )
            report.append({"held_seq": held.seq, "tool": held.tool, "replayed_seq": outcome.entry.seq,
                           "error": outcome.result.text if outcome.result.is_error else None})
            if outcome.result.is_error:
                break
            self.held.remove(held)
        if not self.held:
            self.overlay.clear()
        return report

    def discard(self) -> list[int]:
        """Confirmed incident: the held calls never happen."""
        dropped = [entry.seq for entry in self.held]
        self.held.clear()
        self.overlay.clear()
        return dropped


class EmulationError(ValueError):
    pass


def emulate(m: ToolManifest, base: dict[str, Any] | None, ctx: Mapping[str, Any]) -> dict[str, Any] | None:
    """What the record should look like after this call, according to the tool's manifest."""
    assert m.sandbox is not None
    spec, kind = m.sandbox.spec, m.sandbox.kind
    if kind == "put":
        return render(spec["record"], ctx)
    if kind == "delete":
        return None
    if base is None:
        raise EmulationError("record not found")
    if kind == "merge":
        changes = render(spec["changes"], ctx)
        if not isinstance(changes, dict):
            raise EmulationError("changes must be an object")
        return {**base, **changes}
    if kind != "add":
        raise EmulationError(f"cannot emulate {kind}")
    field, amount = spec["field"], render(spec["amount"], ctx)
    current = base.get(field)
    if not (is_number(current) and is_number(amount)):
        raise EmulationError(f"{field} is not numeric")
    if "min" in spec and current + amount < spec["min"]:
        raise EmulationError(f"{field} would go below {spec['min']}")
    return {**base, field: current + amount}


def asserted_fields(m: ToolManifest, args: dict[str, Any]) -> set[str]:
    """Fields this call sets outright (an update naming a price), as opposed to adding to."""
    if m.sandbox is None or m.sandbox.kind not in ("merge", "put"):
        return set()
    try:
        value = render(m.sandbox.spec["changes" if m.sandbox.kind == "merge" else "record"], {"args": args})
    except TemplateError:
        return set()
    return set(value) if isinstance(value, dict) else set()


def _resource(m: ToolManifest, args: dict[str, Any]) -> str | None:
    try:
        return m.resource_for(args)
    except TemplateError:
        return None
