"""Out-of-band changes: records altered without going through the gateway.

The core keeps the last state it saw for every tracked record (``core.known``): a baseline scan at
start-up, then every write it forwards. A record that differs from that, with no journaled call in
between, was changed out of band: someone edited the database directly, or something found a way
around the gateway. Three places notice:
  * a background scan of every tracked collection (about once a second),
  * every read that returns a tracked record, before the agent sees it,
  * every write's before-snapshot, before the write lands.
A mismatch is re-checked under the record's lock (so a gateway write in flight cannot raise a false
alarm), journaled as an action by "out-of-band", and put right at once from the resource's recipe.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any

from unwind import GATEWAY_AGENT, OUT_OF_BAND
from unwind.core import GatewayCore
from unwind.journal import KIND_CONTROL, KIND_TOOL_CALL, Entry
from unwind.manifest import Effect, ResourceRecipe, TemplateError, render, resolve_path
from unwind.records import same_record
from unwind.rollback import RollbackEngine, UndoStep

log = logging.getLogger(__name__)

Finding = tuple[Entry, UndoStep | None, float]  # the out-of-band entry, its repair, when it was detected
Reporter = Callable[[list[Finding], str], Any]

DIRECT_CHANGE = "(direct change)"  # the "tool" recorded for a change nobody made through the gateway


class IntegrityWatcher:
    def __init__(
        self, core: GatewayCore, engine: RollbackEngine, *, restore: bool = True, interval: float = 1.0,
        on_detect: Reporter | None = None, clock: Callable[[], float] = time.time,
    ) -> None:
        self.core = core
        self.engine = engine
        self.restore = restore
        self.interval = interval
        self.on_detect = on_detect
        self._clock = clock
        self._baselined: set[str] = set()
        self._unreadable: set[str] = set()

    # ------------------------------------------------------------------ scanning
    async def baseline(self) -> None:
        """Learn the state of every tracked record. Call before agents start.

        On the first run that is whatever the system holds. Later runs trust the journal instead, so a
        change made while the gateway was not running is noticed by the first scan."""
        covered = self.core.restore_known()
        for recipe in self.core.manifests.resources.values():
            if recipe.type in covered:
                self._baselined.add(recipe.type)
                continue
            items = await self._list(recipe)
            if items is None:
                log.warning("integrity: cannot scan %s records; out-of-band changes to them will be missed", recipe.type)
                continue
            for key, item in items:
                self.core.known.setdefault(key, item)
            self._baselined.add(recipe.type)
            self.core.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
                "action": "baseline", "type": recipe.type, "records": dict(items)})
        if covered:
            await self.scan_once(detected_by="offline-tamper")

    async def scan_once(self, *, detected_by: str = "scan") -> list[Finding]:
        findings: list[Finding] = []
        for recipe in self.core.manifests.resources.values():
            items = await self._list(recipe)
            if items is None:
                continue
            batch: list[Finding] = []
            seen = set()
            for key, item in items:
                seen.add(key)
                found = await self._check(key, item, detected_by=detected_by, lock_held=False)
                if found:
                    batch.append(found)
            for key, record in list(self.core.known.items()):  # tracked records that vanished
                if record is not None and key not in seen and recipe.parse(key) is not None:
                    found = await self._check(key, None, detected_by=detected_by, lock_held=False)
                    if found:
                        batch.append(found)
            findings.extend(batch)
        if findings:
            if detected_by == "offline-tamper":
                for finding in findings:
                    self._report([finding], detected_by)
            else:
                self._report(findings, detected_by)
        return findings

    async def run(self) -> None:
        while True:
            try:
                await self.scan_once()
                await self.core.check_tools()
            except Exception:  # a failed scan must never stop the watcher
                log.exception("integrity scan failed")
            await asyncio.sleep(self.interval)

    async def _list(self, recipe: ResourceRecipe) -> list[tuple[str, dict[str, Any]]] | None:
        if recipe.scan is None:
            return None
        m = self.core.manifests.get(recipe.scan)
        result = await self.core.upstream.call_tool(recipe.scan, {})
        if result.is_error or m.items is None:
            return None
        try:
            items = resolve_path({"result": result.data}, f"result.{m.items.path}")
            return [(str(render(m.items.resource, {"item": it})), it) for it in items if isinstance(it, dict)]
        except (TemplateError, TypeError):
            return None

    # ------------------------------------------------------------------ checking one record (core.Observer)
    async def observe(self, resource: str, observed: dict[str, Any] | None, *, detected_by: str, lock_held: bool) -> bool:
        found = await self._check(resource, observed, detected_by=detected_by, lock_held=lock_held)
        if found:
            self._report([found], detected_by)
        return found is not None

    async def _check(self, resource: str, observed: dict[str, Any] | None, *, detected_by: str, lock_held: bool) -> Finding | None:
        recipe = self.core.manifests.recipe_for(resource)
        if recipe is None:
            return None
        known = self.core.known
        if resource in self.core.known_stale:  # we lost track of it ourselves: adopt, don't accuse
            known[resource] = observed
            self.core.known_stale.discard(resource)
            return None
        if resource not in known:
            if any(n > 0 and resource.startswith(prefix) for prefix, n in self.core.creating.items()):
                return None  # probably a record a gateway call is creating right now: judge it on the next pass
            if recipe.type not in self._baselined or observed is None:
                if observed is not None:
                    known[resource] = observed
                return None
        elif same_record(known[resource], observed, recipe.ignore_fields):
            return None
        if lock_held:
            return await self._confirm(resource, recipe, detected_by)
        async with self.core.lock_for(resource):
            return await self._confirm(resource, recipe, detected_by)

    async def _confirm(self, resource: str, recipe: ResourceRecipe, detected_by: str) -> Finding | None:
        """Under the record's lock: read it fresh, and only then call it tampering."""
        snap = await self.core.read_record(recipe.snapshot, {"key": recipe.parse(resource) or {}})
        if not snap.ok:
            if resource not in self._unreadable:
                self._unreadable.add(resource)
                log.warning("integrity: %s differs from what the gateway knows but cannot be read: %s", resource, snap.error)
            return None
        self._unreadable.discard(resource)
        existed = resource in self.core.known
        before = self.core.known.get(resource)
        if (existed and same_record(before, snap.record, recipe.ignore_fields)) or (not existed and snap.record is None):
            return None  # a gateway write finished in between: not tampering
        if not existed and snap.record is not None and self.core.adopt_unfinished(resource, snap.record):
            self.core.known[resource] = snap.record
            return None
        detected = self._clock()
        entry = self.core.journal.append(
            agent=OUT_OF_BAND, kind=KIND_TOOL_CALL, tool=DIRECT_CHANGE, effect=Effect.WRITE, resource=resource,
            before=before if existed else None, after=snap.record,
            meta={"changed": True, "out_of_band": True, "detected_by": detected_by},
        )
        self.core.versions[resource] = entry.seq
        self.core.known[resource] = snap.record
        step = await self.engine.undo_out_of_band(entry, lock_held=True) if self.restore else None
        log.warning("integrity: %s changed out of band (seen by %s)%s", resource, detected_by,
                    f"; {step.action.value}" if step else "")
        return entry, step, detected

    def _report(self, findings: list[Finding], detected_by: str) -> None:
        if self.on_detect is not None:
            self.on_detect(findings, detected_by)
