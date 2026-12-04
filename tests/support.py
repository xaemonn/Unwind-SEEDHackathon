"""Test harness: the real store and the real gateway core, connected over an in-memory MCP transport."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.shared.memory import create_connected_server_and_client_session

from unwind.core import GatewayCore
from unwind.incidents import IncidentManager
from unwind.integrity import IntegrityWatcher
from unwind.journal import Journal, JournalSigner
from unwind.manifest import ManifestSet
from unwind.monitor import Monitor
from unwind.policy import Policy
from unwind.rollback import RollbackEngine
from unwind.toolpin import ToolPins
from unwind.upstream import McpUpstream
from scenarios.story import StepResult
from store.db import init_db
from store.server import build_server

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "config" / "manifests.toml"
POLICY = ROOT / "config" / "policy.toml"


@dataclass
class Stack:
    core: GatewayCore
    engine: RollbackEngine
    journal: Journal
    upstream: McpUpstream
    signer: JournalSigner
    store_db: Path
    incidents: IncidentManager | None = None
    watcher: IntegrityWatcher | None = None

    async def call(self, agent: str, tool: str, args: dict[str, Any], *, task: str | None = None) -> StepResult:
        """Call a tool as ``agent`` through the gateway (journaled, and guarded when the stack is)."""
        result = (await self.core.call_tool(agent, tool, args, meta={"task": task} if task else None)).result
        return StepResult(ok=not result.is_error, data=result.data, error=result.text if result.is_error else None)

    async def peek(self, tool: str, args: dict[str, Any]) -> Any:
        """Read the store directly, bypassing the gateway: the judge's view of the data."""
        result = await self.upstream.call_tool(tool, args)
        return None if result.is_error else result.data

    def sql(self, query: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Run SQL straight against the store's database (inspection, or out-of-band tampering)."""
        with sqlite3.connect(self.store_db) as conn:
            return conn.execute(query, params).fetchall()

    async def state(self) -> dict[str, Any]:
        products = {p["sku"]: p for p in (await self.peek("list_products", {}))["products"]}
        notes = {}
        for key in ("ap-status", "supplier-terms"):
            note = await self.peek("read_note", {"key": key})
            notes[key] = note["text"] if note else None
        refunds = {}
        for order in (await self.peek("list_orders", {}))["orders"]:
            detail = await self.peek("get_order", {"order_id": order["order_id"]})
            refunds[order["order_id"]] = [r["status"] for r in detail["refunds"]]
        return {"products": products, "notes": notes, "refunds": refunds}


@asynccontextmanager
async def gateway_stack(
    tmp_path: Path, manifests: ManifestSet | None = None, *, guarded: bool = False, policy: Policy | None = None
) -> AsyncIterator[Stack]:
    db = tmp_path / "store.db"
    init_db(db, reset=True)
    store = build_server(db)
    async with create_connected_server_and_client_session(store._mcp_server) as session:
        upstream = McpUpstream(session)
        signer = JournalSigner.load_or_create(tmp_path / "journal_signing_key.pem")
        journal = Journal(tmp_path / "journal.db", signer)
        try:
            core = GatewayCore(journal, manifests or ManifestSet.from_toml(MANIFESTS), upstream)
            engine = RollbackEngine(core)
            stack = Stack(core, engine, journal, upstream, signer, db)
            if guarded or policy is not None:
                policy = policy or Policy.from_toml(POLICY)
                stack.incidents = IncidentManager(core, engine, Monitor(policy, upstream), policy)
                core.guard = stack.incidents
                # No background loop in tests: they call stack.watcher.scan_once() when they want a scan.
                stack.watcher = IntegrityWatcher(core, engine, on_detect=stack.incidents.record_out_of_band)
                core.observer = stack.watcher
                core.pins = ToolPins(journal, policy, on_change=stack.incidents.record_tool_change)
                core.pins.pin(await upstream.list_tools())
                await stack.watcher.baseline()
            yield stack
            if stack.incidents is not None:
                await stack.incidents.idle()
        finally:
            journal.close()
