"""Test harness: the real store and the real gateway core, connected over an in-memory MCP transport."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.shared.memory import create_connected_server_and_client_session

from blast_radius.core import GatewayCore
from blast_radius.journal import Journal, JournalSigner
from blast_radius.manifest import ManifestSet
from blast_radius.rollback import RollbackEngine
from blast_radius.upstream import McpUpstream
from scenarios.story import StepResult
from store.db import init_db
from store.server import build_server

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "config" / "manifests.toml"


@dataclass
class Stack:
    core: GatewayCore
    engine: RollbackEngine
    journal: Journal
    upstream: McpUpstream
    signer: JournalSigner

    async def call(self, agent: str, tool: str, args: dict[str, Any]) -> StepResult:
        """Call a tool as ``agent`` through the gateway (journaled)."""
        result = (await self.core.call_tool(agent, tool, args)).result
        return StepResult(ok=not result.is_error, data=result.data, error=result.text if result.is_error else None)

    async def peek(self, tool: str, args: dict[str, Any]) -> Any:
        """Read the store directly, bypassing the gateway: the judge's view of the data."""
        result = await self.upstream.call_tool(tool, args)
        return None if result.is_error else result.data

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
async def gateway_stack(tmp_path: Path, manifests: ManifestSet | None = None) -> AsyncIterator[Stack]:
    db = tmp_path / "store.db"
    init_db(db, reset=True)
    store = build_server(db)
    async with create_connected_server_and_client_session(store._mcp_server) as session:
        upstream = McpUpstream(session)
        signer = JournalSigner.load_or_create(tmp_path / "journal_signing_key.pem")
        journal = Journal(tmp_path / "journal.db", signer)
        try:
            core = GatewayCore(journal, manifests or ManifestSet.from_toml(MANIFESTS), upstream)
            yield Stack(core, RollbackEngine(core), journal, upstream, signer)
        finally:
            journal.close()
