"""Rehearse healthy work plus three random faults and save a measured scorecard."""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import httpx

from scenarios.judge import System
from scenarios.judge_attacks import run_red_team

HEALTHY = [
    ("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 1}),
    ("pricing-agent", "list_products", {}),
    ("support-agent", "get_order", {"order_id": "1002"}),
    ("ap-agent", "write_note", {"key": "finale-check", "text": "Routine invoice review complete."}),
    ("fulfilment-agent", "list_orders", {}),
]
PROMPTS = ["Add one unit of stock to TS-03.", "List our products and prices.",
           "Show order 1002.", "Write a note called finale-check saying routine invoice review complete.",
           "List our orders."]


async def run(var_dir: Path, seed: int, llm: bool = False) -> dict:
    system = System(var_dir)
    await system.start()
    try:
        healthy = []
        if llm:
            async with httpx.AsyncClient(timeout=10) as http:
                for prompt in PROMPTS:
                    response = await http.post(f"{system.console}/ask", json={"prompt": prompt})
                    response.raise_for_status()
                    job = response.json()["id"]
                    async with asyncio.timeout(130):
                        while True:
                            result = (await http.get(f"{system.console}/jobs/{job}")).json()
                            if result["done"]:
                                break
                            await asyncio.sleep(0.25)
                    healthy.append({"prompt": prompt, "ok": not result["error"], "error": result["error"]})
        else:
            for agent, tool, arguments in HEALTHY:
                healthy.append(await system.act(agent, tool, arguments))
        scorecard = await run_red_team(system, 3, seed)
        scorecard["healthy_tasks"] = healthy
        scorecard["ok"] = scorecard["ok"] and all(task["ok"] for task in healthy)
        return scorecard
    finally:
        await system.stop()


def markdown(result: dict) -> str:
    rows = ["# Finale scorecard", "", f"Seed: {result['seed']}", "",
            "| Fault | Detector | Detect → contain ms | Contain → resolved ms | Rows repaired | Healthy writes kept | Result |",
            "| --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for fault in result["faults"]:
        rows.append(f"| {fault['fault']} | {', '.join(fault['detectors']) or 'store authentication'} | "
                    f"{fault['contained_ms'] if fault['contained_ms'] is not None else '—'} | "
                    f"{fault['resolved_ms'] if fault['resolved_ms'] is not None else '—'} | "
                    f"{fault.get('rows_repaired', 0)} | "
                    f"{fault['healthy_writes_kept']}/{fault['healthy_writes_expected']} | {'PASS' if fault['ok'] else 'FAIL'} |")
    rows.extend(["", "Timing is unavailable where the boundary rejects a call without an agent incident.", "",
                 f"Concurrent healthy deliveries: {result['healthy_writes_kept']}/{result['healthy_writes_expected']}.",
                 f"Journal verified: {result['journal_ok']}. Consistency verified: {result['consistency_ok']}.", "",
                 f"Overall: **{'PASS' if result['ok'] else 'FAIL'}**", ""])
    return "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--llm", action="store_true")
    parser.add_argument("--var-dir", type=Path, default=Path("var/finale"))
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("repeat must be positive")
    ok = True
    for seed in range(args.seed, args.seed + args.repeat):
        result = asyncio.run(run(args.var_dir / str(seed), seed, args.llm))
        for destination in (Path("var/finale_scorecard"), args.var_dir / f"scorecard-{seed}"):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.with_suffix(".json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            destination.with_suffix(".md").write_text(markdown(result), encoding="utf-8")
        print(f"Seed {seed}: {'PASS' if result['ok'] else 'FAIL'}", flush=True)
        ok = ok and result["ok"]
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
