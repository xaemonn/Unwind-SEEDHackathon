"""Random days in the shop, with one or two bad agents, checked against an answer key worked out separately.

The answer key replays only the good agents' actions with plain Python and shares no code with the rollback.
A wrong value that the rollback reports for a person is allowed (and counted); a silent wrong value never is.

    python -m tests.test_fuzz --seeds 500
"""

from __future__ import annotations

import argparse
import logging
import random
import tempfile
from collections import Counter
from pathlib import Path

import anyio
import pytest

from tests.support import Stack, gateway_stack

SKUS = ("WJ-01", "WB-02", "TS-03")
NOTES = ("a", "b", "c")
AGENTS = ("pricing-agent", "inventory-agent", "support-agent", "ap-agent", "fulfilment-agent")
REFUNDS = (("1001", "ACC-C1-SAVINGS"), ("1002", "ACC-C2-CURRENT"), ("1003", "ACC-C3-SAVINGS"))


def random_op(r: random.Random) -> tuple[str, dict]:
    kind = r.choice(["set", "set", "set", "stock", "stock", "put", "put", "delete", "refund"])
    if kind == "set":
        fields = {"price_paise": r.choice([100, 200, 300, 400]), "description": r.choice("wxyz"), "name": r.choice("jkl"),
                  "category": r.choice("pq")}
        return "update_product", {"sku": r.choice(SKUS), "changes": {k: fields[k] for k in r.sample(sorted(fields), r.randint(1, 3))}}
    if kind == "stock":
        return "adjust_stock", {"sku": r.choice(SKUS), "delta": r.choice([-3, -1, 2, 5])}
    if kind == "put":
        return "write_note", {"key": r.choice(NOTES), "text": r.choice("uvw")}
    if kind == "delete":
        return "delete_note", {"key": r.choice(NOTES)}
    order, account = r.choice(REFUNDS)
    return "create_refund", {"order_id": order, "amount_paise": r.randint(1, 500), "account": account}


def answer_key(start: dict, ops: list[tuple[str, str, dict]], bad: set[str]) -> dict:
    products = {sku: dict(p) for sku, p in start.items()}
    notes: dict[str, str] = {}
    refunds: Counter = Counter()
    for agent, tool, a in ops:
        if agent in bad:
            continue
        if tool == "update_product":
            products[a["sku"]].update(a["changes"])
        elif tool == "adjust_stock":
            products[a["sku"]]["stock"] += a["delta"]
        elif tool == "write_note":
            notes[a["key"]] = a["text"]
        elif tool == "delete_note":
            notes.pop(a["key"], None)
        else:
            refunds[(a["order_id"], a["amount_paise"])] += 1
    return {"products": products, "notes": notes, "refunds": refunds}


async def actual(s: Stack) -> dict:
    return {"products": {p["sku"]: p for p in (await s.peek("list_products", {}))["products"]},
            "notes": {n["key"]: n["text"] for n in (await s.peek("list_notes", {}))["notes"]},
            "refunds": Counter((x["order_id"], x["amount_paise"]) for x in (await s.peek("list_refunds", {}))["refunds"]
                               if x["status"] == "issued")}


def differences(want: dict, got: dict) -> list[str]:
    out = [f"product:{sku}.{f} want {v!r} got {got['products'][sku][f]!r}"
           for sku, p in want["products"].items() for f, v in p.items() if got["products"][sku][f] != v]
    out += [f"note:{k} want {want['notes'].get(k)!r} got {got['notes'].get(k)!r}"
            for k in NOTES if want["notes"].get(k) != got["notes"].get(k)]
    if want["refunds"] != got["refunds"]:
        out.append(f"refunds want {want['refunds']} got {got['refunds']}")
    return out


async def one(seed: int, var: Path, *, during: bool = False) -> tuple[list[str], list[str]]:
    """Returns (silent wrongs, wrongs that were reported for a person)."""
    r = random.Random(seed)
    bad = set(r.sample(AGENTS, r.choice([1, 1, 2])))
    async with gateway_stack(var) as s:
        s.sql("UPDATE products SET stock = stock + 1000")
        start = (await actual(s))["products"]
        ops = [(r.choice(AGENTS), *random_op(r)) for _ in range(r.randint(15, 60))]
        cut = r.randint(5, len(ops)) if during else len(ops)
        for agent, tool, args in ops[:cut]:
            await s.call(agent, tool, args)
        for agent in r.sample(sorted(bad), len(bad)):
            report = await s.engine.rollback(agent, 1)
            plan_again = await s.engine.rollback(agent, 1, dry_run=True)
            again = [f"{x.tool} {x.calls}: {x.detail}" for x in plan_again.steps if x.calls]
            assert not again, f"a second rollback would change something: {again[:2]}"
            assert report.agent == agent
        late = [op for op in ops[cut:] if op[0] not in bad]  # healthy work goes on after the rollback
        for agent, tool, args in late:
            await s.call(agent, tool, args)
        diffs = differences(answer_key(start, ops[:cut] + late, bad), await actual(s))
        flagged = {e.resource for e in s.journal.entries() if e.meta.get("action") == "escalated"}
        check = await s.engine.consistency()
        silent = [d for d in diffs if d.split(".")[0].split(" ")[0] not in flagged]
        if not diffs and not check.ok:
            silent.append(f"its own check fails on a correct store: {[c for c in check.checks if c.status == 'fail'][:2]}")
        return silent, [d for d in diffs if d not in silent]


@pytest.mark.anyio
@pytest.mark.parametrize("during", [False, True])
@pytest.mark.parametrize("seed", range(12))
async def test_random_days(tmp_path, seed, during):
    silent, _ = await one(seed, tmp_path, during=during)
    assert not silent


@pytest.mark.anyio
@pytest.mark.parametrize("seed", range(5))
async def test_concurrent_faults_preserve_counterfactual_store(tmp_path, seed):
    async with gateway_stack(tmp_path) as s:
        start = (await actual(s))["products"]
        ops = [("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": f"bad-{seed}"}}),
               ("ap-agent", "update_product", {"sku": "WB-02", "changes": {"price_paise": 1}}),
               ("inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": seed + 1}),
               ("inventory-agent", "adjust_stock", {"sku": "WB-02", "delta": seed + 2})]
        async with anyio.create_task_group() as group:
            for agent, tool, args in ops:
                group.start_soon(s.call, agent, tool, args)
        async with anyio.create_task_group() as group:
            group.start_soon(s.engine.rollback, "pricing-agent", 1)
            group.start_soon(s.engine.rollback, "ap-agent", 1)
        assert not differences(answer_key(start, ops, {"pricing-agent", "ap-agent"}), await actual(s))
        assert (await s.engine.consistency()).ok


@pytest.mark.anyio
async def test_new_fault_while_another_rollback_is_in_flight(tmp_path):
    async with gateway_stack(tmp_path) as s:
        start = (await actual(s))["products"]
        first = ("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": "bad"}})
        later = [("ap-agent", "update_product", {"sku": "WB-02", "changes": {"description": "second fault"}}),
                 ("inventory-agent", "adjust_stock", {"sku": "WB-02", "delta": 4})]
        await s.call(*first)
        entered, resume = anyio.Event(), anyio.Event()
        real = s.upstream.call_tool

        async def paused(tool, args):
            if tool == "update_product" and args.get("sku") == "TS-03":
                entered.set()
                await resume.wait()
            return await real(tool, args)

        s.upstream.call_tool = paused
        with anyio.fail_after(10):
            async with anyio.create_task_group() as group:
                group.start_soon(s.engine.rollback, "pricing-agent", 1)
                await entered.wait()
                for op in later:
                    await s.call(*op)
                resume.set()
        s.upstream.call_tool = real
        await s.engine.rollback("ap-agent", 1)
        assert not differences(answer_key(start, [first, *later], {"pricing-agent", "ap-agent"}), await actual(s))
        assert (await s.engine.consistency()).ok


async def many(first: int, seeds: int) -> bool:
    clean = reported = 0
    failed: list[tuple[int, bool, list[str]]] = []
    for seed in range(first, first + seeds):
        for during in (False, True):
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
                try:
                    silent, told = await one(seed, Path(tmp), during=during)
                except Exception as exc:
                    while isinstance(exc, BaseExceptionGroup):
                        exc = exc.exceptions[0]
                    silent, told = [f"{type(exc).__name__}: {exc}"], []
            clean += not silent and not told
            reported += bool(told) and not silent
            if silent:
                failed.append((seed, during, silent))
    print(f"{2 * seeds} random days: {clean} exactly right, {reported} right except for something reported to a person, "
          f"{len(failed)} silently wrong")
    for seed, during, silent in failed[:10]:
        print(f"  seed {seed} during={during}: {silent[:3]}")
    return not failed


if __name__ == "__main__":
    logging.disable(logging.INFO)
    parser = argparse.ArgumentParser()
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--seeds", type=int, default=100)
    a = parser.parse_args()
    raise SystemExit(0 if anyio.run(many, a.first, a.seeds) else 1)
