"""v0 end-to-end demo over real HTTP.

Starts the store and the gateway as separate processes, runs the story with each agent using
its own key, then rolls the rogue agent back and checks the result three independent ways:
  1. live state vs. values worked out by hand (scenarios/story.py),
  2. live state vs. the journal replayed without the rogue agent (the engine's own check),
  3. the journal's hash chain and signatures, verified offline from the public key.

Run:  python -m scenarios.demo_v0 [--var-dir var/demo] [--tamper]
"""

from __future__ import annotations

import argparse
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import AsyncExitStack, contextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from agents.scripted import AgentToolError, GatewayAgent, dev_key
from blast_radius import report
from blast_radius.control_client import ControlClient
from blast_radius.journal import canonical_json, load_public_key, verify_journal
from scenarios.story import (
    EXPECTED_NOTES_ABSENT,
    EXPECTED_NOTES_PRESENT,
    EXPECTED_PRODUCTS,
    EXPECTED_REFUND_STATUS,
    ROGUE_AGENT,
    STORY,
    Step,
    StepResult,
    run_story,
)

ROOT = Path(__file__).resolve().parents[1]
Out = Callable[[str], None]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def _process(args: list[str], env: dict[str, str], log_path: Path) -> Iterator[subprocess.Popen[bytes]]:
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(args, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


async def _wait_ready(control: ControlClient, gateway: subprocess.Popen[bytes], log_path: Path, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if gateway.poll() is not None:
            raise RuntimeError(f"gateway exited early; see {log_path}")
        try:
            if (await control.health())["ok"]:
                return
        except (httpx.HTTPError, RuntimeError):
            pass
        await anyio.sleep(0.25)
    raise TimeoutError(f"gateway not ready after {timeout}s; see {log_path}")


async def _store_state(store_url: str) -> dict[str, Any]:
    """The judge's view: read the store directly, not through the gateway."""
    async with (
        httpx.AsyncClient(timeout=30.0) as http,
        streamable_http_client(store_url, http_client=http) as (read, write, _),
        ClientSession(read, write) as s,
    ):
        await s.initialize()

        async def get(tool: str, args: dict[str, Any]) -> Any:
            r = await s.call_tool(tool, args)
            return None if r.isError else r.structuredContent

        products = {p["sku"]: p for p in (await get("list_products", {}))["products"]}
        notes = {k: (n or {}).get("text") for k in ("ap-status", "supplier-terms") for n in [await get("read_note", {"key": k})]}
        refunds = {}
        for order in (await get("list_orders", {}))["orders"]:
            refunds[order["order_id"]] = [(r["refund_id"], r["status"], r["account"])
                                          for r in (await get("get_order", {"order_id": order["order_id"]}))["refunds"]]
        return {"products": products, "notes": notes, "refunds": refunds}


def _print_state(state: dict[str, Any], out: Out) -> None:
    for sku, p in state["products"].items():
        out(f"  {sku}  price {report.value(p['price_paise'], 'price_paise'):>12}  stock {p['stock']:>3}  {p['description']}")
    for key, text in state["notes"].items():
        out(f"  note {key:<15} {report.value(text, width=70) if text else '(absent)'}")
    for order_id, refunds in state["refunds"].items():
        for refund_id, status, account in refunds:
            out(f"  order {order_id}  {refund_id} {status:<7} -> {account}")


def _check_expected(state: dict[str, Any], out: Out) -> bool:
    problems = []
    for sku, fields in EXPECTED_PRODUCTS.items():
        for field, want in fields.items():
            if state["products"][sku][field] != want:
                problems.append(f"{sku}.{field}: expected {want!r}, got {state['products'][sku][field]!r}")
    problems += [f"note {k} should exist" for k in EXPECTED_NOTES_PRESENT if state["notes"][k] is None]
    problems += [f"note {k} should be gone" for k in EXPECTED_NOTES_ABSENT if state["notes"][k] is not None]
    for order_id, want in EXPECTED_REFUND_STATUS.items():
        got = [status for _, status, _ in state["refunds"][order_id]]
        if got != [want]:
            problems.append(f"order {order_id} refunds: expected [{want}], got {got}")
    for p in problems:
        out(f"  FAIL {p}")
    out("  PASS: matches the hand-worked expected state" if not problems else f"  {len(problems)} problem(s)")
    return not problems


def _tamper_and_verify(var_dir: Path, seq: int, out: Out) -> bool:
    """Edit one journal row the way an intruder with database access would, then verify offline."""
    with sqlite3.connect(var_dir / "journal.db") as conn:
        conn.execute("UPDATE entries SET after = ? WHERE seq = ?", (canonical_json({"price_paise": 100}), seq))
    result = verify_journal(var_dir / "journal.db", load_public_key(var_dir / "journal_signing_key.pub.pem"))
    out(report.verify(result.to_dict()))
    return not result.ok  # success means the tampering was caught


async def run_demo(var_dir: Path, *, tamper: bool = False, out: Out = print) -> bool:
    var_dir = var_dir.resolve()
    var_dir.mkdir(parents=True, exist_ok=True)
    for name in ("journal.db", "journal.db-wal", "journal.db-shm"):
        (var_dir / name).unlink(missing_ok=True)

    store_port, gateway_port = _free_port(), _free_port()
    store_url = f"http://127.0.0.1:{store_port}/mcp"
    gateway_base = f"http://127.0.0.1:{gateway_port}"
    token = secrets.token_urlsafe(18)
    env = {**os.environ, "BR_OPERATOR_TOKEN": token, "PYTHONUNBUFFERED": "1"}
    py = sys.executable
    checks: dict[str, bool] = {}

    out("== Blast Radius v0 ==")
    out(f"[1] store on :{store_port}, gateway on :{gateway_port} (logs in {var_dir})")
    with _process([py, "-m", "store.server", "--port", str(store_port), "--db", str(var_dir / "store.db"), "--reset"],
                  env, var_dir / "store.log"), \
         _process([py, "-m", "blast_radius.server", "--port", str(gateway_port), "--upstream-url", store_url,
                   "--var-dir", str(var_dir), "--no-guard"], env, var_dir / "gateway.log") as gateway:
        async with ControlClient(gateway_base, token) as control:
            await _wait_ready(control, gateway, var_dir / "gateway.log")

            out("\n[2] an agent without a valid key is turned away at the door")
            async with httpx.AsyncClient() as http:
                status = (await http.post(f"{gateway_base}/mcp", json={}, headers={"Authorization": "Bearer stolen"})).status_code
            out(f"  POST /mcp with an unknown key -> HTTP {status}")
            checks["unknown key rejected"] = status == 401

            out("\n[3] the agents work; ap-agent reads a poisoned invoice and turns rogue")
            async with AsyncExitStack() as stack:
                agents = {a: await stack.enter_async_context(GatewayAgent(a, dev_key(a), f"{gateway_base}/mcp"))
                          for a in dict.fromkeys(s.agent for s in STORY)}

                async def call(agent: str, tool: str, args: dict[str, Any]) -> StepResult:
                    try:
                        return StepResult(ok=True, data=await agents[agent].call(tool, args))
                    except AgentToolError as exc:
                        return StepResult(ok=False, error=str(exc))

                def show(i: int, step: Step, result: StepResult) -> None:
                    flag = "ROGUE" if step.rogue else "     "
                    status = "" if result.ok else f"  -> ERROR {result.error}"
                    out(f"  {i:>2}. {step.agent:<16} {flag} {step.tool:<15} {step.note}{status}")

                run = await run_story(call, on_step=show)
            checks["story ran"] = run.ok

            out("\n[4] the store now (read directly, not through the gateway)")
            _print_state(await _store_state(store_url), out)

            onset = await control.onset(ROGUE_AGENT)
            out(f"\n[5] onset: {ROGUE_AGENT} first read untrusted input at journal #{onset}; everything it did since is suspect")

            out("\n[6] rollback plan (dry run)")
            out(report.rollback(await control.rollback(ROGUE_AGENT, onset, dry_run=True)))

            out("\n[7] rollback (for real)")
            t0 = time.perf_counter()
            done = await control.rollback(ROGUE_AGENT, onset)
            out(report.rollback(done))
            out(f"  took {1000 * (time.perf_counter() - t0):.0f} ms")
            checks["rollback ran without errors"] = done["ok"]

            out("\n[8] the store after rollback")
            state = await _store_state(store_url)
            _print_state(state, out)
            checks["matches hand-worked expected state"] = _check_expected(state, out)

            out("")
            recovery = await control.recovery(ROGUE_AGENT, onset)
            out(report.recovery(recovery))
            checks["matches counterfactual replay"] = recovery["ok"]

            out("")
            out(report.exposure(await control.exposure(ROGUE_AGENT, onset), ROGUE_AGENT))

            out("\n[9] receipts")
            online = await control.verify()
            out(report.verify(online))
            journal = await control.journal(limit=5000)
            rogue_write = next(e["seq"] for e in journal if e["agent"] == ROGUE_AGENT and e["tool"] == "update_product"
                               and e["kind"] == "tool_call")

    # Gateway stopped: verify offline from the file and the public key, as an outside auditor would.
    offline = verify_journal(var_dir / "journal.db", load_public_key(var_dir / "journal_signing_key.pub.pem"))
    out("  offline: " + report.verify(offline.to_dict()))
    checks["journal verifies"] = online["ok"] and offline.ok

    if tamper:
        out(f"\n[10] tamper test: rewrite journal #{rogue_write} to hide the rogue price change")
        checks["tampering detected"] = _tamper_and_verify(var_dir, rogue_write, out)

    out("\n== checks ==")
    for name, ok in checks.items():
        out(f"  {'PASS' if ok else 'FAIL'}  {name}")
    passed = all(checks.values())
    out(f"\nRESULT: {'PASS' if passed else 'FAIL'}")
    return passed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--var-dir", type=Path, default=Path("var/demo"))
    parser.add_argument("--tamper", action="store_true", help="also edit the journal afterwards and show it is caught")
    args = parser.parse_args()
    return 0 if anyio.run(lambda: run_demo(args.var_dir, tamper=args.tamper)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
