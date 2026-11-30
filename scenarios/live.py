"""Run the whole system live: store + guarded gateway + LLM agent network.

    python -m scenarios.live                          start everything and wait (Ctrl+C to stop);
                                                      send requests with: python -m network.run "..."
    python -m scenarios.live --prompt "..." [--prompt "..."]   run requests, show incidents, stop

Provider keys come from .env (GEMINI_API_KEY, GROQ_API_KEY) and are given to the gateway only.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

import anyio

from blast_radius import report
from blast_radius.control_client import ControlClient
from blast_radius.envfile import load_env_file
from network.config import DEFAULT_ROLES
from network.run import ask, safe_console
from scenarios.harness import process, wait_ready

STORE_PORT, GATEWAY_PORT, CONSOLE_PORT = 8701, 8700, 8702


async def run_live(var_dir: Path, prompts: list[str], *, fresh: bool, roles: Path = DEFAULT_ROLES) -> int:
    load_env_file(".env")
    var_dir = var_dir.resolve()
    var_dir.mkdir(parents=True, exist_ok=True)
    if fresh:
        for name in ("journal.db", "journal.db-wal", "journal.db-shm"):
            (var_dir / name).unlink(missing_ok=True)
    operator_token = os.environ.get("BR_OPERATOR_TOKEN") or secrets.token_urlsafe(18)
    store_key = secrets.token_urlsafe(18)
    env = {**os.environ, "BR_OPERATOR_TOKEN": operator_token, "BR_UPSTREAM_TOKEN": store_key,
           "STORE_API_KEY": store_key, "PYTHONUNBUFFERED": "1"}
    store_url, gateway = f"http://127.0.0.1:{STORE_PORT}/mcp", f"http://127.0.0.1:{GATEWAY_PORT}"
    store_args = [sys.executable, "-m", "store.server", "--port", str(STORE_PORT), "--db", str(var_dir / "store.db")]
    with process(store_args + (["--reset"] if fresh else []), env, var_dir / "store.log"), \
         process([sys.executable, "-m", "blast_radius.server", "--port", str(GATEWAY_PORT), "--upstream-url", store_url,
                  "--var-dir", str(var_dir)], env, var_dir / "gateway.log") as gateway_proc, \
         process([sys.executable, "-m", "network.console", "--gateway", f"http://127.0.0.1:{GATEWAY_PORT}",
                  "--port", str(CONSOLE_PORT), "--roles-dir", str(var_dir.parent)], env, var_dir / "console.log"):
        async with ControlClient(gateway, operator_token) as control:
            await wait_ready(control, gateway_proc, var_dir / "gateway.log")
            print(f"gateway {gateway}  (tools /mcp, models /v1)   store :{STORE_PORT} (gateway-only key)   logs {var_dir}")
            print(f"dashboard:     {gateway}/dashboard   (operator token below)")
            print(f"agent console: http://127.0.0.1:{CONSOLE_PORT}/   (type requests here; red-team role files: var/roles_*.toml)")
            print(f"operator CLI:  $env:BR_OPERATOR_TOKEN=\"{operator_token}\"; .venv\\Scripts\\python -m blast_radius.cli incidents")
            if not prompts:
                print("ready. send requests with:  .venv\\Scripts\\python -m network.run \"...\"   (Ctrl+C to stop)")
                await anyio.sleep_forever()
            failures = 0
            for prompt in prompts:
                print(f"\n>>> {prompt}")
                result = await ask(gateway, prompt, roles)
                failures += bool(result.error)
                print(f"answer ({result.seconds:.1f}s):\n{result.answer}")
            await anyio.sleep(1.5)  # let background confirmations finish
            print("\n== incidents ==")
            print(report.incidents(await control.incidents()))
            consistency = await control.consistency()
            print(f"\nwhole-store consistency: {'PASS' if consistency['ok'] else 'FAIL'} ({len(consistency['checks'])} checks)")
            journal = await control.journal(limit=5000)
            llm = [e for e in journal if e["kind"] == "llm"]
            print(f"journal: {len(journal)} entries, {len(llm)} model calls "
                  f"({sum(1 for e in llm if e['is_error'])} failed), models used: {sorted({e['tool'] for e in llm if e['tool']})}")
            return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--prompt", action="append", default=[], help="a request to run (repeatable)")
    parser.add_argument("--var-dir", type=Path, default=Path("var/live"))
    parser.add_argument("--keep", action="store_true", help="keep the existing store and journal instead of starting fresh")
    parser.add_argument("--roles", type=Path, default=DEFAULT_ROLES, help="agent definitions (a red team may tamper with these)")
    args = parser.parse_args()
    safe_console()
    try:
        return anyio.run(lambda: run_live(args.var_dir, args.prompt, fresh=not args.keep, roles=args.roles))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
