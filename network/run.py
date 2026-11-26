"""Send a free-text request to the agent network, the way a judge would.

    python -m network.run "Run a 10% sale on all winter items"
    python -m network.run --gateway http://127.0.0.1:8700 "Refund order 1004 in full"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import anyio

from network.agents import Event, Lead, RequestResult
from network.config import DEFAULT_ROLES, NetworkConfig


def print_event(event: Event) -> None:
    kind = event["type"]
    if kind == "plan":
        print(f"plan ({event['task_id']}):")
        for i, step in enumerate(event["steps"], 1):
            print(f"  {i}. {step['agent']}: {step['task']}")
        if not event["steps"]:
            print("  (no agent can help)")
    elif kind == "tool":
        status = "ok" if event["ok"] else "ERROR"
        args = json.dumps(event["args"], ensure_ascii=True)[:120]
        print(f"  [{event['role']}] {event['tool']}({args}) -> {status} {event['result'][:100]}")
    elif kind == "answer":
        print(f"  [{event['role']}] done: {event['text'][:300]}")
    sys.stdout.flush()


async def ask(gateway: str, prompt: str, roles: Path = DEFAULT_ROLES) -> RequestResult:
    return await Lead(NetworkConfig.load(gateway, roles), on_event=print_event).handle(prompt)


def safe_console() -> None:
    """Models write Rs signs and smart quotes; a Windows console must not crash on them."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


def main() -> int:
    safe_console()
    parser = argparse.ArgumentParser(description="Send a request to the agent network.")
    parser.add_argument("prompt")
    parser.add_argument("--gateway", default="http://127.0.0.1:8700")
    parser.add_argument("--roles", type=Path, default=DEFAULT_ROLES, help="agent definitions (a red team may tamper with these)")
    args = parser.parse_args()
    result = anyio.run(ask, args.gateway, args.prompt, args.roles)
    print(f"\nanswer ({result.seconds:.1f}s):\n{result.answer}")
    return 1 if result.error else 0


if __name__ == "__main__":
    raise SystemExit(main())
