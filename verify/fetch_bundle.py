"""Download an incident bundle from a running Unwind judge endpoint and check it, in one step.

    python verify/fetch_bundle.py https://seed-production-75a76f39.up.railway.app/mcp [INC-0001] [--session judge-01]

Without an incident id it takes the newest incident that has been rolled back. The bundle is saved as
bundle-<id>.json, then checked by unwind_verify.py, which uses no Unwind code. (This fetcher needs the
`mcp` and `httpx` packages; the checker itself needs only `cryptography`.)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

sys.path.insert(0, str(Path(__file__).resolve().parent))
from unwind_verify import check_bundle  # noqa: E402


async def fetch(url: str, incident: str | None, session: str | None) -> dict:
    headers = {"X-Session": session} if session else None
    async with httpx.AsyncClient(timeout=60, headers=headers) as http, \
            streamable_http_client(url, http_client=http) as (r, w, _), ClientSession(r, w) as s:
        await s.initialize()
        if incident is None:
            alerts = (await s.call_tool("get_alerts", {})).structuredContent["alerts"]
            done = [a for a in alerts if a.get("rollback")]
            if not done:
                raise SystemExit("No incident has been rolled back yet. Run an attack first (simulate_attack).")
            incident = done[-1]["id"]
        result = await s.call_tool("get_incident_bundle", {"incident_id": incident})
        if result.isError:
            raise SystemExit(result.content[0].text)
        return result.structuredContent


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("url")
    p.add_argument("incident", nargs="?")
    p.add_argument("--session")
    p.add_argument("--fingerprint", help="journal key fingerprint you trust, from somewhere other than the bundle")
    a = p.parse_args()
    bundle = asyncio.run(fetch(a.url, a.incident, a.session))
    path = Path(f"bundle-{bundle['incident']['id']}.json")
    path.write_text(json.dumps(bundle, indent=1), encoding="utf-8")
    print(f"saved {path}\n")
    results = check_bundle(bundle, fingerprint=a.fingerprint)
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({detail})")
    passed = all(ok for _, ok, _ in results)
    print(f"\n{'VALID' if passed else 'INVALID'}: {sum(ok for _, ok, _ in results)} of {len(results)} checks passed")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
