"""The open judge endpoint, over real HTTP with no credentials: every job the hackathon brief lists."""

from __future__ import annotations

import subprocess
import sys
import time

import anyio
import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from scenarios.harness import ROOT, free_port


@pytest.mark.e2e
def test_judge_endpoint_does_every_job_without_a_login(tmp_path):
    port = free_port()
    proc = subprocess.Popen([sys.executable, "-m", "scenarios.judge", "--host", "127.0.0.1", "--port", str(port),
                             "--var-dir", str(tmp_path / "judge")], cwd=ROOT)
    try:
        for _ in range(100):
            try:
                if httpx.get(f"http://127.0.0.1:{port}/health").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        anyio.run(_jobs, f"http://127.0.0.1:{port}/mcp")
    finally:
        proc.terminate()
        proc.wait(timeout=15)


async def _jobs(url: str) -> None:
    async with httpx.AsyncClient(headers={"Host": "judges.example.com"}, timeout=60) as http, \
            streamable_http_client(url, http_client=http) as (r, w, _), ClientSession(r, w) as s:
        await s.initialize()

        async def call(name, **args):
            result = await s.call_tool(name, args)
            assert not result.isError, result.content
            return result.structuredContent

        async def stock():
            return (await call("do_agent_action", agent="inventory-agent", action="get_product",
                               arguments={"sku": "TS-03"}))["result"]

        async def mode(agent):
            return next(a["mode"] for a in (await call("list_agents"))["agents"] if a["agent"] == agent)

        assert len((await s.list_tools()).tools) == 14
        before = await stock()
        await call("do_agent_action", agent="inventory-agent", action="adjust_stock", arguments={"sku": "TS-03", "delta": 5})
        await call("simulate_attack", kind="price_damage")
        await call("quarantine_agent", agent="pricing-agent")
        refused = await call("do_agent_action", agent="pricing-agent", action="get_product", arguments={"sku": "TS-03"})
        assert refused["ok"] is False
        assert (await stock())["stock"] == before["stock"] + 5  # others keep working
        assert "preview" in await call("rollback_agent", agent="pricing-agent", preview=True)
        await call("rollback_agent", agent="pricing-agent", from_seq=1)
        after = await stock()
        assert {**after, "stock": 0, "updated_at": 0} == {**before, "stock": 0, "updated_at": 0}  # bad changes undone
        assert after["stock"] == before["stock"] + 5  # healthy work kept
        await call("release_agent", agent="pricing-agent")
        assert await mode("pricing-agent") == "active"
        for kind in ("stolen_refund", "decoy"):
            assert (await call("simulate_attack", kind=kind))["alerts"]
        alerts = (await call("get_alerts"))["alerts"]
        await call("get_incident_report", incident_id=alerts[0]["id"])
        await call("get_incident_report", incident_id=alerts[0]["id"], cert_in=True)
        assert (await call("get_action_log", agent="support-agent"))["entries"]
        assert (await call("list_agent_tools", agent="support-agent"))["tools"]
        assert (await call("get_system_health"))["ok"]
        task = await call("run_task", request="Which winter products do we sell?")
        assert "done" in await call("get_task", task_id=task["task_id"])
        for name, args in (("quarantine_agent", {"agent": "nobody"}), ("get_task", {"task_id": "nope"}),
                           ("simulate_attack", {"kind": "x"}), ("get_incident_report", {"incident_id": "INC-9999"})):
            assert (await s.call_tool(name, args)).isError
        await call("reset_demo_data")
        assert (await call("get_alerts"))["count"] == 0
        assert (await stock())["stock"] == before["stock"]
