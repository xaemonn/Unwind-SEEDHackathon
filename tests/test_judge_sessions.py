from __future__ import annotations

import asyncio

import pytest

from scenarios.judge_sessions import SessionPool


def test_agent_workers_do_not_inherit_store_operator_or_provider_keys():
    from scenarios.judge import worker_environment
    env = {"PATH": "keep", "BR_UPSTREAM_TOKEN": "secret", "STORE_API_KEY": "secret",
           "BR_OPERATOR_TOKEN": "secret", "BR_OPERATOR_ALICE_TOKEN": "secret", "GROQ_API_KEY": "secret",
           "GEMINI_API_KEY": "secret", "BR_AGENT_KEY_SUPPORT_AGENT": "own-key"}
    assert worker_environment(env) == {"PATH": "keep", "BR_AGENT_KEY_SUPPORT_AGENT": "own-key"}


class FakeSystem:
    def __init__(self, path):
        self.var_dir = path
        self.lock = asyncio.Lock()
        self.attack_lock = asyncio.Lock()
        self.running_jobs = set()
        self.stopped = False

    async def start(self):
        pass

    async def stop(self):
        self.stopped = True

    async def refresh_jobs(self):
        pass


@pytest.mark.anyio
async def test_sessions_isolate_instances_and_evict_only_idle_lru(tmp_path):
    initial = FakeSystem(tmp_path)
    pool = SessionPool(initial)
    first = await pool.acquire("first")
    await pool.release("first")
    assert await pool.acquire("first") is first
    await pool.release("first")
    second = await pool.acquire("second")
    third = await pool.acquire("third")
    fourth = await pool.acquire("fourth")
    assert initial.stopped
    assert len({s.var_dir for s in (first, second, third, fourth)}) == 4
    first.running_jobs.add("pending")
    with pytest.raises(RuntimeError, match="busy"):
        await pool.acquire("fifth")
    first.running_jobs.clear()
    await pool.acquire("fifth")
    assert first.stopped and len(pool.instances) == 4
    await pool.close()
