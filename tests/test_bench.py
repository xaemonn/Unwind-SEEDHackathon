"""The benchmark itself: a few seeds of each part, so the published numbers come from code that is tested."""

from __future__ import annotations

import pytest

from scenarios import bench

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("seed", range(3))
async def test_recovery_strategies_are_run_and_scored(tmp_path, seed):
    run = await bench.recovery_run(seed, tmp_path)
    assert run["unwind"]["damage_left"] == 0 and run["unwind"]["healthy_lost"] == 0 and run["unwind_consistency_ok"]
    assert run["stop_only"]["damage_left"] > 0 and run["stop_only"]["healthy_lost"] == 0  # stopping alone leaves damage
    assert run["backup"]["healthy_lost"] + run["backup"]["damage_left"] > 0  # a backup loses work or keeps damage


@pytest.mark.parametrize("attack", bench.ATTACKS, ids=[a.name for a in bench.ATTACKS])
async def test_each_attack_is_caught_held_and_undone(tmp_path, attack):
    run = await bench.attack_run(attack, 1, tmp_path)
    assert run["caught"] and run["held"] and run["damage_undone"], run
    assert not run["others_work_lost"] and not run["false_holds"], run


async def test_honest_work_raises_no_alarm(tmp_path):
    run = await bench.honest_run(7, tmp_path, 60)
    assert run["alerts"] == 0 and run["refused"] == 0 and run["store_matches_answer_key"], run


def test_answer_key_shares_no_code_with_unwind():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(bench))
    top = {n.module.split(".")[0] for n in tree.body if isinstance(n, ast.ImportFrom) and n.module}
    assert "unwind" not in top  # the scorer imports Unwind only inside the AI part, never for the answer key


def test_summary_counts_runs():
    results = {"recovery": [{"error": "x"}], "attacks": [{"attack": "a", "error": "x"}], "false_alarms": []}
    out = bench.summarise(results)
    assert out["attacks"]["a"]["errors"] == 1 and out["false_alarms"]["runs"] == 0


def test_results_page_is_written_from_the_numbers():
    summary = bench.summarise({"recovery": [], "attacks": [], "false_alarms": [
        {"seed": 1, "calls": 60, "alerts": 0, "held_agents": [], "why": [], "refused": 0,
         "store_matches_answer_key": True, "early_warnings": 0}]})
    page = bench.render(summary, {"ran_at": "now", "commit": "abc", "command": "x", "seconds": 1, "python": "3",
                                  "first_seed": 1000})
    assert "**0 alerts**" in page and "held-out seeds" in page
