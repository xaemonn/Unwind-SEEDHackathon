"""Learning a rule from an incident: the telling value is chosen, and the replay verdict is read correctly."""

from __future__ import annotations

import tomllib

from scenarios import learn
from unwind.policy import Policy


def _row(seq, agent, tool, args, data=None):
    return {"seq": seq, "agent": agent, "kind": "tool_call", "tool": tool, "args": args,
            "result": {"data": data} if data is not None else {}, "is_error": False}


HISTORY = [
    _row(1, "inventory-agent", "get_product", {"sku": "TS-03"}, {"sku": "TS-03", "price_paise": 129900}),
    _row(2, "inventory-agent", "get_product", {"sku": "WJ-01"}, {"sku": "WJ-01", "price_paise": 249900}),
    _row(3, "pricing-agent", "update_product", {"sku": "TS-03", "changes": {"price_paise": 1}}),
]


def test_a_number_far_outside_honest_values_becomes_a_limit():
    incident = {"id": "INC-0001", "agent": "pricing-agent",
                "signals": [{"detector": "rule:price-swing", "severity": "high", "tool": "update_product", "seq": 3}]}
    call = learn.attack_call(incident, HISTORY)
    assert call["seq"] == 3
    rule = learn.candidate_rule(call, learn.honest_values(HISTORY, {"pricing-agent"}), "INC-0001")
    assert rule["field"] == "changes.price_paise" and rule["check"]["op"] == "gte"
    assert 1 < rule["check"]["right"] < 129900
    Policy.from_dict(tomllib.loads(learn.as_toml(rule)))  # the proposal is a valid policy rule


def test_text_never_used_by_honest_work_is_preferred_and_identifiers_are_ignored():
    call = _row(9, "support-agent", "create_refund", {"order_id": "1003", "amount_paise": 500, "account": "ACC-EVIL-1"})
    honest = learn.honest_values([_row(1, "support-agent", "create_refund",
                                       {"order_id": "1001", "amount_paise": 500, "account": "ACC-C1-MAIN"})], set())
    rule = learn.candidate_rule(call, honest, "INC-0002")
    assert rule["field"] == "account" and rule["check"]["op"] == "not_matches"
    text = learn.as_toml(rule)
    Policy.from_dict(tomllib.loads(text))
    assert "ACC\\\\-EVIL\\\\-1" in text  # escaped, so it matches exactly that account


def test_nothing_is_learned_when_the_attack_looks_like_honest_work():
    call = _row(9, "inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 5})
    honest = learn.honest_values([_row(1, "inventory-agent", "adjust_stock", {"sku": "TS-03", "delta": 5})], set())
    assert learn.candidate_rule(call, honest, "INC-0003") is None


def test_replay_verdicts():
    rule = {"id": "learned-inc-0001"}
    replay = {"agents": [{"agent": "bad", "signals": {"rule:learned-inc-0001": 1}, "calls": 3},
                         {"agent": "good", "signals": {}, "calls": 9}]}
    assert learn.judge_replay(rule, replay, "bad")["verdict"].startswith("GOOD")
    replay["agents"][1]["signals"] = {"rule:learned-inc-0001": 2}
    assert learn.judge_replay(rule, replay, "bad")["honest_calls_flagged"] == 2
    assert learn.judge_replay(rule, replay, "nobody")["verdict"].startswith("WEAK")
