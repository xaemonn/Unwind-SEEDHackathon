"""Learn from an attack: turn one incident into a new detection rule, then test it on the whole history.

The rule is built from the one value in the attacking call that honest work never used:
  * text (an outside bank account, a strange email address, vandalised wording): the rule refuses that exact text
    in the same field from now on, so the same attack cannot work twice;
  * a number outside everything honest work has seen (a price of 1 paisa when real prices run to lakhs): the rule
    sets a limit halfway between the attack and the nearest honest value.
The candidate is then replayed with the policy what-if over every recorded call. A good rule fires on the
attacking agent and on nobody else. Nothing is applied: a person adds the rule to config/policy.toml.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

IDENTIFIERS = {"sku", "order_id", "id", "key", "task", "hold_id", "idempotency_key", "customer_id", "doc_id"}
MIN_TEXT = 4


def leaves(value: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """(dotted path, value) for every scalar inside a call's arguments or result."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v, path)
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield path, value


def honest_values(rows: list[dict[str, Any]], bad_agents: set[str]) -> dict[str, list[Any]]:
    """Every value honest work used or saw, by the last part of its field name (price_paise, account, to ...)."""
    seen: dict[str, list[Any]] = {}
    for r in rows:
        if r.get("kind") != "tool_call" or r.get("agent") in bad_agents or r.get("is_error"):
            continue
        result = r.get("result") or {}
        for source in (r.get("args") or {}, result.get("data") if isinstance(result, dict) else None):
            for path, v in leaves(source):
                seen.setdefault(path.rsplit(".", 1)[-1], []).append(v)
    return seen


def attack_call(incident: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The agent's call behind the strongest signal (signals are logged just before or after their call)."""
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    signals = sorted((s for s in incident["signals"] if s.get("tool") and s.get("detector") != "operator"),
                     key=lambda s: (-order.get(s["severity"], 0), s.get("seq") or 0))
    calls = [r for r in rows if r.get("kind") == "tool_call" and r.get("agent") == incident["agent"]]
    for s in signals:
        anchor = s.get("entry_seq") or s.get("seq") or 0
        near = [r for r in calls if r["tool"] == s["tool"]]
        after = [r for r in near if r["seq"] >= anchor]
        if after or near:
            return (after or near[-1:])[0]
    return None


def candidate_rule(call: dict[str, Any], honest: dict[str, list[Any]], incident_id: str) -> dict[str, Any] | None:
    """The most telling value in the attacking call, as a rule. Text beats numbers: it names the attacker."""
    texts, numbers = [], []
    for path, v in leaves(call.get("args") or {}):
        name = path.rsplit(".", 1)[-1]
        if name in IDENTIFIERS:
            continue
        seen = honest.get(name, [])
        if isinstance(v, str) and len(v.strip()) >= MIN_TEXT and v not in seen:
            texts.append((path, v))
        elif isinstance(v, (int, float)):
            numeric = [x for x in seen if isinstance(x, (int, float)) and not isinstance(x, bool)]
            if numeric and (v < min(numeric) or v > max(numeric)):
                numbers.append((path, v, numeric))
    rule_id = f"learned-{incident_id.lower()}"
    if texts:
        path, v = texts[0]
        return {"id": rule_id, "tool": call["tool"], "severity": "high", "field": path,
                "description": f"Learned from {incident_id}: {path} may not be {v!r} again.",
                "when": f"{{args.{path}}}",
                "check": {"left": f"{{args.{path}}}", "op": "not_matches", "right": re.escape(v)},
                "why": f"{v!r} in {path} was never used by honest work"}
    if numbers:
        path, v, numeric = numbers[0]
        low = v < min(numeric)
        edge = min(numeric) if low else max(numeric)
        limit = int((v + edge) / 2) if isinstance(v, int) and isinstance(edge, int) else (v + edge) / 2
        return {"id": rule_id, "tool": call["tool"], "severity": "high", "field": path,
                "description": f"Learned from {incident_id}: {path} must be {'at least' if low else 'at most'} {limit}.",
                "when": f"{{args.{path}}}",
                "check": {"left": f"{{args.{path}}}", "op": "gte" if low else "lte", "right": limit},
                "why": f"{v} is {'below' if low else 'above'} every honest value seen ({min(numeric)} to {max(numeric)})"}
    return None


def as_toml(rule: dict[str, Any]) -> str:
    check = rule["check"]
    right = json.dumps(check["right"])
    return (f'\n[[rules]]\nid = "{rule["id"]}"\ntool = "{rule["tool"]}"\nseverity = "{rule["severity"]}"\n'
            f'description = {json.dumps(rule["description"])}\nwhen = "{rule["when"]}"\n'
            f'check = {{ left = "{check["left"]}", op = "{check["op"]}", right = {right} }}\n')


def judge_replay(rule: dict[str, Any], replay: dict[str, Any], attacker: str) -> dict[str, Any]:
    """Read the what-if replay for this one rule: who it fires on."""
    detector = f"rule:{rule['id']}"
    fired = {a["agent"]: a["signals"].get(detector, 0) for a in replay["agents"] if a["signals"].get(detector)}
    false_alarms = {a: n for a, n in fired.items() if a != attacker}
    catches = fired.get(attacker, 0) > 0
    verdict = ("GOOD: catches the attack and flags no honest work" if catches and not false_alarms else
               "NOISY: catches the attack but also flags honest work" if catches else
               "WEAK: would not have caught this attack")
    return {"catches_the_attack": catches, "attacker_calls_flagged": fired.get(attacker, 0),
            "honest_calls_flagged": sum(false_alarms.values()), "honest_agents_flagged": sorted(false_alarms),
            "verdict": verdict}
