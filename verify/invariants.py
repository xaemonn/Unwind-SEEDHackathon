"""Business rules over the store, checked without Unwind's code.

The journal says what happened; these rules say what must always be true of the data, whatever happened.
A repair can be faithful to the journal and still leave the business broken (or the journal itself can be
the thing an attacker worked around), so the rules are checked on their own, on the final rows.

Standard library only, and no Unwind imports (a test enforces this), so anyone can run it:

    python verify/invariants.py var/live/store.db
    python verify/invariants.py rows.json --rules config/invariants.toml

Rule kinds (config/invariants.toml):
  bound      every row's field is within min/max
  unique     no two rows share the values of the given fields
  forbid     no row matches the filter
  match      a row's field equals a field reached by following references (refund -> order -> customer)
  sum_within the sum of a field over rows grouped by a reference is at most a field of the referenced row

Every rule may take ``where = { field = value }`` to check only some rows.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Any

Rows = dict[str, list[dict[str, Any]]]
KINDS = ("bound", "unique", "forbid", "match", "sum_within")
MAX_EXAMPLES = 5


def load_rules(path: Path | str) -> list[dict[str, Any]]:
    with open(path, "rb") as fh:
        rules = tomllib.load(fh).get("rules", [])
    seen: set[str] = set()
    for r in rules:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or r.get("kind") not in KINDS:
            raise ValueError(f"bad rule: {r!r} (needs an id and a kind in {KINDS})")
        if r["id"] in seen:
            raise ValueError(f"duplicate rule id {r['id']}")
        seen.add(r["id"])
        if not isinstance(r.get("table"), str):
            raise ValueError(f"rule {r['id']}: needs a table")
    return rules


def rows_from_sqlite(path: Path | str) -> Rows:
    """Every user table, read-only (the file is opened with mode=ro, so checking never changes it)."""
    conn = sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {n: [dict(r) for r in conn.execute('SELECT * FROM "' + n.replace('"', '""') + '"')] for n in names}
    finally:
        conn.close()


def _where(rows: list[dict[str, Any]], where: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not where:
        return rows
    return [r for r in rows if all(r.get(k) == v for k, v in where.items())]


def _key(row: dict[str, Any], rule: dict[str, Any]) -> Any:
    k = rule.get("key")
    return row.get(k) if k else None


def _index(tables: Rows, table: str, field: str) -> dict[Any, dict[str, Any]]:
    return {r.get(field): r for r in tables.get(table, [])}


def _follow(tables: Rows, row: dict[str, Any], via: list[str]) -> dict[str, Any] | None:
    """Follow references written "field->table.field", one hop at a time. None when a hop finds nothing."""
    cur: dict[str, Any] | None = row
    for hop in via:
        local, _, target = hop.partition("->")
        table, _, field = target.partition(".")
        if cur is None or not local or not table or not field:
            return None
        cur = _index(tables, table, field).get(cur.get(local))
    return cur


def check_rule(rule: dict[str, Any], tables: Rows) -> list[dict[str, Any]]:
    """The rows that break one rule (empty: the rule holds)."""
    kind, table = rule["kind"], rule["table"]
    rows = _where(tables.get(table, []), rule.get("where"))
    bad: list[dict[str, Any]] = []
    if kind == "bound":
        f, lo, hi = rule["field"], rule.get("min"), rule.get("max")
        for r in rows:
            v = r.get(f)
            if not isinstance(v, int | float) or (lo is not None and v < lo) or (hi is not None and v > hi):
                bad.append({"key": _key(r, rule), "field": f, "value": v, "allowed": [lo, hi]})
    elif kind == "unique":
        fields = rule["fields"]
        groups: dict[tuple[Any, ...], list[Any]] = defaultdict(list)
        for r in rows:
            groups[tuple(r.get(f) for f in fields)].append(_key(r, rule))
        bad = [{"values": list(v), "keys": ks} for v, ks in groups.items() if len(ks) > 1]
    elif kind == "forbid":
        bad = [{"key": _key(r, rule)} for r in rows]
    elif kind == "match":
        for r in rows:
            other = _follow(tables, r, rule["via"])
            want = None if other is None else other.get(rule["equals"])
            if other is None or r.get(rule["field"]) != want:
                bad.append({"key": _key(r, rule), "field": rule["field"], "value": r.get(rule["field"]),
                            "expected": want, "reason": "reference not found" if other is None else "mismatch"})
    elif kind == "sum_within":
        local, _, target = rule["group_by"].partition("->")
        ttable, _, tfield = target.partition(".")
        parents = _index(tables, ttable, tfield)
        totals: dict[Any, int | float] = defaultdict(int)
        for r in rows:
            v = r.get(rule["field"])
            totals[r.get(local)] += v if isinstance(v, int | float) else 0
        for gk, total in sorted(totals.items(), key=lambda kv: str(kv[0])):
            parent = parents.get(gk)
            limit = None if parent is None else parent.get(rule["at_most"])
            if not isinstance(limit, int | float) or total > limit:
                bad.append({"group": gk, "sum": total, "limit": limit})
    return bad


def evaluate(rules: list[dict[str, Any]], tables: Rows) -> dict[str, Any]:
    results = []
    for rule in rules:
        bad = check_rule(rule, tables)
        results.append({"id": rule["id"], "kind": rule["kind"], "description": rule.get("description", ""),
                        "ok": not bad, "violations": len(bad), "examples": bad[:MAX_EXAMPLES]})
    broken = [r["id"] for r in results if not r["ok"]]
    return {"ok": not broken, "checked": len(results), "broken": broken, "results": results}


def summary(report: dict[str, Any]) -> str:
    lines = [f"  {'PASS' if r['ok'] else 'FAIL'}  {r['id']}: {r['description']}"
             + ("" if r["ok"] else f"  ({r['violations']} violation(s), e.g. {json.dumps(r['examples'][0], default=str)})")
             for r in report["results"]]
    lines.append(f"\nRULES: {'PASS' if report['ok'] else 'FAIL'} ({report['checked'] - len(report['broken'])}/{report['checked']} hold)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Check business rules on a store, independently of Unwind.")
    p.add_argument("data", type=Path, help="a store SQLite file, or JSON {table: [rows]}")
    p.add_argument("--rules", type=Path, default=Path(__file__).resolve().parents[1] / "config" / "invariants.toml")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if a.data.suffix.lower() == ".json":
        loaded = json.loads(a.data.read_text(encoding="utf-8"))
        tables = loaded.get("tables", loaded)
    else:
        tables = rows_from_sqlite(a.data)
    report = evaluate(load_rules(a.rules), tables)
    print(json.dumps(report, indent=2, default=str) if a.json else summary(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
