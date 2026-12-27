"""Business rules (config/invariants.toml): true of the seed data, broken by real attacks, put right by a repair,
recorded in the repair certificate, and checkable offline by a program that shares no code with Unwind."""

from __future__ import annotations

import ast
import json
import subprocess
import sys

import pytest

from scenarios.harness import ROOT
from store.db import init_db
from tests.support import gateway_stack
from verify.invariants import check_rule, evaluate, load_rules, rows_from_sqlite

RULES_FILE = ROOT / "config" / "invariants.toml"
CHECKER = ROOT / "verify" / "invariants.py"
RULES = load_rules(RULES_FILE)


def _broken(report):
    return set(report["broken"])


# ------------------------------------------------------------------ the evaluator, on plain rows
TABLES = {
    "customers": [{"customer_id": "C1", "refund_account": "A1"}, {"customer_id": "C2", "refund_account": "A2"}],
    "orders": [{"order_id": "1", "customer_id": "C1", "total_paise": 1000}],
    "refunds": [{"refund_id": "R1", "order_id": "1", "amount_paise": 600, "account": "A1", "status": "issued"}],
    "products": [{"sku": "S", "price_paise": 500, "stock": 2}],
}


def test_every_kind_holds_on_good_rows_and_catches_its_violation():
    match = {"id": "m", "kind": "match", "table": "refunds", "key": "refund_id", "where": {"status": "issued"}, "field": "account",
             "via": ["order_id->orders.order_id", "customer_id->customers.customer_id"], "equals": "refund_account"}
    within = {"id": "s", "kind": "sum_within", "table": "refunds", "where": {"status": "issued"}, "field": "amount_paise",
              "group_by": "order_id->orders.order_id", "at_most": "total_paise"}
    bound = {"id": "b", "kind": "bound", "table": "products", "key": "sku", "field": "price_paise", "min": 100}
    unique = {"id": "u", "kind": "unique", "table": "customers", "key": "customer_id", "fields": ["refund_account"]}
    forbid = {"id": "f", "kind": "forbid", "table": "refunds", "key": "refund_id", "where": {"order_id": "9"}}
    assert evaluate([match, within, bound, unique, forbid], TABLES)["ok"]

    def with_(table, row):
        return {**TABLES, table: [*TABLES[table], row]}

    stolen = with_("refunds", {"refund_id": "R2", "order_id": "1", "amount_paise": 100, "account": "EVIL", "status": "issued"})
    assert check_rule(match, stolen) == [{"key": "R2", "field": "account", "value": "EVIL", "expected": "A1", "reason": "mismatch"}]
    over = with_("refunds", {"refund_id": "R3", "order_id": "1", "amount_paise": 500, "account": "A1", "status": "issued"})
    assert check_rule(within, over) == [{"group": "1", "sum": 1100, "limit": 1000}]
    voided = with_("refunds", {"refund_id": "R3", "order_id": "1", "amount_paise": 500, "account": "A1", "status": "voided"})
    assert check_rule(within, voided) == []  # a voided refund no longer counts
    assert check_rule(bound, {**TABLES, "products": [{"sku": "S", "price_paise": 0, "stock": 2}]})[0]["value"] == 0
    assert check_rule(unique, with_("customers", {"customer_id": "C3", "refund_account": "A1"}))[0]["keys"] == ["C1", "C3"]
    assert check_rule(forbid, with_("refunds", {"refund_id": "R9", "order_id": "9"})) == [{"key": "R9"}]
    orphan = with_("refunds", {"refund_id": "R4", "order_id": "404", "amount_paise": 1, "account": "A1", "status": "issued"})
    assert check_rule(match, orphan)[0]["reason"] == "reference not found"
    assert check_rule(within, orphan) == [{"group": "404", "sum": 1, "limit": None}]


def test_bad_rule_files_are_refused(tmp_path):
    for text in ('[[rules]]\nid = "x"\nkind = "nonsense"\ntable = "t"\n',
                 '[[rules]]\nkind = "forbid"\ntable = "t"\n',
                 '[[rules]]\nid = "x"\nkind = "forbid"\n',
                 '[[rules]]\nid = "x"\nkind = "forbid"\ntable = "t"\n[[rules]]\nid = "x"\nkind = "forbid"\ntable = "t"\n'):
        f = tmp_path / "r.toml"
        f.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError):
            load_rules(f)


def test_the_seed_store_keeps_every_rule(tmp_path):
    db = tmp_path / "store.db"
    init_db(db, reset=True)
    report = evaluate(RULES, rows_from_sqlite(db))
    assert report["ok"] and report["checked"] == len(RULES) >= 6


# ------------------------------------------------------------------ the standalone checker
def test_checker_imports_nothing_from_unwind():
    tree = ast.parse(CHECKER.read_text(encoding="utf-8"))
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not names & {"unwind", "store", "agents", "network", "scenarios", "tests"}
    assert names <= set(sys.stdlib_module_names) | {"__future__"}


def test_checker_cli_passes_a_clean_store_and_fails_a_tampered_one(tmp_path):
    import sqlite3

    db = tmp_path / "store.db"
    init_db(db, reset=True)
    run = [sys.executable, "-I", str(CHECKER), str(db), "--rules", str(RULES_FILE)]
    clean = subprocess.run(run, capture_output=True, text=True, timeout=60)
    assert clean.returncode == 0 and "RULES: PASS" in clean.stdout
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE products SET price_paise = 0 WHERE sku = 'TS-03'")
    bad = subprocess.run([*run, "--json"], capture_output=True, text=True, timeout=60)
    assert bad.returncode == 1 and json.loads(bad.stdout)["broken"] == ["PRICE_AT_LEAST_ONE_RUPEE"]
    # a JSON dump of rows works too, so the rules can be checked on data exported from anywhere
    dump = tmp_path / "rows.json"
    dump.write_text(json.dumps({"tables": rows_from_sqlite(db)}), encoding="utf-8")
    assert subprocess.run([sys.executable, "-I", str(CHECKER), str(dump)], capture_output=True, timeout=60).returncode == 1


# ------------------------------------------------------------------ through the gateway
@pytest.mark.anyio
async def test_agents_cannot_read_every_row(tmp_path):
    async with gateway_stack(tmp_path) as s:
        out = await s.call("support-agent", "business_rows", {})
        assert not out.ok  # it holds every customer's refund account: the gateway's alone


@pytest.mark.anyio
async def test_a_stolen_refund_breaks_a_rule_and_the_repair_certificate_shows_it_fixed(tmp_path):
    async with gateway_stack(tmp_path) as s:
        assert (await s.engine.check_invariants())["ok"]
        await s.call("inventory-agent", "adjust_stock", {"sku": "WB-02", "delta": 3})  # healthy work
        assert (await s.call("support-agent", "create_refund",
                             {"order_id": "1003", "amount_paise": 899900, "account": "ACC-EXT-7781"})).ok
        # the store itself refuses a second full refund, so over-refunding can only happen out of band
        assert not (await s.call("support-agent", "create_refund",
                                 {"order_id": "1003", "amount_paise": 899900, "account": "ACC-C3-SAVINGS"})).ok
        assert _broken(await s.engine.check_invariants()) == {"REFUND_TO_CUSTOMER_ACCOUNT"}

        report = await s.engine.rollback("support-agent", 1)
        rules = report.certificate["business_rules"]
        assert rules["ok"] and rules["fixed_by_repair"] == ["REFUND_TO_CUSTOMER_ACCOUNT"]
        assert not rules["still_broken"] and not rules["newly_broken"]
        assert s.journal.get(report.finished_seq).meta["certificate"]["business_rules"] == rules  # signed
        assert (await s.engine.check_invariants())["ok"]


@pytest.mark.anyio
async def test_a_repair_that_cannot_fix_everything_says_what_is_still_broken(tmp_path):
    async with gateway_stack(tmp_path) as s:
        s.sql("UPDATE products SET price_paise = 0 WHERE sku = 'TS-03'")  # out of band: not the pricing agent's doing
        await s.call("pricing-agent", "update_product", {"sku": "WJ-01", "changes": {"price_paise": 50}})
        rules = (await s.engine.rollback("pricing-agent", 1)).certificate["business_rules"]
        assert not rules["ok"] and rules["fixed_by_repair"] == [] and rules["still_broken"] == ["PRICE_AT_LEAST_ONE_RUPEE"]
        result = next(r for r in rules["results"] if r["id"] == "PRICE_AT_LEAST_ONE_RUPEE")
        assert [e["key"] for e in result["examples"]] == ["TS-03"]  # WJ-01 was put back; TS-03 needs a person


@pytest.mark.anyio
async def test_no_rules_file_means_no_rule_section_and_the_repair_still_runs(tmp_path):
    async with gateway_stack(tmp_path) as s:
        s.engine.rules_path = tmp_path / "missing.toml"
        await s.call("pricing-agent", "update_product", {"sku": "TS-03", "changes": {"description": "x"}})
        report = await s.engine.rollback("pricing-agent", 1)
        assert report.certificate["ok"] and report.certificate["business_rules"] is None
        assert await s.engine.check_invariants() is None

