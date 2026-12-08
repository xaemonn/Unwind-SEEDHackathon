"""The standalone checker agrees with Unwind on good receipts, rejects tampering, and shares no code with Unwind."""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys

from scenarios.harness import ROOT
from scenarios.judge import compare_strategies, risk_of
from unwind.journal import Journal, JournalSigner, key_fingerprint
from unwind.receipts import verify_receipt
from verify.unwind_verify import check

VERIFIER = ROOT / "verify" / "unwind_verify.py"


def _receipt(tmp_path):
    signer = JournalSigner.load_or_create(tmp_path / "key.pem")
    journal = Journal(tmp_path / "journal.db", signer)
    try:
        for n in range(4):
            journal.append(agent="agent", kind="tool_call", args={"n": n, "name": "café"}, meta={"ts_note": 1.5})
        return journal.receipt(2), key_fingerprint(signer.public_key)
    finally:
        journal.close()


def _ok(results):
    return all(ok for _, ok, _ in results)


def test_agrees_with_unwind_and_rejects_every_kind_of_tampering(tmp_path):
    receipt, trusted = _receipt(tmp_path)
    assert verify_receipt(receipt, expected_fingerprint=trusted)
    assert _ok(check(receipt, fingerprint=trusted, head=receipt["head_hash"]))

    changed = copy.deepcopy(receipt)
    changed["entry"]["args"]["n"] = 99
    assert not _ok(check(changed)) and not verify_receipt(changed, expected_fingerprint=trusted)
    dropped = copy.deepcopy(receipt)
    dropped["proof"].pop(0)
    assert not _ok(check(dropped))
    forged = copy.deepcopy(receipt)
    forged["entry"]["sig"] = "00" * 64
    assert not _ok(check(forged))
    assert not _ok(check(receipt, fingerprint="0" * 16))
    assert not _ok(check(receipt, head="wrong"))
    assert not _ok(check({"public_key": "not a key"}))


def test_runs_as_a_command_with_a_clear_exit_code(tmp_path):
    receipt, trusted = _receipt(tmp_path)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(receipt), encoding="utf-8")
    run = subprocess.run([sys.executable, str(VERIFIER), str(good), "--fingerprint", trusted],
                         capture_output=True, text=True, cwd=tmp_path)
    assert run.returncode == 0 and "VALID" in run.stdout
    receipt["entry"]["args"]["n"] = 7
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(receipt), encoding="utf-8")
    run = subprocess.run([sys.executable, str(VERIFIER), str(bad)], capture_output=True, text=True, cwd=tmp_path)
    assert run.returncode == 1 and "INVALID" in run.stdout


def test_imports_nothing_from_unwind():
    tree = ast.parse(VERIFIER.read_text(encoding="utf-8"))
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not names & {"unwind", "scenarios", "store", "network", "agents"}


def test_strategy_comparison_counts_downstream_damage_and_healthy_work():
    rows = [
        {"seq": 1, "agent": "inventory-agent", "kind": "tool_call", "effect": "write", "meta": {"changed": True}},
        {"seq": 2, "agent": "pricing-agent", "kind": "tool_call", "effect": "write", "meta": {"changed": True}},
        {"seq": 3, "agent": "support-agent", "kind": "tool_call", "effect": "read", "meta": {}},
        {"seq": 4, "agent": "support-agent", "kind": "tool_call", "effect": "write", "meta": {"changed": True}},
        {"seq": 5, "agent": "inventory-agent", "kind": "tool_call", "effect": "write", "meta": {"changed": True}},
        {"seq": 6, "agent": "unwind", "kind": "control", "effect": None, "meta": {}},
        {"seq": 7, "agent": "inventory-agent", "kind": "tool_call", "effect": "write", "is_error": True, "meta": {"changed": True}},
    ]
    out = compare_strategies("pricing-agent", 2, [{"target_seq": 2}], [], [{"later_writes": [4]}], rows)
    by = {s["name"]: s for s in out["strategies"]}
    assert by["stop the agent only"]["wrong_changes_left"] == 2       # its change and the one built on it
    assert by["restore a backup from before the fault"]["healthy_changes_lost"] == 1  # seq 5 only
    assert by["Unwind"] == {**by["Unwind"], "wrong_changes_left": 0, "healthy_changes_lost": 0, "downstream_changes_repaired": 1}


def test_risky_actions_are_classified():
    assert risk_of({"tool": "update_product", "args": {"sku": "A", "changes": {"price_paise": 1}}})[0] == "price_change"
    assert risk_of({"tool": "create_refund", "args": {"amount_paise": 5}})[0] == "money_out"
    assert risk_of({"tool": "refund_all", "args": {}})[0] == "delete_or_bulk"
    assert risk_of({"tool": "adjust_stock", "args": {"delta": 3}}) is None
    assert risk_of({"agent": "out-of-band", "tool": None})[0] == "outside_the_gateway"
