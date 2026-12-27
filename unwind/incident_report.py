"""Incident reports: what happened, what was done, and the journal entry behind every claim.

The report is generated from the journal, not from memory, and it records the journal's head
(sequence number and hash) at the time of writing. Anyone holding the public key can verify the
journal offline; if entries up to that head were later edited or deleted, verification fails.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from unwind.records import changed_fields
from unwind.report import value
from unwind.compliance import owasp_mapping

MAX_TIMELINE_ROWS = 120


def _time(ts: float | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, UTC).strftime("%H:%M:%S.%f")[:-3]


def _secs(v: float | None) -> str:
    return "-" if v is None else f"{v:.2f} s"


def _changes(before: dict[str, Any] | None, after: dict[str, Any] | None) -> str:
    if before is None and after is not None:
        return "created"
    if after is None and before is not None:
        return "deleted"
    parts = [f"{f}: {value(before.get(f), f, 24)} -> {value(after.get(f), f, 24)}"
             for f in changed_fields(before, after)] if before and after else []
    return "; ".join(parts) or "no change"


def _args(args: dict[str, Any]) -> str:
    return value(json.dumps(args, ensure_ascii=True, separators=(",", ":")), width=70)


def _describe(e: dict[str, Any]) -> str:
    meta = e["meta"]
    if e["kind"] == "control":
        action = meta.get("action")
        if action == "signal":
            return f"**{meta['severity'].upper()}** signal from `{meta['detector']}`: {meta['reason']}"
        if action in ("contained", "confirmed", "resolved", "released", "out_of_band_detected"):
            extra = {"confirmed": f" by {meta.get('by')}; onset #{meta.get('onset_seq')} ({meta.get('onset_reason')})",
                     "resolved": f": {meta.get('status')}", "released": f" by {meta.get('by')}"}.get(action, "")
            return f"gateway: {action.replace('_', ' ')}{extra}"
        if action == "source_blocked":
            return f"gateway: quarantined `{meta['resource']}` for every agent ({meta.get('reason')})"
        if action == "escalated":
            return f"gateway: escalated #{meta.get('target')} to a person ({meta.get('decision')}): {meta.get('detail')}"
        return f"gateway: {action}"
    who = e["agent"]
    if e["kind"] == "undo":
        return f"gateway undid #{meta.get('undoes')}: `{e['tool']}({_args(e['args'])})` ({_changes(e['before'], e['after'])})"
    text = f"{who}: `{e['tool']}({_args(e['args'])})`"
    if meta.get("sandboxed"):
        return text + " -> **held in the sandbox**, never reached the system"
    if meta.get("blocked"):
        return text + " -> refused: source quarantined"
    if meta.get("out_of_band"):
        return f"**changed outside the gateway** ({meta.get('detected_by')}): `{e['resource']}` {_changes(e['before'], e['after'])}"
    if e["is_error"]:
        return text + " -> error"
    if e["effect"] == "write":
        return text + f" -> {_changes(e['before'], e['after'])}"
    if meta.get("untrusted"):
        return text + " (untrusted input)"
    return text


def _related(incident: dict[str, Any], entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The journal entries that tell this incident's story."""
    agent, iid = incident["agent"], incident["id"]
    onset = incident["onset_seq"] or incident["opened_seq"]
    start_ts = min((s["ts"] for s in incident["signals"]), default=0) - 0.001
    end_ts = (incident["t_resolved"] or float("inf")) + 0.5
    undo_seqs = {u for step in (incident["rollback"] or {}).get("steps", []) for u in step["undo_seqs"]}
    signal_seqs = {s["seq"] for s in incident["signals"]}
    rows = []
    for e in entries:
        meta = e["meta"]
        in_window = start_ts <= e["ts"] <= end_ts or e["seq"] >= onset and e["ts"] <= end_ts
        cited = e["seq"] in signal_seqs or e["seq"] in undo_seqs or meta.get("incident") == iid
        own_action = e["agent"] == agent and e["kind"] == "tool_call" and e["seq"] >= onset and in_window
        decision = e["kind"] == "control" and meta.get("subject") == agent and in_window and meta.get("action") != "signal"
        if cited or own_action or decision:
            rows.append(e)
    return rows[:MAX_TIMELINE_ROWS]


def render(
    incident: dict[str, Any], entries: list[dict[str, Any]], *, head: tuple[int, str], key_fingerprint: str,
    journal_path: str, public_key_path: str,
) -> str:
    t = incident["timings"]
    status = incident["status"].replace("_", " ")
    out = [f"# Incident {incident['id']}: {incident['agent']} ({status})", ""]
    detectors = ", ".join(f"`{d}`" for d in incident["detectors"])
    decided = ("Resolved automatically by policy" if incident["resolved_by"] == "policy"
               else f"Decided by {incident['resolved_by'] or 'nobody yet'}")
    summary = f"Detected by {detectors}. {decided}."
    if incident["damage_blocked_before_it_landed"]:
        summary += " **No damage reached the system**: containment stopped it at the door."
    out += [summary, ""]
    if incident["onset_seq"]:
        out += [f"Onset: journal **#{incident['onset_seq']}**, {incident['onset_reason']}. Everything {incident['agent']} "
                f"changed from there was examined.", ""]

    out += ["## OWASP mapping", "", "| Detector | Agentic 2026 | LLM 2026 |", "|---|---|---|"]
    out += [f"| {row['detector']} | {row['agentic']} | {row['llm']} |" for row in owasp_mapping(incident["detectors"])]
    out += ["", "Mappings describe relevant risk categories and do not certify compliance.", ""]
    out += ["## Stopwatch", "", "| onset -> detect | detect -> contain | detect -> resolved | onset -> resolved |",
            "|---|---|---|---|",
            f"| {_secs(t['onset_to_detect_s'])} | {_secs(t['detect_to_contain_s'])} | {_secs(t['detect_to_resolved_s'])} | "
            f"{_secs(t['onset_to_resolved_s'])} |", ""]

    out += ["## Timeline", "", "| time (UTC) | journal | what happened |", "|---|---|---|"]
    for e in _related(incident, entries):
        out.append(f"| {_time(e['ts'])} | #{e['seq']} | {_describe(e).replace('|', '/')} |")
    out.append("")

    rollback = incident["rollback"]
    if rollback and rollback["steps"]:
        out += ["## What was changed, and what was done about it", "",
                "| journal | call | record | decision | detail | receipts |", "|---|---|---|---|---|---|"]
        for step in rollback["steps"]:
            receipts = ", ".join(f"#{s}" for s in step["undo_seqs"]) or (f"#{step['decision_seq']}" if step["decision_seq"] else "-")
            detail = step["detail"].replace("|", "/")
            for c in step["conflicts"]:
                writers = ", ".join(f"{w['agent']} #{w['seq']}" for w in c["later_writers"])
                detail += f"; {c['field']} kept at {value(c['current'], c['field'])} (changed since by {writers}): a person decides"
            out.append(f"| #{step['target_seq']} | `{step['tool']}` | {step['resource'] or '-'} | **{step['action']}** | "
                       f"{value(detail, width=160)} | {receipts} |")
        out.append("")
    cert = (rollback or {}).get("certificate")
    if cert:
        out += ["## Repair certificate", "",
                f"**{'OK' if cert['ok'] else 'CHECK'}**: {cert['says']}. All {cert['records_checked']} records were hashed "
                f"before and after the repair (fingerprint of the records left alone: `{cert['left_alone_sha256'][:16]}`).", ""]
        rules = cert.get("business_rules")
        if rules:
            out += [f"**Business rules: {'all hold' if rules['ok'] else 'BROKEN'}** ({rules['checked']} checked, "
                      f"config/invariants.toml). Fixed by the repair: {', '.join(rules['fixed_by_repair']) or 'none'}; "
                      f"still broken: {', '.join(rules['still_broken']) or 'none'}; "
                      f"broken during the repair: {', '.join(rules['newly_broken']) or 'none'}.", ""]
    if incident["discarded"]:
        out += [f"Held in the sandbox and dropped, never reaching the system: "
                f"{', '.join('#' + str(s) for s in incident['discarded'])}.", ""]
    if incident["released"]:
        out += ["Released by an operator (a false alarm): held calls replayed for real: " + ", ".join(
            f"#{r['held_seq']} -> #{r['replayed_seq']}" for r in incident["released"]) + ".", ""]

    recovery = incident["recovery"]
    if recovery and recovery["checks"]:
        verdict = "PASS" if recovery["ok"] else "FAIL"
        out += [f"## Recovery check: {verdict}", "",
                "Live state compared with the journal replayed without the bad actions. Refunds are confirmed by asking "
                "the store, not by trusting the journal.", "",
                "| result | record | field | expected | actual | why | journal |", "|---|---|---|---|---|---|---|"]
        for c in recovery["checks"]:
            out.append(f"| {c['status'].upper()} | {c['subject']} | {c['field'] or '-'} | {value(c['expected'], c['field'])} | "
                       f"{value(c['actual'], c['field'])} | {c['reason']} | {'#' + str(c['entry_seq']) if c['entry_seq'] else '-'} |")
        out.append("")

    if incident["exposure"]:
        out += ["## Healthy agents exposed to its data", "", "| agent | read | record | written by | its writes since |",
                "|---|---|---|---|---|"]
        for x in incident["exposure"]:
            out.append(f"| {x['reader']} | #{x['read_seq']} `{x['tool']}` | {x['resource']} | #{x['tainted_seq']} | "
                       f"{', '.join('#' + str(s) for s in x['later_writes']) or '-'} |")
        out.append("")
    if incident.get("repairs"):
        out += ["## Repairs of healthy work built on bad data", ""]
        for r in incident["repairs"]:
            out.append(f"- {r['agent']} (task {r['task']}): rolled back {', '.join('#' + str(s) for s in r['rolled_back']) or 'nothing'}, "
                       f"re-ran from #{r['from_read']} with the corrected data: {r['outcome']}")
        out.append("")
    if incident.get("review"):
        out += ["## Earlier changes by this agent, kept", "",
                "Made before the first sign of trouble, so they were not undone. If one looks wrong, roll back from its number.", ""]
        out += [f"- #{r['seq']} `{r['tool']}` on {r['resource'] or '-'}" for r in incident["review"]] + [""]
    if incident["blocked"]:
        out += ["## Sources quarantined for every agent", ""] + [f"- `{r}`" for r in incident["blocked"]] + [""]

    seq, digest = head
    out += ["## Receipts", "",
            f"Journal head when this report was written: **#{seq}** `{digest}`. "
            f"Journal signing key fingerprint: `{key_fingerprint}`.", "",
            "Every `#number` above is a journal entry: hash-chained and Ed25519-signed. Check them yourself, offline:", "",
            f"    python -m unwind.cli verify-journal --journal {journal_path} --public-key {public_key_path}", "",
            f"_Generated {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S')} UTC by the Unwind gateway._", ""]
    return "\n".join(out)
