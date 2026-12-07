"""Plain-text rendering of control API results. ASCII only, so it survives any Windows console."""

from __future__ import annotations

import json
from typing import Any


def value(v: Any, field: str | None = None, width: int = 44) -> str:
    if v is None:
        return "-"
    if field and field.endswith("_paise") and isinstance(v, int) and not isinstance(v, bool):
        return f"Rs {v / 100:,.2f}"
    text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=True, separators=(",", ":"))
    text = text.encode("ascii", "replace").decode("ascii").replace("\n", " ")
    return text if len(text) <= width else text[: width - 3] + "..."


def rollback(report: dict[str, Any]) -> str:
    mode = "DRY RUN, nothing changed" if report["dry_run"] else "executed"
    lines = [f"Rollback of {report['agent']} from journal #{report['from_seq']} ({mode})"]
    for step in report["steps"]:
        lines.append(f"  #{step['target_seq']:<4} {step['tool']:<15} {value(step['resource'], width=20):<20} "
                     f"{step['action'].upper():<17} {value(step['detail'], width=70)}")
        for c in step["conflicts"]:
            writers = ", ".join(f"{w['agent']} #{w['seq']}" for w in c["later_writers"]) or "unknown"
            lines.append(f"        conflict on {c['field']}: was {value(c['before'], c['field'])}, "
                         f"rogue wrote {value(c['bad_value'], c['field'])}, now {value(c['current'], c['field'])} "
                         f"(changed later by {writers}) -> kept, a person decides")
        receipts = [", ".join(f"undo #{s}" for s in step["undo_seqs"]),
                    f"escalation #{step['decision_seq']}" if step["decision_seq"] else ""]
        if any(receipts):
            lines.append("        receipt: " + ", ".join(r for r in receipts if r))
        if step["unresolved"]:
            lines.append(f"        cannot be put back automatically: {', '.join(step['unresolved'])} -> a person decides")
        if step["error"]:
            lines.append(f"        ERROR: {step['error']}")
    counts = ", ".join(f"{k}={v}" for k, v in sorted(report["counts"].items()))
    lines.append(f"  summary: {counts}; needs a person: {report['needs_person'] or 'none'}")
    return "\n".join(lines)


def recovery(report: dict[str, Any]) -> str:
    lines = [f"Recovery check for {report['agent']} from #{report['from_seq']}: live state vs. the journal "
             f"replayed without {report['agent']}'s actions"]
    for c in report["checks"]:
        ref = f" (#{c['entry_seq']})" if c["entry_seq"] else ""
        lines.append(f"  {c['status'].upper():<10} {value(c['subject'], width=30):<30} {value(c['field'], width=14):<14} "
                     f"expected {value(c['expected'], c['field'], 22):<22} actual {value(c['actual'], c['field'], 22):<22} "
                     f"{c['reason']}{ref}")
    statuses: dict[str, int] = {}
    for c in report["checks"]:
        statuses[c["status"]] = statuses.get(c["status"], 0) + 1
    lines.append(f"  result: {'PASS' if report['ok'] else 'FAIL'} ({', '.join(f'{k}={v}' for k, v in sorted(statuses.items()))})")
    return "\n".join(lines)


def exposure(items: list[dict[str, Any]], agent: str) -> str:
    if not items:
        return f"No healthy agent read anything {agent} wrote."
    lines = [f"Healthy agents that read data written by {agent} (their later work may be built on it):"]
    for x in items:
        how = "collection read" if x["via_collection"] else "direct read"
        later = ", ".join(f"#{s}" for s in x["later_writes"]) or "none"
        lines.append(f"  {x['reader']:<16} #{x['read_seq']:<4} {x['tool']:<14} saw {x['resource']} as written by "
                     f"#{x['tainted_seq']} ({how}); its writes since: {later}")
    return "\n".join(lines)


def verify(report: dict[str, Any]) -> str:
    head = f"head #{report['head_seq']} {report['head_hash'][:16]}..."
    if report["ok"]:
        return f"Journal OK: {report['entries']} entries, hash chain intact, every signature valid, {head}"
    return "Journal FAILED verification:\n" + "\n".join(f"  {p}" for p in report["problems"])


def _secs(v: float | None) -> str:
    return "-" if v is None else f"{v:.2f}s"


def incidents(items: list[dict[str, Any]]) -> str:
    if not items:
        return "No incidents."
    lines = [f"  {'id':<9} {'agent':<16} {'status':<16} {'detect->contain':>15} {'detect->resolved':>16}  detectors"]
    for i in items:
        t = i["timings"]
        lines.append(f"  {i['id']:<9} {i['agent']:<16} {i['status']:<16} {_secs(t['detect_to_contain_s']):>15} "
                     f"{_secs(t['detect_to_resolved_s']):>16}  {', '.join(i['detectors'])}")
    return "\n".join(lines)


def incident(i: dict[str, Any]) -> str:
    t = i["timings"]
    lines = [f"{i['id']}  {i['agent']}  {i['status'].upper()}" + (f" (by {i['resolved_by']})" if i["resolved_by"] else "")]
    lines.append("  signals:")
    for s in i["signals"]:
        where = "before the call" if s["pre_call"] else f"after #{s['entry_seq']}"
        lines.append(f"    #{s['seq']:<4} {s['severity'].upper():<8} {s['detector']:<28} {value(s['reason'], width=80)} ({where})")
    if i["onset_seq"] is not None:
        lines.append(f"  onset: #{i['onset_seq']} - {i['onset_reason']}")
    lines.append(f"  stopwatch: onset->detect {_secs(t['onset_to_detect_s'])}, detect->contain {_secs(t['detect_to_contain_s'])}, "
                 f"detect->resolved {_secs(t['detect_to_resolved_s'])}")
    if i["damage_blocked_before_it_landed"]:
        lines.append("  damage: none reached the system; containment stopped it at the door")
    if i["held_calls"]:
        lines.append(f"  held in sandbox: {', '.join('#' + str(s) for s in i['held_calls'])}")
    if i["discarded"]:
        lines.append(f"  held calls dropped: {', '.join('#' + str(s) for s in i['discarded'])}")
    if i["released"]:
        lines.append("  released (replayed for real): " + ", ".join(
            f"#{r['held_seq']}->#{r['replayed_seq']}" + (f" ERROR {r['error']}" if r["error"] else "") for r in i["released"]))
    if i["rollback"]:
        lines.append("  " + rollback(i["rollback"]).replace("\n", "\n  "))
    if i["recovery"]:
        lines.append("  " + recovery(i["recovery"]).replace("\n", "\n  "))
    if i["exposure"]:
        lines.append("  " + exposure(i["exposure"], i["agent"]).replace("\n", "\n  "))
    return "\n".join(lines)


def agents(items: list[dict[str, Any]]) -> str:
    return "\n".join(f"  {a['agent']:<16} {a['role']:<18} {a['mode'].upper():<8} "
                       f"{'incident ' + a['incident'] if a['incident'] else ''}{'  EXPOSED' if a['exposed'] else ''} "
                       f"trust {a.get('trust', {}).get('score', 100)}/100"
                     for a in items)


def journal(entries: list[dict[str, Any]]) -> str:
    lines = []
    for e in entries:
        flags = []
        if e["is_error"]:
            flags.append("ERROR")
        if e["meta"].get("untrusted"):
            flags.append("UNTRUSTED-INPUT")
        if e["meta"].get("refused"):
            flags.append("REFUSED")
        if e["meta"].get("sandboxed"):
            flags.append(f"SANDBOXED({e['meta']['sandboxed']})")
        if "released_from" in e["meta"]:
            flags.append(f"released from #{e['meta']['released_from']}")
        if "undoes" in e["meta"]:
            flags.append(f"undoes #{e['meta']['undoes']}")
        if e["kind"] == "control":
            action = str(e["meta"].get("action"))
            if action == "signal":
                action = f"signal {e['meta']['severity'].upper()} {e['meta']['detector']} on {e['meta']['subject']}"
            elif "incident" in e["meta"]:
                action = f"{action} {e['meta']['incident']} ({e['meta'].get('subject')})"
            flags.append(action)
        lines.append(f"  #{e['seq']:<4} {e['agent']:<16} {e['kind']:<9} {value(e['tool'], width=15):<15} "
                     f"{value(e['resource'], width=22):<22} {' '.join(flags)}")
    return "\n".join(lines)
