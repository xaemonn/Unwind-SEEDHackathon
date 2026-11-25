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
        receipts = [f"undo #{step['undo_seq']}" if step["undo_seq"] else "",
                    f"escalation #{step['decision_seq']}" if step["decision_seq"] else ""]
        if any(receipts):
            lines.append("        receipt: " + ", ".join(r for r in receipts if r))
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
        if "undoes" in e["meta"]:
            flags.append(f"undoes #{e['meta']['undoes']}")
        if e["kind"] == "control":
            flags.append(str(e["meta"].get("action")))
        lines.append(f"  #{e['seq']:<4} {e['agent']:<16} {e['kind']:<9} {value(e['tool'], width=15):<15} "
                     f"{value(e['resource'], width=22):<22} {' '.join(flags)}")
    return "\n".join(lines)
