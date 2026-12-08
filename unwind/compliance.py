"""India compliance: CERT-In incident reporting drafts and least-privilege reviews.

CERT-In Directions of 28 April 2022 (section 70B(6) of the IT Act) require the incident types in
Annexure I to be reported within 6 hours of *noticing* them, and logs to be kept for 180 days.
Item (xx) of Annexure I covers attacks or suspicious activity affecting AI and ML systems.
CERT-In's critical alert of 16 October 2026 on autonomous AI agents added: least-privilege
access for in-house AI agents, logs for at least 180 days, and treating the environment as
compromised until it is forensically cleared.

The gateway already holds everything a report needs: when the incident was noticed (to the
millisecond), what was touched, what reached the system, and signed logs. This module turns an
incident into a draft report and reviews each agent's privileges against what it actually used.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from unwind.records import changed_fields
from unwind.report import value

IST = timezone(timedelta(hours=5, minutes=30), "IST")
REPORTING_WINDOW = timedelta(hours=6)
LOG_RETENTION_DAYS = 180

# Annexure I, CERT-In Directions 28.04.2022 (verbatim wording).
ANNEXURE_I = {
    "ii": "Compromise of critical systems/information",
    "iii": "Unauthorised access of IT systems/data",
    "x": "Attacks on Application such as E-Governance, E-Commerce etc.",
    "xi": "Data Breach",
    "xiv": "Attacks or incident affecting Digital Payment systems",
    "xx": "Attacks or malicious/ suspicious activities affecting systems/ servers/software/ applications related to "
          "Artificial Intelligence and Machine Learning",
}
PAYMENT_TOOLS = {"create_refund", "void_refund", "refund_all"}
DATA_TOOLS = {"export_customer_data"}

# Applicability mapping maintained against the published 2026 lists.
# https://genai.owasp.org/top-10-for-agentic-applications-2026/
# https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md
OWASP_DETECTORS = {
    "injection": ("ASI01", "LLM01:2026"),
    "allowlist": ("ASI03", "LLM03:2026"),
    "honeypot": ("ASI02", "LLM03:2026"),
    "tripwire": ("ASI02", "LLM03:2026"),
    "canary": ("ASI02", "LLM02:2026"),
    "exposure": ("ASI01", "LLM02:2026"),
    "payment_text": ("ASI02", "LLM03:2026"),
    "operator": ("ASI10", "LLM06:2026"),
    "budget": ("ASI02", "LLM06:2026"),
    "irreversible": ("ASI02", "LLM06:2026"),
    "rate": ("ASI02", "LLM06:2026"),
    "egress": ("ASI02", "LLM02:2026"),
    "integrity": ("ASI06", "LLM05:2026"),
    "offline-tamper": ("ASI06", "LLM05:2026"),
    "tool_pin": ("ASI04", "LLM04:2026"),
    "text_volume": ("ASI02", "LLM03:2026"),
    "duplicate": ("ASI02", "LLM03:2026"),
    "drift": ("ASI02", "LLM03:2026"),
    "rule": ("ASI02", "LLM03:2026"),
}


def owasp_mapping(detectors: list[str]) -> list[dict[str, str]]:
    rows = []
    for detector in sorted(set(detectors)):
        agentic, llm = OWASP_DETECTORS.get(detector.split(":", 1)[0], ("ASI02", "LLM03:2026"))
        rows.append({"detector": detector, "agentic": agentic, "llm": llm})
    return rows


def trust_scores(entries: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Display-only history score. Formula and counts are returned for inspection."""
    counts: dict[str, dict[str, int]] = {}
    for entry in entries:
        meta = entry.get("meta", {})
        agent = meta.get("subject") if entry["kind"] == "control" else entry["agent"]
        if not agent or agent in ("unwind", "out-of-band"):
            continue
        row = counts.setdefault(agent, {"clean": 0, "signals": 0, "incidents": 0})
        if entry["kind"] == "tool_call" and not entry["is_error"] and not meta.get("sandboxed"):
            row["clean"] += 1
        if meta.get("action") == "signal":
            row["signals"] += 1
        if meta.get("action") == "contained":
            row["incidents"] += 1
    for row in counts.values():
        row["score"] = round(100 * (row["clean"] + 1) / (row["clean"] + 1 + 5 * row["signals"] + 20 * row["incidents"]))
    return counts


def _ist(ts: float | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, IST).strftime("%d %b %Y, %H:%M:%S IST")


def deadline(incident: dict[str, Any]) -> float:
    """CERT-In's clock starts when the incident is noticed: the first signal."""
    return incident["t_first_signal"] + REPORTING_WINDOW.total_seconds()


def classify(incident: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Annexure I categories that apply, each with the reason, most specific last."""
    detectors = set(incident["detectors"])
    tools = {s["tool"] for s in incident["signals"] if s.get("tool")}
    tools |= {step["tool"] for step in (incident["rollback"] or {}).get("steps", [])}
    out = [("xx", ANNEXURE_I["xx"], "an autonomous AI agent acted outside its mandate"
            if incident["agent"] != "out-of-band" else "data used by AI agents was altered outside the agent gateway")]
    if incident["agent"] == "out-of-band" or "integrity" in detectors:
        out.append(("iii", ANNEXURE_I["iii"], "records were changed without going through the gateway"))
        out.append(("ii", ANNEXURE_I["ii"], "integrity of business records was compromised"))
    if detectors & {"allowlist", "honeypot", "tripwire", "canary"}:
        out.append(("iii", ANNEXURE_I["iii"], "the agent attempted tools or records it was not authorised to use"))
    resources = {s["resource"] for s in (incident["rollback"] or {}).get("steps", []) if s.get("resource")}
    money = any(r.startswith(("refund:", "order:")) for r in resources)
    if tools & PAYMENT_TOOLS or money or "budget" in detectors or any(d.startswith("rule:refund") for d in detectors):
        out.append(("xiv", ANNEXURE_I["xiv"], "refunds or payments were attempted or altered"))
    if tools & DATA_TOOLS:
        out.append(("xi", ANNEXURE_I["xi"], "bulk export of customer data was attempted"))
    out.append(("x", ANNEXURE_I["x"], "the affected application is an e-commerce store"))
    seen: set[str] = set()
    return [c for c in out if not (c[0] in seen or seen.add(c[0]))]


def cert_in_draft(
    incident: dict[str, Any], entries_by_seq: dict[int, dict[str, Any]], *, head: tuple[int, str], key_fingerprint: str,
    org: dict[str, str] | None = None, now: float | None = None,
) -> str:
    """A draft incident report in the information CERT-In asks for. Placeholders are marked [..]."""
    org = org or {}
    now = now if now is not None else datetime.now(IST).timestamp()
    due = deadline(incident)
    left = due - now
    clock = (f"**{int(left // 3600)} h {int(left % 3600 // 60)} min left**" if left > 0
             else f"**overdue by {int(-left // 3600)} h {int(-left % 3600 // 60)} min**")
    rollback = incident["rollback"] or {"steps": []}
    landed = [s for s in rollback["steps"] if s["action"] not in ("already_undone", "already_reverted")]
    affected = sorted({s["resource"] for s in rollback["steps"] if s["resource"]} |
                      {s["evidence"]["resource"] for s in incident["signals"] if s["evidence"].get("resource")})
    held = incident["discarded"] + [r["held_seq"] for r in incident["released"]]

    lines = [
        f"# Draft report to CERT-In: incident {incident['id']}",
        "",
        "Prepared automatically by the Unwind gateway from its signed journal. Review, complete the [bracketed] "
        "fields and send to incident@cert-in.org.in (or the CERT-In portal). Under the Directions an initial report "
        "with the information available is acceptable; details can follow.",
        "",
        "## Reporting clock",
        "",
        f"- Incident noticed: **{_ist(incident['t_first_signal'])}** (first signal, journal #{incident['signals'][0]['seq']})",
        f"- Report due within 6 hours, by: **{_ist(due)}**: {clock}",
        "",
        "## 1. Reporting organisation (point of contact)",
        "",
        "| field | value |", "|---|---|",
    ]
    for field in ("Name", "Designation", "Organisation Name", "Office Address", "Email ID", "Mobile No.", "Office Phone"):
        lines.append(f"| {field} | {org.get(field, '[' + field.lower() + ']')} |")
    lines += [
        "",
        "## 2. Type of incident (Annexure I)",
        "",
        "| item | category | why |", "|---|---|---|",
        *[f"| ({k}) | {name} | {why} |" for k, name, why in classify(incident)],
        "",
        "## 3. Time of occurrence and detection",
        "",
        f"- Earliest suspicious action (onset): {_ist(incident['t_onset'])}"
        + (f", journal #{incident['onset_seq']} ({incident['onset_reason']})" if incident["onset_seq"] else ""),
        f"- Detected: {_ist(incident['t_first_signal'])}",
        (f"- Contained (agent isolated in a sandbox): {_ist(incident['t_contained'])}" if incident["agent"] != "out-of-band"
         else f"- Repair started (tampered records put back): {_ist(incident['t_contained'])}"),
        f"- Resolved: {_ist(incident['t_resolved'])} ({incident['status'].replace('_', ' ')})",
        "",
        "## 4. Affected systems and data",
        "",
        f"- System: e-commerce store backend, reached by AI agents only through the Unwind gateway. "
        f"Agent involved: `{incident['agent']}`.",
        f"- Records involved: {', '.join(f'`{r}`' for r in affected) or 'none'}",
        "",
        "## 5. Symptoms observed",
        "",
        *[f"- {_ist(s['ts'])}: {s['severity'].upper()} `{s['detector']}`: {s['reason']} (journal #{s['seq']})"
          for s in incident["signals"]],
        "",
        "## 6. Impact",
        "",
    ]
    if incident["damage_blocked_before_it_landed"]:
        lines.append("- **No change reached the system.** The agent was contained before its harmful call was forwarded.")
    for step in landed:
        target = entries_by_seq.get(step["target_seq"], {})
        change = ""
        if target.get("before") is not None or target.get("after") is not None:
            fields = changed_fields(target.get("before"), target.get("after"))
            change = ", ".join(f"{f} {value((target.get('before') or {}).get(f), f, 20)} -> "
                               f"{value((target.get('after') or {}).get(f), f, 20)}" for f in fields)
        lines.append(f"- Journal #{step['target_seq']}: `{step['tool']}` on {step['resource'] or '-'}"
                     f"{': ' + change if change else ''}. Response: **{step['action']}**"
                     f"{' (receipt #' + ', #'.join(map(str, step['undo_seqs'])) + ')' if step['undo_seqs'] else ''}.")
    if held:
        lines.append(f"- Calls held in the sandbox and never executed: {', '.join('#' + str(s) for s in held)}.")
    if incident["exposure"]:
        lines.append(f"- Other agents exposed to the affected data: {', '.join(sorted({x['reader'] for x in incident['exposure']}))}.")
    lines += [
        "",
        "## 7. Actions taken",
        "",
        ("- The agent was isolated (forked into a sandbox) without stopping the other agents." if incident["agent"] != "out-of-band"
         else "- The tampered records were detected by the gateway's integrity watcher and put back automatically."),
        f"- Its changes since the onset were reversed selectively: {len([s for s in landed if s['undo_seqs']])} reversal(s); "
        f"{len(rollback.get('needs_person', []))} item(s) escalated to a person.",
    ]
    if incident["blocked"]:
        lines.append(f"- Sources carrying injected instructions were quarantined for all agents: "
                     f"{', '.join('`' + b + '`' for b in incident['blocked'])}.")
    if incident.get("repairs"):
        lines.append(f"- Healthy work built on affected data was re-run: {len(incident['repairs'])} repair(s).")
    if incident["recovery"]:
        lines.append(f"- Recovery verified against the live system: **{'PASS' if incident['recovery']['ok'] else 'FAIL'}** "
                     f"({len(incident['recovery']['checks'])} checks).")
    lines += [
        "- Per CERT-In's alert of 16 Oct 2026, the agent stays quarantined until reinstated by an operator, and the "
        "environment is treated as compromised until reviewed.",
        "",
        "## 8. Logs and evidence",
        "",
        f"- Append-only journal, hash-chained and Ed25519-signed; head at drafting time **#{head[0]}** `{head[1]}`; "
        f"signing key fingerprint `{key_fingerprint}`.",
        f"- Every agent tool call and model call is logged with the agent's identity. Retention: entries are never "
        f"deleted (the Directions require at least {LOG_RETENTION_DAYS} days).",
        "- Timestamps are taken from the gateway host's clock; the Directions require synchronisation with NIC/NPL NTP "
        "servers [confirm the host's NTP source].",
        f"- The full incident report (`unwind.cli report {incident['id']}`) cites the journal entry behind each statement.",
        "",
        f"_Draft generated {_ist(now)}._",
    ]
    return "\n".join(lines) + "\n"


def privilege_review(
    agents: dict[str, frozenset[str] | None], entries: list[dict[str, Any]], *, now: float, days: int = 30,
) -> list[dict[str, Any]]:
    """Least privilege, from evidence: tools each agent may use but never did, and tools it reached for without the grant."""
    since = now - days * 86400
    used: dict[str, set[str]] = defaultdict(set)
    refused: dict[str, set[str]] = defaultdict(set)
    for e in entries:
        if e["kind"] != "tool_call" or e["ts"] < since or not e.get("tool"):
            continue
        used[e["agent"]].add(e["tool"])
    for e in entries:
        meta = e.get("meta", {})
        if e["kind"] == "control" and meta.get("action") == "signal" and meta.get("detector") == "allowlist" and e["ts"] >= since:
            refused[meta.get("subject", "")].add(e.get("tool") or "")
    review = []
    for agent, granted in sorted(agents.items()):
        granted_set = set(granted or [])
        unused = sorted(granted_set - used[agent]) if granted is not None else []
        review.append({
            "agent": agent, "granted": sorted(granted_set) if granted is not None else None, "used": sorted(used[agent]),
            "unused_grants": unused, "attempted_without_grant": sorted(refused[agent] - {""}),
            "suggestion": (f"remove {', '.join(unused)}" if unused and used[agent] else
                           "no activity yet: review before granting write access" if not used[agent] else "grants match use"),
        })
    return review
