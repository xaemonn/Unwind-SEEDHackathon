"""Operator CLI.

    python -m unwind.cli issue-key <agent>            new agent key + the hash for agents.toml
    python -m unwind.cli verify-journal               offline check: file + public key only
    python -m unwind.cli journal [--agent A]          recent entries
    python -m unwind.cli onset <agent>                first untrusted input the agent read
    python -m unwind.cli rollback <agent> [--from-seq N] [--dry-run]
    python -m unwind.cli recovery <agent> [--from-seq N]
    python -m unwind.cli exposure <agent> [--from-seq N]
    python -m unwind.cli agents                        modes: active / forked / frozen
    python -m unwind.cli consistency                   is the store exactly what the surviving actions say?
    python -m unwind.cli invariants                    do the business rules (config/invariants.toml) hold?
    python -m unwind.cli blocked | unblock <resource>  quarantined sources
    python -m unwind.cli report INC-0001 [--out f.md]  incident report, every claim citing a journal entry
    python -m unwind.cli cert-in INC-0001 [--out f.md] draft CERT-In report (6-hour rule, Annexure I)
    python -m unwind.cli privileges [--days 30]        least privilege: granted but unused tools
    python -m unwind.cli whatif candidate.toml         would this policy have caught past incidents? false alarms?
    python -m unwind.cli incidents [INC-0001]          list, or one in full with its stopwatch
    python -m unwind.cli confirm|release INC-0001      decide a contained incident
    python -m unwind.cli freeze|reinstate <agent>

Online commands use BR_GATEWAY (default http://127.0.0.1:8700) and BR_OPERATOR_TOKEN.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import anyio

from unwind import report
from unwind.control_client import ControlClient, ControlError
from unwind.identity import hash_key, new_key
from unwind.journal import load_public_key, verify_journal
from unwind.receipts import verify_receipt


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="unwind.cli", description="Unwind operator CLI")
    p.add_argument("--json", action="store_true", help="print raw JSON")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("receipt", help="export a signed action receipt as JSON")
    s.add_argument("seq", type=int)
    s.add_argument("--out", type=Path, help="save UTF-8 JSON for offline verification")
    s = sub.add_parser("verify-receipt", help="verify an exported receipt offline against a trusted key fingerprint")
    s.add_argument("file", type=Path)
    s.add_argument("--fingerprint", required=True)
    s.add_argument("--head", help="expected checkpoint hash obtained independently")

    s = sub.add_parser("issue-key", help="generate a key for an agent")
    s.add_argument("agent")

    s = sub.add_parser("verify-journal", help="verify the journal offline")
    s.add_argument("--journal", type=Path, default=Path("var/journal.db"))
    s.add_argument("--public-key", type=Path, default=Path("var/journal_signing_key.pub.pem"))

    s = sub.add_parser("journal", help="list journal entries")
    s.add_argument("--agent")
    s.add_argument("--since", type=int, default=1)
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("onset", help="first untrusted input an agent read")
    s.add_argument("agent")

    for name in ("rollback", "recovery", "exposure"):
        s = sub.add_parser(name)
        s.add_argument("agent")
        s.add_argument("--from-seq", type=int, help="default: the agent's first untrusted read")
        if name == "rollback":
            s.add_argument("--dry-run", action="store_true")

    sub.add_parser("agents", help="every agent and its mode (active / forked / frozen)")
    sub.add_parser("consistency", help="the whole store against every action that survived")
    sub.add_parser("invariants", help="check the business rules in config/invariants.toml against the store")
    sub.add_parser("blocked", help="sources quarantined because they carried instructions aimed at agents")
    s = sub.add_parser("cert-in", help="a draft CERT-In incident report (6-hour rule), from the journal")
    s.add_argument("incident_id")
    s.add_argument("--out", type=Path)
    sub.add_parser("tools", help="pinned tool definitions, and any held because they changed")
    sub.add_parser("approve-tool", help="accept a changed tool definition").add_argument("name")
    s = sub.add_parser("whatif", help="replay the journal through a candidate policy before using it")
    s.add_argument("policy", type=Path, help="candidate policy TOML (e.g. a copy of config/policy.toml with changes)")
    s = sub.add_parser("privileges", help="least privilege: tools each agent was granted but never used")
    s.add_argument("--days", type=int, default=30)
    s = sub.add_parser("report", help="an incident report (Markdown) with the journal entry behind every claim")
    s.add_argument("incident_id")
    s.add_argument("--out", type=Path, help="write to this file instead of printing")
    sub.add_parser("unblock", help="lift a quarantine").add_argument("resource")
    s = sub.add_parser("incidents", help="list incidents, or show one in full")
    s.add_argument("incident_id", nargs="?")
    s = sub.add_parser("confirm", help="confirm a contained incident: roll back and drop held calls")
    s.add_argument("incident_id")
    s.add_argument("--from-seq", type=int, help="roll back from this journal entry instead of the detected onset")
    sub.add_parser("release", help="a false alarm: replay the held calls for real").add_argument("incident_id")
    for name, help_text in (("freeze", "refuse every call from an agent"),
                            ("reinstate", "return an agent to normal after its incident is decided")):
        sub.add_parser(name, help=help_text).add_argument("agent")
    return p


async def _online(args: argparse.Namespace) -> Any:
    token = os.environ.get("BR_OPERATOR_TOKEN")
    if not token:
        raise SystemExit("set BR_OPERATOR_TOKEN to use the control API")
    async with ControlClient(os.environ.get("BR_GATEWAY", "http://127.0.0.1:8700"), token) as client:
        if args.command == "receipt":
            data = await client.receipt(args.seq)
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(json.dumps(data, indent=2), encoding="utf-8")
            return data, json.dumps(data, indent=2)
        if args.command == "journal":
            data = await client.journal(agent=args.agent, since=args.since, limit=args.limit)
            return data, report.journal(data)
        if args.command == "onset":
            seq = await client.onset(args.agent)
            return {"agent": args.agent, "onset_seq": seq}, f"{args.agent}: first untrusted read at #{seq}" if seq else "none"
        if args.command == "rollback":
            data = await client.rollback(args.agent, args.from_seq, dry_run=args.dry_run)
            return data, report.rollback(data)
        if args.command == "recovery":
            data = await client.recovery(args.agent, args.from_seq)
            return data, report.recovery(data)
        if args.command == "exposure":
            data = await client.exposure(args.agent, args.from_seq)
            return data, report.exposure(data, args.agent)
        if args.command == "cert-in":
            text = await client.cert_in(args.incident_id)
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(text, encoding="utf-8")
                return {"written": str(args.out)}, f"CERT-In draft written to {args.out}"
            return {"draft": text}, text
        if args.command == "tools":
            data = await client.tools()
            text = "\n".join(f"  {t['tool']:<22} {t['hash']}  {'HELD: ' + t['reason'] if t['held'] else 'pinned'}" for t in data)
            return data, text
        if args.command == "approve-tool":
            data = await client.approve_tool(args.name)
            return data, f"{args.name}: change approved, now pinned"
        if args.command == "whatif":
            data = await client.whatif(args.policy.read_text(encoding="utf-8"))
            text = "\n".join(f"  {a['agent']:<17} {a['calls']:>4} calls  {a['verdict']}"
                             + (f"  [{', '.join(a['would_contain_by'])} at #{a['would_contain_at']}]" if a["would_contain_at"] else "")
                             for a in data["agents"]) + f"\n  note: {data['note']}"
            return data, text
        if args.command == "privileges":
            data = await client.privileges(args.days)
            text = "\n".join(f"  {r['agent']:<17} used {len(r['used'])}/{len(r['granted'] or [])}  {r['suggestion']}"
                             + (f"; tried without grant: {', '.join(r['attempted_without_grant'])}" if r["attempted_without_grant"] else "")
                             for r in data)
            return data, text
        if args.command == "report":
            text = await client.incident_report(args.incident_id)
            if args.out:
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(text, encoding="utf-8")
                return {"written": str(args.out)}, f"report written to {args.out}"
            return {"report": text}, text
        if args.command == "blocked":
            data = await client.blocked()
            text = "\n".join(f"  {b['resource']:<28} {b['incident'] or '-':<10} #{b['seq']:<5} {b['reason']}" for b in data)
            return data, text or "Nothing is quarantined."
        if args.command == "unblock":
            data = await client.unblock(args.resource)
            return data, f"{args.resource}: quarantine lifted"
        if args.command == "consistency":
            data = await client.consistency()
            return data, report.recovery(data)
        if args.command == "invariants":
            from verify.invariants import summary
            data = await client.invariants()
            return data, summary(data)
        if args.command == "agents":
            data = await client.agents()
            return data, report.agents(data)
        if args.command == "incidents":
            if args.incident_id:
                one = await client.incident(args.incident_id)
                return one, report.incident(one)
            data = await client.incidents()
            return data, report.incidents(data)
        if args.command in ("confirm", "release"):
            one = await client.incident_action(args.incident_id, args.command, from_seq=getattr(args, "from_seq", None))
            return one, report.incident(one)
        if args.command in ("freeze", "reinstate"):
            data = await client.agent_action(args.agent, args.command)
            return data, f"{args.agent}: {data.get('mode', '?')}"
    raise AssertionError(args.command)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "verify-receipt":
        ok = verify_receipt(json.loads(args.file.read_text(encoding="utf-8")),
                            expected_fingerprint=args.fingerprint, expected_head=args.head)
        print("Receipt PASS" if ok else "Receipt FAIL")
        return 0 if ok else 1
    if args.command == "issue-key":
        key = new_key()
        print(f"key for {args.agent} (give this to the agent, store nowhere else):\n  {key}")
        print(f"add to config/agents.toml:\n  [agents.{args.agent}]\n  key_sha256 = \"{hash_key(key)}\"")
        return 0
    if args.command == "verify-journal":
        result = verify_journal(args.journal, load_public_key(args.public_key))
        print(json.dumps(result.to_dict(), indent=2) if args.json else report.verify(result.to_dict()))
        return 0 if result.ok else 1
    try:
        data, text = anyio.run(_online, args)
    except ControlError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(json.dumps(data, indent=2) if args.json else text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
