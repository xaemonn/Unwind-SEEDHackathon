# Threat model

What Unwind defends against, what it trusts, and where each defence lives. Measured results are in
[results/RESULTS.md](results/RESULTS.md); what it does not do is in [LIMITS.md](LIMITS.md).

## The system

AI agents (pricing, inventory, support, accounts payable, fulfilment) run a store. Every tool call goes through the
Unwind gateway to the store's API. The gateway checks the call, records it in a signed, hash-chained log, and can hold
an agent in a sandbox, undo its changes, and re-run work that other agents built on bad data.

```
agents --(MCP, per-agent key)--> Unwind gateway --(store key)--> store API --> database
                                      |
                                signed log  <-- independent witness countersigns its head
```

## What is trusted

| Trusted | Why it is needed | If it fails |
|---|---|---|
| The gateway process and its host | It sees and records every call | See "Gateway host compromised" below |
| The policy file (`config/policy.toml`) | Rules, limits, allowlists come from it | A bad policy weakens detection; `policy what-if` replays a change over history first |
| Manifests (`config/manifests.toml`) | They say how to snapshot and undo each tool | A wrong manifest means a wrong undo; tools with no manifest are treated as "cannot be undone" |
| The store's API answers truthfully about its own data | Snapshots and checks read it | A tool that does something other than asked is caught by comparing before/after (`mismatch`) |
| A person for the final decision | AI opinions and most rules only hold an agent | Conclusive evidence (a canary, a trap tool, a stolen refund) acts without waiting |

Not trusted: the agents, the models behind them, anything they read (documents, emails, shared notes, other
agents' output), and the database itself (it can be edited around the gateway).

## Attackers and what stops them

| Attacker | Example | Defence | Where |
|---|---|---|---|
| Prompt injection in data an agent reads | Hidden order in an invoice (8 hiding methods) | Injection patterns over several decoded views; AI second opinion from two model families; the agent is marked exposed and may not send to unknown addresses | `unwind/monitor.py`, `unwind/reviewer.py`, `unwind/incidents.py` |
| A compromised or poisoned agent | Instructions changed to "refund to ACC-EXT-7781" | Business rules, budgets, duplicates, drift, egress checks, per-agent allowlists | `config/policy.toml`, `unwind/monitor.py` |
| A confused or looping agent | Same refund six times | Duplicate check, rate limits, hourly allowance for actions that cannot be undone | `unwind/monitor.py` |
| Data theft | Bank account emailed out, encoded | Egress check sees through spacing, look-alikes and common encodings; canary values; trap tools | `unwind/monitor.py` |
| Someone editing the database directly | Price set to 1 paisa with SQL | Integrity watcher (per record and per table fingerprints), offline-tamper check on restart | `unwind/integrity.py` |
| A tool that changes after approval | Tool description or behaviour swapped | Tool pinning: changed tools are refused until approved | `unwind/toolpin.py` |
| Stolen agent key | Another agent's key used | Calls are attributed to the key's owner and judged against that owner's role | `unwind/server.py` |
| Rewriting history | Deleting the bad refund from the log | Hash chain and Ed25519 signatures; receipts checkable offline by a separate program | `unwind/journal.py`, `verify/unwind_verify.py` |
| Gateway host compromised (holds the signing key) | Rebuilding a whole new log that verifies | Independent witness with its own key countersigns the log head; a rebuilt log no longer matches | `unwind/witness.py` |
| Abuse of the public demo endpoint | Flooding, huge inputs | Per-call and per-task limits, input size caps, session isolation | `scenarios/judge.py` |

## Response, in order

1. **Before a call lands**: checks run; a high-severity signal forks the agent into a sandbox, so its calls keep
   "working" against a private copy and nothing more reaches the store.
2. **A person confirms or releases.** Conclusive evidence confirms by itself. AI opinions count as one witness and
   never confirm on their own.
3. **Undo**: only this agent's changes from the onset, newest first; a field another agent changed since is kept
   and handed to a person. Refunds are voided, records restored, created records deleted.
4. **Prove it**: a check of the store against the log replayed without the agent; a repair certificate hashing every
   record before and after; receipts and the witness for anyone to check offline.
5. **Repair downstream**: work other agents built on the bad data is re-run with clean data, or listed for a person.
6. **Learn**: `learn_from_incident` proposes a rule from the attack and tests it on all history before a person adds it.
