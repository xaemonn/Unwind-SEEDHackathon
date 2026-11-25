Title: Blast Radius: Freezing and Undoing One Rogue Agent While the Others Keep Working

Abstract:
When one agent in a network goes wrong, nobody can say what changed, which agent changed it, or how to undo it without losing everything else that happened since. This project builds a gateway that sits in front of an existing multi-agent system and answers all three: every action carries the identity of the agent that took it, a monitor flags behaviour that does not fit, one agent can be frozen while the rest carry on, and its damage is reversed record by record. Sub-theme: The Kill Switch.

Introduction:
The standard fix for a misbehaving agent is to stop everything, restore a backup and rerun the job. That throws away the correct work of every agent that did nothing wrong, and still does not explain what happened. Logs help less than you would hope: when every agent shares one set of credentials, the database only knows that "the service" changed a row.

Once agents hold write access to real records and money, a mistake that cannot be undone cheaply means the only safe policy is never letting them act.

Problem Statement:
Three things make this harder than it looks.

The gateway does not own the agents: It has to protect a system somebody else wrote, so it must tell agents apart using only what passes through it.

Damage rarely looks like an error: A corrupted record is a perfectly valid write. An agent obeying an instruction hidden in a document is doing exactly what it was told. A monitor watching for crashes and failed calls misses both.

Undo is not one step: By the time a fault is noticed, healthy agents may have written to the same records, or read the bad values and built on them. Payments and emails leave the system entirely. Rewinding the database to a timestamp destroys good work along with the bad.

Proposed Solution:
Four parts, all outside the network they protect.

Gateway and Journal: Agents reach their tools, APIs and each other through the gateway, a configuration change rather than a code change. Each agent gets its own credential, so every call carries its identity. Before a write goes through, the gateway stores the current state of whatever it touches, the call and the result in an append-only, hash-chained journal that cannot be quietly edited afterwards. Reads are journaled too.

Monitor: Policy rules catch the obvious, like spending past a cap or calling a tool the agent was never given. A behaviour profile per agent catches subtler drift, like an agent that normally updates five records a minute suddenly updating two hundred. Exposure tracking notes when an agent reads untrusted content, such as an uploaded file; if it then acts outside its task, it is flagged as possibly following injected instructions.

Quarantine: Freezing an agent revokes its credential at the gateway. Its writes are refused, messages it sends to other agents are held, and everything else keeps running.

Selective Rollback: The journal is walked backwards for that one agent from its first flagged action. Where nobody else has touched a record since, the old state goes back. Where a healthy agent wrote to it later, only the fields the bad agent changed are reverted, and real conflicts go to the operator instead of being guessed at. Tools register compensating actions where they exist, so a wrong payment becomes a refund. Actions with no undo, like sending an email, are known in advance and held briefly when the sender is flagged. Because reads are journaled, the gateway also lists every healthy agent that read a corrupted value, so that work gets checked, not silently trusted.

Implementation Plan:
Phase 1: Gateway and Journal
○ Build the proxy for MCP tool calls and HTTP APIs, with per-agent credentials and the hash-chained journal.
○ Put it in front of an open-source multi-agent system we did not write, backed by a database, a mock payments service and an email outbox, and rebuild every record's history from the journal alone.

Phase 2: Monitor and Quarantine
○ Add policy rules, behaviour profiles and exposure tracking.
○ Inject our own faults and time each one from first bad action to quarantine. Count false alarms on clean runs too, because freezing a healthy agent is a fault of its own.

Phase 3: Rollback and Drills
○ Add field-level restore, conflict handling, compensating actions and the downstream reader list.
○ One teammate writes faults the others have not seen; we run them against a stopwatch and compare the final state, record by record, with a clean run.

Expected Outcomes:
● Three unseen faults each detected, contained and reversed, with every stage timed.
● Every record the faulty agent touched put right and every healthy agent's write still in place, checked against a clean replay rather than by eye.
● An incident report saying what changed, which agent did it and what was undone, drawn from the journal and verifiable through its hash chain.

Conclusion:
Any agent can be stopped by pulling the plug. The hard part is stopping one, cleaning up after it and leaving everyone else's work alone, and that decides whether anyone will trust agents with write access. If this works, a bad run costs a few minutes and a report instead of a restore and a day of redone work. That depends on keeping receipts before anything goes wrong, so undoing is a lookup, not a guess. The rough edges are healthy work built on corrupted data and actions that have already left the system. We will show both honestly.

Keywords: Agent Safety, Multi-Agent Systems, Model Context Protocol, Audit Trail, Selective Rollback, Prompt Injection, SEED Hackathon 2026.
