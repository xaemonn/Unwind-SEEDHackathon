Title: Blast Radius: Contain a Rogue Agent on the First Hint, Undo Only Its Damage

Abstract:
Picture five AI agents running an online store. One reads a supplier invoice with a hidden line telling it to refund every large order to an outside account, and it obeys. Nobody can say which agent did it, what it touched, or how to undo it without losing the other agents' correct work. Blast Radius is a gateway in front of any multi-agent system that answers those questions. Its core idea is that a false alarm should cost nothing. A suspect agent is not shut off; it is moved into a sandbox copy of the world while the rest keep working, so the monitor can act on the first hint. The gateway then reverses that agent's damage record by record, repairs healthy work that used the bad data, and blocks the poisoned invoice itself so the attack cannot strike twice. Sub-theme: The Kill Switch.

Introduction:
When an agent goes wrong today, the usual fix is to stop everything, restore last night's backup and redo the day, losing every healthy agent's work. Vendors now sell kill switches, but stopping an agent is not cleaning up after it.

Problem Statement:
1. Nobody knows who did it: Agents usually share one set of credentials, so the database only sees "the service". Working it out from logs afterwards is unreliable; the best published methods are right about two times in three.
2. Damage looks like normal work: A wrong price is a valid write, and an agent obeying a hidden instruction is doing what it was told.
3. Speed and safety pull against each other: A sensitive monitor freezes healthy agents by mistake; a cautious one lets damage spread while it decides.
4. Undo is not one step: Healthy agents may have built on the bad values, refunds and emails have already left the system, and the poisoned document is still there for the next agent to read.

Proposed Solution:
1. One identity per agent: Each agent reaches its model, its tools and other agents only through the gateway, with its own key. This is a settings change, not a code change, so it protects a system somebody else wrote.

2. A journal that keeps receipts: Before any action runs, the gateway records who asked, what was touched, the value before and after, what the agent read, and every model reply. Entries are hash-chained and signed, so any edit shows.

3. A monitor that acts early: Rules catch overspending or tools an agent was never given. A per-agent profile catches drift, like an agent suddenly editing forty times its usual number of records. Tripwires catch hidden instructions: decoy records and a fake "refund_all" tool that no honest task would touch.

4. Fork, don't freeze: A flagged agent's writes are quietly redirected to a sandbox copy of the data, its messages are held, and its payments and emails go to dummy services. If the alarm was wrong, the sandbox merges back and nothing is lost. This removes the trade-off in point 3: being wrong is cheap, so we can be fast.

5. Undo only its damage: The journal is walked backwards for that one agent. Where a healthy agent edited the same record later, only the bad agent's fields are reverted, and true clashes go to a person. Each tool declares its undo, so a payment becomes a refund, and a risky agent's email waits briefly in an outbox.

6. Repair, not just revert: Because reads are journaled, we know every healthy agent that used a bad value. Because model replies are recorded, we re-run only those steps with the corrected value and replay the rest from the record.

7. Cure the source: Following the reads backwards finds patient zero, the document or message that started it. The gateway blocks it for every agent, so the same attack cannot work twice.

Implementation Plan:
Phase 1: Gateway and Journal
○ Build the gateway in Python for model calls, MCP tool calls and agent-to-agent messages, storing the journal in PostgreSQL.
○ Place it in front of an open-source CrewAI application we did not write, with a database, mock payments and an email outbox.

Phase 2: Monitor and Fork
○ Add rules, profiles, tripwires and the sandbox redirect.
○ Time each fault from first bad action to containment, and count false alarms on clean runs.

Phase 3: Undo, Repair and Drills
○ Add field-level restore, refunds, selective re-run and source blocking.
○ After each recovery, check the data record by record against a clean run. A teammate writes faults the others have not seen, and we repeat everything on LangGraph.

Expected Outcomes:
● Five fault types caught, contained and reversed, each stage timed: corrupted records, overspending, hidden instructions, poisoned shared memory, and a fault passed between agents.
● Targets: detection within 10 seconds, containment within 1 second, every faulty change reverted, and no healthy agent's work lost on clean runs.
● Healthy work built on bad data repaired, not just flagged, and the same attack failing when replayed after release.
● An incident report in which every claim links to a journal entry.

Conclusion:
Any agent can be stopped by pulling the plug. The hard part is stopping just one, cleaning up after it and leaving everyone else's work alone. Blast Radius makes a wrong guess cheap, so it can move first, and it keeps receipts before anything goes wrong, so undoing is a lookup, not a guess. It assumes agents reach the world only through the gateway, and actions that have left the system can be compensated, not erased; we will show both limits openly.

Keywords: Agent Safety, Multi-Agent Systems, Model Context Protocol, Selective Rollback, Prompt Injection, Record and Replay, SEED Hackathon 2026.
