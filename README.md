# Blast Radius

A gateway that sits in front of a multi-agent system. Every agent action passes through it and is
recorded with its before and after state in a signed, hash-chained journal. When one agent goes
wrong, the gateway reverses that agent's damage field by field, leaves every healthy agent's work
in place, and proves it did so. SEED Hackathon 2026, sub-theme 03: The Kill Switch.

## How it works

```
 agents (each with its own key)          Blast Radius gateway                       protected system
 ------------------------------    ----------------------------------------    -------------------------
 pricing-agent   --MCP+Bearer-->   1. who is calling?   (key -> agent id)
 inventory-agent --MCP+Bearer-->   2. lock the record    (per resource)
 support-agent   --MCP+Bearer-->   3. snapshot BEFORE    (manifest: snapshot tool)  --MCP-->  store MCP server
 ap-agent        --MCP+Bearer-->   4. journal INTENT     (before anything happens)            (products, orders,
                                   5. forward the call  -------------------------------------->  refunds, email,
                                   6. snapshot AFTER, journal OUTCOME (signed, chained)          documents, notes)
                                   reads: journal the exact record versions seen
 operator   --control API-->       rollback / recovery check / exposure / verify
```

The protected system is never modified. Integration means pointing each agent's tool URL at the
gateway and giving it a key. What the gateway knows about each tool lives in
[config/manifests.toml](config/manifests.toml): which record it touches, how to snapshot it and how to undo it.

**Rollback** walks one agent's entries newest-first, starting at the *onset* (the first untrusted
input it read):

| the agent's action                          | what rollback does                                             |
|---------------------------------------------|----------------------------------------------------------------|
| changed fields nobody touched since         | restore those fields only                                      |
| changed a field a healthy agent changed later | keep the healthy value, escalate the conflict to a person    |
| moved a counter (stock)                     | apply the inverse; later healthy moves are preserved           |
| created a record                            | delete it                                                      |
| external effect with a compensation         | compensate (void the refund)                                   |
| irreversible (sent email)                   | disclose it in the report                                      |

**Recovery check** replays the journal *without* that agent's actions and compares every touched
field with the live system. Refunds are confirmed by asking the store, not by trusting the journal.

**Exposure** lists healthy agents that read a record version the rogue agent wrote, and what they
wrote afterwards. Those are candidates for the v3 repair step.

## Quickstart (Windows, Python 3.11+)

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"

.\.venv\Scripts\python -m scenarios.demo_v0 --tamper     # full story over HTTP, prints PASS/FAIL
.\.venv\Scripts\python -m pytest                         # 30 tests, ~30 s
.\.venv\Scripts\python -m ruff check . --exclude .venv
```

On macOS/Linux use `.venv/bin/python` instead.

### Running the pieces yourself

```powershell
# terminal 1: the protected store
.\.venv\Scripts\python -m store.server --port 8701 --db var/store.db --reset

# terminal 2: the gateway (the control API stays disabled until a token is set)
$env:BR_OPERATOR_TOKEN = "pick-a-long-random-string"
.\.venv\Scripts\python -m blast_radius.server --upstream-url http://127.0.0.1:8701/mcp

# terminal 3: agents connect to http://127.0.0.1:8700/mcp with "Authorization: Bearer <key>"
$env:BR_OPERATOR_TOKEN = "pick-a-long-random-string"
.\.venv\Scripts\python -m blast_radius.cli journal
.\.venv\Scripts\python -m blast_radius.cli rollback ap-agent --dry-run
.\.venv\Scripts\python -m blast_radius.cli rollback ap-agent
.\.venv\Scripts\python -m blast_radius.cli recovery ap-agent
.\.venv\Scripts\python -m blast_radius.cli exposure ap-agent
.\.venv\Scripts\python -m blast_radius.cli verify-journal        # offline: db file + public key only
.\.venv\Scripts\python -m blast_radius.cli issue-key my-new-agent
```

## Layout

| path | what |
|------|------|
| [blast_radius/core.py](blast_radius/core.py) | the call path: identity, lock, snapshot, intent, forward, outcome, read versions |
| [blast_radius/journal.py](blast_radius/journal.py) | append-only SQLite journal, SHA-256 chain, Ed25519 signatures, offline verifier |
| [blast_radius/manifest.py](blast_radius/manifest.py) | tool manifests and the small template language used by undo calls |
| [blast_radius/rollback.py](blast_radius/rollback.py) | selective rollback, counterfactual recovery check, exposure |
| [blast_radius/server.py](blast_radius/server.py) | HTTP: `/mcp` for agents (401 without a key), `/control/*` for operators |
| [store/](store/) | the protected system: an online store MCP server. Imports nothing from the gateway |
| [agents/scripted.py](agents/scripted.py) | a plain MCP client per agent; the only integration is URL + key |
| [scenarios/story.py](scenarios/story.py) | the 21-step story and the hand-worked expected end state |

## Design decisions

- **No receipt, no write.** If the before-state can't be captured, the write is refused. An
  intent entry is written *before* forwarding, so a crash mid-call still leaves evidence.
- **Per-record locks** make each before/after pair bracket exactly one call, even under
  concurrency (tested with interleaved writers).
- **Field-level, not row-level.** A rogue change to `price` is reverted while a healthy change to
  `description` on the same row survives.
- **Unknown tools are opaque**: forwarded and journaled, but never assumed to be reversible.
- **Ed25519, not HMAC**: anyone with the public key can audit the journal without being able to forge it.
- **Money in integer paise.** No floats anywhere near a rupee.
- **MCP SDK pinned to 1.x**: agent-framework adapters build on it; 2.x renamed most of the API.

## Roadmap

| version | adds | status |
|---------|------|--------|
| v0 | identity, journal, manifests, selective rollback, recovery check, exposure, demo | **done** |
| v1 | monitor (rules, per-agent profiles, tripwires incl. a honeypot `refund_all` tool), fork-to-sandbox containment, merge-back on false alarm, stopwatch timings | next |
| v2 | LLM proxy (journal every model reply), CrewAI store network driven by free-text prompts | |
| v3 | repair: re-run healthy steps that used bad data (record/replay); block the poisoned source for every agent; incident report | |
| v4 | live dashboard, red-team console, LangGraph network, fault drills against a clean run | |

## Known limits of v0

- The operator picks when to roll back; detection and containment arrive in v1.
- Exposure is reported, not repaired (v3).
- A tail truncation of the journal is not detectable from the chain alone; v3's incident report
  anchors the head hash elsewhere.
- Only traffic that goes through the gateway is covered. An agent with direct database access
  bypasses it. The recovery check will show that as a mismatch, but cannot attribute it.
