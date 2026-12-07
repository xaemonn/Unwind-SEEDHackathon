# Unwind: project context

Last updated: 7 December 2026. See [README.md](README.md) for the core system and [CODEX_TASKS.md](CODEX_TASKS.md)
for finale hardening and validation evidence. Earlier deployment and commit notes below are historical.

## Project

- **Event:** SEED Hackathon 2026, "The Age of Autonomy". Sub-theme 03: The Kill Switch.
- **What it is:** a gateway in front of a team of AI agents. It records every action, isolates an agent that goes wrong, and undoes only that agent's changes while the others keep working.
- **Dates:** mentorship 3 to 7 December, Grand Finale 9 December 2026.
- **Finale:** judges run their own requests for 30 minutes while a red team causes three unseen faults. They check that every bad change was put right and that healthy work survived.

## Current state

| Item | State |
|---|---|
| Website, dashboard, console redesign | Done and pushed |
| Judge MCP server (16 tools) | Local and container judge checks pass; eight measured faults, red-team scorecards, receipts and isolated sessions |
| Docker image | Rebuilt with current application/UI; local container judge check passes |
| GitHub | Finale hardening is local on `main`; no push performed. Earlier branch notes below are historical. |
| Public hosting | Pending. See the [judge handoff](judge/README.md) for the Railway setup and MCP configs. |
| Real AI jobs (`run_task`) | Completed successfully in local `judge_check --task`; 120-second job timeout tested |
| Test with a real AI assistant | Not done |
| Full test suite | 194 passed; normal and resilience drills pass; ten finale seeds pass |

Commits on the branch:
- `3a2c780` open MCP endpoint for judges
- `2665cb9` new theme for homepage, dashboard and console

## Run it (macOS)

`.env` needs `GROQ_API_KEY` and `GEMINI_API_KEY`. It is git-ignored; never commit it.

```bash
cd /Users/princegajnani/Desktop/SEED
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m scenarios.live      # website, dashboard, console; resets data unless --keep
.venv/bin/python -m scenarios.drills    # scripted attacks, no AI keys
.venv/bin/python -m scenarios.judge     # judge MCP server: http://localhost:8080/mcp
.venv/bin/python -m pytest -q
```

- Website: http://127.0.0.1:8700
- Dashboard: http://127.0.0.1:8700/dashboard. Use the operator token printed by `scenarios.live` (the value in quotes after `BR_OPERATOR_TOKEN=`). It changes on every start unless `BR_OPERATOR_TOKEN` is set.
- Console: http://127.0.0.1:8702

```bash
docker build -t br-judge .
docker run --rm -p 127.0.0.1:8080:8080 --env-file .env br-judge
```

## Judge MCP server

Files: [scenarios/judge.py](scenarios/judge.py), [tests/test_judge.py](tests/test_judge.py), [Dockerfile](Dockerfile), [.dockerignore](.dockerignore).

Path: judge's AI -> judge server -> gateway -> store. The judge server starts its own store, gateway and agent network on localhost with random keys. Only `/mcp` and `/health` are exposed. It uses Streamable HTTP, has no login by design, and reads `PORT` (default 8080).

| Group | Tools |
|---|---|
| Watch | `list_agents`, `get_action_log`, `get_alerts`, `get_system_health`, `get_incident_report`, `get_receipt` |
| Control | `quarantine_agent`, `rollback_agent`, `release_agent` |
| Try it | `list_agent_tools`, `do_agent_action`, `simulate_attack`, `run_red_team`, `run_task`, `get_task`, `reset_demo_data` |

- `simulate_attack` supports eight measured faults and the original `stolen_refund`, `decoy`, and `price_damage` calls. See [README](README.md#judge-endpoint-public-mcp-no-login).
- `release_agent` treats an undecided alert as a false alarm and runs the held calls. Call `rollback_agent` first to undo damage.
- Most tool calls have a 25-second timeout. Fault simulations and `run_red_team` can take longer. `run_task` returns a job ID for polling with `get_task`.
- Run one replica only: each has separate data.
- Anyone with the link can use the AI quota or reset the demo. Use separate keys with a low limit.

### The six endpoint rules

| Rule | State |
|---|---|
| 1. No login | Met |
| 2. Public https, no tunnel | **Not met until hosted** |
| 3. No permission errors | None in the test. A stopped agent's action returns a clear refusal by design |
| 4. Streamable HTTP | Met |
| 5. Every tool works | All 16 checked locally. A real AI job finished. Public client verification is pending. |
| 6. Quick answers | Met by the timeout and job ids |

## Website

| File | Purpose |
|---|---|
| `unwind/static/theme.css` | Shared colours, fonts, loading screen style |
| `unwind/static/loader.js` | Loading screen, once per browser tab |
| `unwind/static/home.html`, `home.css`, `home.js` | Landing page |
| `unwind/static/dashboard.html`, `ops.css` | Dashboard; `ops.css` also styles the console |
| `unwind/static/tour.js` | Guided help |
| `network/console.html` | Agent console |

- **Colours (from Casa Momo):** olive-black `#0E1201`, cream `#FFF0CA`, terracotta `#BC6F45`, ochre `#BD8346`, plus softer sand and olive tints.
- **Fonts:** Anton and Inter Tight from Google Fonts; plainer fallbacks offline. No animation library.
- **Inspiration:** daddyyankee.com, opportunity.waltonfamilyfoundation.org, casamomo.at, two26.studio, santalarch.com. Components and motion were rebuilt; no assets or text were copied.
- **Landing page:** loading counter, split title, scroll-filled text, pinned wall of action cards (normal, rogue, contained, undone), self-drawing path, six stacked attack cards, features tabs, countdown, footer where one letter goes rogue and is put right.
- **Attack cards:** plain English, four labels each: What happens, How we spot it, What we do, How it ends.
- **Dashboard:** each agent is a circle, each dot an action. Clicking a dot finds it in the log.
- Bump the `?v=` number in the HTML after changing CSS or JS.
- "0 healthy writes lost" and the other headline numbers were removed from the landing page.

Design history: woven cloth theme (rejected), vibrant colours (too strong), pastels, then the Casa Momo palette. The user likes the current components; keep them unless asked.

## Earlier drill issue

Drill F7 intentionally blocks `get_order` while its tool definition is held. The drill now records those expected refusals separately from background write errors. The final shuffled recheck passed all 20 seeds.

## Submission checklist

- [ ] Mentor call booked **and attended** (30 minutes; missing it means disqualification)
- [ ] MCP server hosted on an always-on plan from the tested commit, one replica, dedicated low-limit keys as secrets, at least 1 GiB RAM for four sessions
- [ ] Public link tested with all 16 tools, a real AI assistant and one finished `run_task`
- [ ] Every repo shared with tech@seedglobaleducation.com
- [ ] Slides, document and demo video finished before the Google Form arrives
- [ ] Everything sent by the organisers' date

Contact: Nikhil Agarwal, nikhil@seedglobaleducation.com

See the [finale MCP handoff](judge/README.md) for the exact submission fields, client config templates and verification command.

## Mentor agenda (Miss Deepthi)

> In this mentorship session, we would like to present Unwind, our gateway that sits in front of a network of AI agents, records their every action, isolates an agent that goes wrong, and undoes only its damage while the healthy agents keep working. We will give a live demo on our online store, where a compromised agent is moved into a sandbox and its changes are rolled back. We would then like a design review of our detection, sandboxing and selective rollback, along with our operator dashboard and signed audit journal. Finally, we would like your guidance on preparing for the unseen red-team faults in the finale, sharpening our pitch, and deciding our top priorities before 9 December.

## Working rules

- Commits use the repo's git identity, with no AI attribution or co-author lines.
- Push only when asked.
- Explain things in simple words.

## Next step

Host on Railway, then test the public `/mcp` link.
