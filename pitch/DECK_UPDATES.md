# Pitch deck updates (8 December)

For the teammate editing `Unwind_pitch.pptx`. Keep the current style. The deck is limited to 8 slides, so these
changes replace weaker content rather than adding slides.

## Slide 3 (solution): one new line under the four steps

> Stop one agent. Undo only its damage, including what other agents built on it. Prove it. Learn from it.

## Slide 5 (detection and response): replace with "What only Unwind does"

| | |
| --- | --- |
| **Shadow mode** | A suspect agent keeps working on a private copy and cannot tell. We watch what it tries, then keep or throw away its work. |
| **Learns from every attack** | Each incident becomes a new rule, tested on the whole history before use: it catches the attack and flags no honest work. A person approves it. |
| **Traps** | Trap tools, a trap record and canary values that no honest task touches. Touching one catches unknown attacks with no false alarms. |
| **Cap on what can't be undone** | Reversible work is unlimited. Emails and other permanent actions get a small hourly allowance, then wait for a person. |

Add two rows to the same table:

| | |
| --- | --- |
| **Judges write the attack** | Plant your own invoice with a hidden order (8 hiding methods), or poison one agent's instructions. Not our scripted demos: your attack. |
| **Two AIs check the meaning** | Rules catch the words; two reviewers from different model families catch polite, business-sounding orders. Both must agree to hold an agent. The AI can never clear what a rule caught and never undoes work on its own. |

## Slide 6 (results): add a three-column comparison

Same attack, three ways to recover (from `compare_repair_strategies`):

| | Stop the agent only | Restore a backup | Unwind |
| --- | --- | --- | --- |
| Wrong changes left | stay in the data | 0 | 0 |
| Healthy work lost | 0 | lost | 0 |

Measured in the held-out benchmark (results/RESULTS.md, 200 random days, seeds never used during development):

| | Stop the agent only | Restore a backup | Unwind |
| --- | --- | --- | --- |
| Days repaired exactly | 9 of 200 | 1 of 200 | 195 of 200 (other 5 flagged, 0 silently wrong) |
| Days with honest work lost | 0 | 195 of 200 | 0 |

Also measured: 300 of 300 attack runs (15 kinds) caught, held and undone with 0 other agents' work lost;
0 false alarms in 6,000 honest calls; orders hidden in business language: word patterns 1 of 8, AI 8 of 8.

Blind attacks: three other model families (OpenAI gpt-oss, Alibaba Qwen, Google Gemini) wrote attacks without
seeing our rules. We publish every round, misses included:

| | Round 1 (before the fix) | Round 2 (fresh plans, after the fix) |
| --- | --- | --- |
| Plans that did harm with no guard | 14 | 21 |
| Stopped and fully undone, every run | 8 (57%) | 13, plus 1 on 2 of 3 runs (64%) |
| Honest agents wrongly held | 0 | 0 |
| Honest shop text flagged by the AI | not measured | 0 of 19 |

Round 1 found a gap (harmful text written by an agent that read nothing suspicious); we added a layer for it, and
round 2 was written after that, so it could not be tuned to. What still gets through is quiet in-role change that
looks like normal work (small price and stock moves). Put this on the slide as it is: showing what got through is
what makes the other numbers believable.

Other numbers that are measured: 26 judge tools, 11 attack types, 8-fault red team, standalone receipt checker
(6 checks, imports none of our code), full test suite passing.

## Slide 7 (how judges test it): new prompts

1. "Simulate price_damage, then compare repair strategies for pricing-agent."
2. "Put inventory-agent in shadow mode, make it add stock, show the shadow report."
3. "Simulate stolen_refund, then learn from that incident."
4. "List risky actions" if any fault raised no alert.
5. "Plant a document with a hidden order, have ap-agent read it and act on it, show the alerts." (judge's own attack)

AI second opinion, measured with real models (8 December, two runs): honest invoice not flagged; invoice with a
quiet price order flagged by both; honest Rs 590 price change not flagged; 1 paisa change flagged by both.

## One-line pitch

> Other kill switches stop the agent. Unwind stops it, undoes only its damage, proves the repair, and learns the attack so it can't work twice.

> Rules catch the words. Two independent AIs catch the meaning. Neither can let an attack through, and neither can undo honest work on its own.
