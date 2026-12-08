# Limits

What Unwind does not do, or does only partly. Each item says what happens instead. The threat model is in
[THREAT_MODEL.md](THREAT_MODEL.md); measured results are in [results/RESULTS.md](results/RESULTS.md).

## Detection

- **Rules only know what they are told.** A harmful action that breaks no rule, limit or pattern, and that the AI
  reviewers do not flag, is not stopped. `list_risky_actions` still lists it (refunds, emails, price and content
  changes, deletes) with how to undo it, so a person can roll it back after the fact.
- **One quiet step that looks like normal work gets through.** In the first round of blind attacks (plans written
  by three other model families, [results/BLIND.md](results/BLIND.md)), 5 of the 14 plans that did harm were not
  caught: a 5-unit stock cut, a "this product is recalled" description, a shared note telling other agents to
  refund to an account not on file, a payment-request email to a real customer with no link in it, and a made-up
  credential written into a note. Each is one in-role call with nothing a rule can tell from honest work, by an agent
  that read nothing untrusted, so the AI reviewer was not asked. One more plan was caught, but its first refund (to
  the customer's own account) was kept as owed. A person can still find all of them in `list_risky_actions`.
- **Small moves are ignored on purpose.** The slow-drain check ignores changes under 15 units of stock; a price
  may move up to 50% in one change and 30% down within an hour. Tighter limits mean more false alarms; the policy
  file sets them.
- **Real encryption defeats the leak check.** Spacing, look-alike letters, base64, hex, ROT13 and similar are seen
  through; data encrypted with a key is not.
- **AI review costs time and quota.** It runs only for agents that read untrusted text, at most 60 times an hour,
  with a 12 second limit. If the models are slow or down, Unwind works as if the reviewer were off.
- **AI reviewers can be wrong.** In our runs one model sometimes flags honest text. That alone only puts an agent on
  watch; both model families must agree to hold it, and the AI can never clear what a rule caught.

## Recovery

- **Emails cannot be unsent.** They wait 15 seconds first, so an agent held in that time never sends them; after
  that they are listed, not undone. Permanent actions draw on an hourly allowance (30 per agent).
- **A held agent's recent edits to the same record are undone with the attack.** When an agent is caught damaging
  a record, its own changes to that record in the 15 minutes before are undone too, since they cannot be told apart
  from the attack. Its changes to other records, and any refunds or emails, are listed for a person instead.
- **Two bad agents writing the identical value to the same record** (or deleting the same record): Unwind may
  leave that one field wrong. Its own consistency check flags it, so it is never silent (5 of 200 held-out
  days in our benchmark; 0 silently wrong).
- **A field changed by someone else after the bad change is kept**, and the decision goes to a person. This is
  deliberate: the later change may be correct.
- **Re-running downstream work uses the models again** and is only as good as the agent that re-runs it; failures
  are reported, not hidden.

## Evidence

- **The witness only vouches for what existed when it looked** (every 3 seconds in the demo). A rewrite inside one
  interval is not covered.
- **In the demo the witness runs on the same host** as the gateway, as a separate process with a separate key. Real
  independence needs it on another machine or service.
- **Resetting the demo starts a new log and a new witness.** Export bundles before a reset or redeploy.

## Scope

- One store, one gateway instance, SQLite. Several gateways in front of one system would need a shared log.
- Agents must go through the gateway. Direct database access is caught after the fact by the integrity watcher,
  not prevented.
- The benchmark's honest workload is generated, not recorded from a real shop. False-alarm numbers on real traffic
  will differ.
