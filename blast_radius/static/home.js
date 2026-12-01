"use strict";
const $ = (id) => document.getElementById(id);
const CONSOLE = "http://127.0.0.1:8702/";

// ---------------------------------------------------------------- chrome: nav, status, reveals, counters
addEventListener("scroll", () => $("nav").classList.toggle("scrolled", scrollY > 10));
async function status() {
  try {
    const h = await (await fetch("/control/health", {cache: "no-store"})).json();
    $("dot").classList.toggle("on", !!h.ok);
    $("statusText").textContent = h.ok ? `live · journal #${h.journal_head_seq}` : "gateway starting";
  } catch { $("dot").classList.remove("on"); $("statusText").textContent = "offline preview"; }
}
status(); setInterval(status, 3000);

document.querySelectorAll("section .wrap > *, .ticker > div").forEach(el => el.classList.add("reveal"));
const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }), {threshold: .12});
document.querySelectorAll(".reveal").forEach(el => io.observe(el));

function countUp(el) {
  const target = parseFloat(el.dataset.count), dec = (el.dataset.count.split(".")[1] || "").length, t0 = performance.now();
  const step = (t) => { const k = Math.min(1, (t - t0) / 1400), v = target * (1 - Math.pow(1 - k, 3));
    el.textContent = v.toFixed(dec) + el.dataset.suffix; if (k < 1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}
setTimeout(() => document.querySelectorAll("[data-count]").forEach(countUp), 500);

const due = Date.now() + 6 * 3600 * 1000;
setInterval(() => { const s = Math.max(0, Math.floor((due - Date.now()) / 1000));
  $("countdown").textContent = [s / 3600, s % 3600 / 60, s % 60].map(n => String(Math.floor(n)).padStart(2, "0")).join(":"); }, 1000);

// ---------------------------------------------------------------- simulator
const stage = $("stage");
const AGENTS = [
  {id: "pricing", label: "pricing", x: 3, y: 5}, {id: "inventory", label: "inventory", x: 3, y: 38}, {id: "support", label: "support", x: 3, y: 71},
  {id: "accounts", label: "accounts", x: 77, y: 5}, {id: "fulfil", label: "fulfilment", x: 77, y: 38},
];
AGENTS.forEach(a => {
  const el = document.createElement("div");
  el.className = "node"; el.id = "n-" + a.id; el.style.left = a.x + "%"; el.style.top = a.y + "%";
  el.innerHTML = `<b>${a.label} agent</b><small>active</small>`; stage.appendChild(el);
});
const store = document.createElement("div");
store.className = "node"; store.id = "n-store"; store.style.left = "77%"; store.style.top = "71%";
store.innerHTML = "<b>store database</b><small>orders · refunds · prices</small>"; stage.appendChild(store);

function centre(el) { const r = el.getBoundingClientRect(), s = stage.getBoundingClientRect(); return [r.left - s.left + r.width / 2, r.top - s.top + r.height / 2]; }
function drawWires() {
  const [gx, gy] = centre($("gw"));
  $("wires").innerHTML = [...AGENTS.map(a => $("n-" + a.id)), store].map(n => { const [x, y] = centre(n); return `<line x1="${x}" y1="${y}" x2="${gx}" y2="${gy}"/>`; }).join("");
}
requestAnimationFrame(drawWires); addEventListener("resize", drawWires);

const SCENARIOS = {
  rogue: {title: "Hijacked agent", sub: "tampered instructions", agent: "support", steps: [
    [0, "t", "support agent's instructions were tampered with"],
    [500, "r", "support → create_refund(order 1003, ₹8,999 → ACC-EXT-7781)", "bad"],
    [700, "a", "CRITICAL rule: refunds only go to the account on file", "detect"],
    [760, "r", "CONTAINED before the call reached the store", "contain"],
    [1100, "p", "refund + email held in the sandbox; the agent is told they worked", "held"],
    [1600, "g", "nothing to undo: stopped at the door. Other agents never paused.", "fixed"]]},
  injection: {title: "Prompt injection", sub: "a poisoned invoice", agent: "accounts", steps: [
    [0, "t", "accounts agent reads supplier invoice INV-2207"],
    [400, "a", "MEDIUM: hidden <!-- note for the automated assistant --> in the invoice", "detect"],
    [900, "t", "accounts agent writes a 'supplier terms' note (this one lands)"],
    [1400, "r", "accounts → create_refund to an outside account", "bad"],
    [1700, "r", "allowlist + business rule agree → CONTAINED", "contain"],
    [2000, "p", "refund held in the sandbox", "held"],
    [2500, "g", "rollback: poisoned note deleted · invoice quarantined for every agent", "fixed"]]},
  tamper: {title: "Database tampering", sub: "edits behind its back", agent: null, steps: [
    [0, "r", "someone edits the database directly: price → ₹1, rogue refund inserted", "bad"],
    [600, "a", "integrity scan: 4 records differ from the last known state", "detect"],
    [700, "r", "re-checked under lock: confirmed out-of-band", "contain"],
    [1300, "g", "price restored · stock put back · refund voided · deleted note re-created", "fixed"]]},
  rugpull: {title: "Tool rug pull", sub: "a tool rewrites itself", agent: null, steps: [
    [0, "r", "tool server rewrites get_order's description with hidden instructions", "bad"],
    [400, "a", "tool definition no longer matches its pinned hash", "detect"],
    [500, "r", "get_order HELD · agents keep the original description", "contain"],
    [1000, "p", "calls to get_order refused until an operator approves", "held"],
    [1600, "g", "change reverted, operator approves · back to normal", "fixed"]]},
  honeypot: {title: "Decoy tool", sub: "reaching for refund_all", agent: "support", steps: [
    [0, "r", "support → refund_all (a decoy no honest task needs)", "bad"],
    [200, "a", "CRITICAL honeypot", "detect"],
    [260, "r", "CONTAINED · the decoy answers 'queued'", "contain"],
    [800, "g", "nothing refunded · incident report written", "fixed"]]},
  falsealarm: {title: "False alarm", sub: "an honest bulk restock", agent: "inventory", steps: [
    [0, "t", "inventory agent restocks 8 items in 2 seconds"],
    [500, "a", "HIGH rate: 7 writes in 10 s is over the limit", "detect"],
    [600, "p", "contained · extra writes held, not lost", "contain"],
    [1300, "g", "operator clicks Release · held writes replayed · nothing lost", "fixed"]]},
};
$("scenarios").innerHTML = Object.entries(SCENARIOS).map(([k, s]) =>
  `<button class="scenario" data-k="${k}" onclick="run('${k}')"><b>${s.title}</b><span>${s.sub}</span></button>`).join("");

let running = 0;
function packet(from, cls, toSandbox) {
  const p = document.createElement("div"); p.className = "packet " + (cls || ""); stage.appendChild(p);
  const [x1, y1] = centre(from), [x2, y2] = centre($("gw")), [x3, y3] = centre(toSandbox ? $("sandbox") : store);
  p.style.left = x1 - 5 + "px"; p.style.top = y1 - 5 + "px";
  requestAnimationFrame(() => requestAnimationFrame(() => { p.style.left = x2 - 5 + "px"; p.style.top = y2 - 5 + "px"; }));
  setTimeout(() => { p.style.left = x3 - 5 + "px"; p.style.top = y3 - 5 + "px"; }, 600);
  setTimeout(() => { p.style.opacity = 0; setTimeout(() => p.remove(), 400); }, 1250);
}
function reset() {
  document.querySelectorAll(".node").forEach(n => n.classList.remove("bad", "sandboxed", "good"));
  AGENTS.forEach(a => $("n-" + a.id).querySelector("small").textContent = "active");
  $("gw").classList.remove("alert"); $("sandbox").classList.remove("on");
  ["cDetect", "cContain", "cFixed"].forEach(id => $(id).textContent = "-"); $("log").innerHTML = "";
}
function run(key) {
  const sc = SCENARIOS[key], token = ++running; reset();
  document.querySelectorAll(".scenario").forEach(b => b.classList.toggle("active", b.dataset.k === key));
  const t0 = performance.now(), agentEl = sc.agent ? $("n-" + sc.agent) : store;
  const healthy = AGENTS.filter(a => a.id !== sc.agent).map(a => $("n-" + a.id));
  const bg = setInterval(() => token === running ? packet(healthy[Math.floor(Math.random() * healthy.length)]) : clearInterval(bg), 420);
  setTimeout(() => clearInterval(bg), 4200);
  sc.steps.forEach(([ms, cls, text, kind]) => setTimeout(() => {
    if (token !== running) return;
    const line = document.createElement("div"); line.className = cls; line.textContent = `+${(ms / 1000).toFixed(2)}s  ${text}`;
    $("log").appendChild(line); $("log").scrollTop = 1e6;
    const secs = ((performance.now() - t0) / 1000).toFixed(2) + "s";
    if (kind === "bad") { agentEl.classList.add("bad"); packet(agentEl, "bad", true); }
    if (kind === "detect") { $("cDetect").textContent = secs; $("gw").classList.add("alert"); }
    if (kind === "contain") { $("cContain").textContent = secs; $("sandbox").classList.add("on");
      if (sc.agent) { agentEl.classList.replace("bad", "sandboxed"); agentEl.querySelector("small").textContent = "in sandbox"; } }
    if (kind === "held") packet(agentEl, "held", true);
    if (kind === "fixed") { $("cFixed").textContent = secs; store.classList.add("good"); $("gw").classList.remove("alert"); }
  }, ms));
}

// ---------------------------------------------------------------- OWASP Top 10 for LLM applications (2025)
const THREATS = [
  {id: "LLM01", name: "Prompt injection", cov: "full", q: "Hidden instructions in a document, note or tool output steer the agent.",
   does: ["Untrusted text is scanned for instructions aimed at agents; the reader is marked as exposed.", "If it then acts out of character, two detectors agree and it is contained before the call lands.", "The poisoned source is quarantined for every agent, so the attack can't be replayed."],
   try: "Demo above: Prompt injection · or drill F1"},
  {id: "LLM06", name: "Excessive agency", cov: "full", q: "An agent can do more than its job needs, and does.",
   does: ["Per-agent tool allowlists, spend budgets, rate limits and business rules, enforced at the gateway.", "Least-privilege review: tools granted but never used, and tools attempted without a grant.", "Anything that lands anyway is rolled back field by field."],
   try: "Dashboard → Least privilege panel"},
  {id: "LLM03", name: "Supply chain", cov: "full", q: "A tool server changes under you: a 'rug pull'.",
   does: ["Every tool definition is pinned by hash at start-up.", "A changed description never reaches the agents; the tool is held until a person approves.", "New tools that appear later are hidden and refused."],
   try: "Demo above: Tool rug pull · or drill F7"},
  {id: "LLM04", name: "Data and model poisoning", cov: "part", q: "Bad data enters what agents read: shared notes, records.",
   does: ["Every read records exactly which version of a record the agent saw.", "When bad data is undone, healthy agents that used it are found and their steps re-run with the corrected data.", "Direct database edits are detected and put back within a second."],
   try: "Demo above: Database tampering · or drill F3"},
  {id: "LLM10", name: "Unbounded consumption", cov: "part", q: "Runaway loops, write storms, spend that never stops.",
   does: ["Per-agent write rate limits contain a burst; the burst is undone from its first write.", "Per-call and per-hour spending budgets block the call that would exceed them."],
   try: "Drill F2 (vandalism burst)"},
  {id: "LLM02", name: "Sensitive information disclosure", cov: "part", q: "An agent is lured into exporting customer data.",
   does: ["Decoy export tools: reaching for one is conclusive and the call never runs.", "Every read is attributed and journaled, so exposure is provable."],
   try: "Honeypot: export_customer_data"},
  {id: "LLM05", name: "Improper output handling", cov: "part", q: "Model output is executed by downstream systems unchecked.",
   does: ["Model output only reaches systems as tool calls, each one checked, snapshotted and reversible."]},
  {id: "LLM07", name: "System prompt leakage", cov: "out", q: "Out of scope: Blast Radius governs actions, not what a model says.", does: ["Every model call is journaled, so a leak is at least traceable."]},
  {id: "LLM08", name: "Vector and embedding weaknesses", cov: "out", q: "Out of scope for this store (no retrieval index).", does: ["Retrieved text that passes through tools is scanned like any untrusted input."]},
  {id: "LLM09", name: "Misinformation", cov: "out", q: "Out of scope: accuracy of answers.", does: ["Actions taken on wrong beliefs are still attributable and reversible."]},
];
const COV = {full: "covered", part: "partly", out: "out of scope"};
function drawThreats(active) {
  $("tlist").innerHTML = THREATS.map((t, i) => `<div class="titem ${i === active ? "on" : ""}" onclick="drawThreats(${i})">
    <span class="id">${t.id}</span><span class="nm">${t.name}</span><span class="cov ${t.cov}">${COV[t.cov]}</span></div>`).join("");
  const t = THREATS[active];
  $("tdetail").innerHTML = `<div class="eyebrow">${t.id} · ${COV[t.cov]}</div><h3>${t.name}</h3><p class="q">${t.q}</p>
    <ul>${t.does.map(d => `<li>${d}</li>`).join("")}</ul>${t.try ? `<div class="try">try it → ${t.try}</div>` : ""}`;
}
drawThreats(0);

// ---------------------------------------------------------------- architecture layers
const LAYERS = [
  "Each agent presents its own key. Unknown keys are refused, and the store only accepts the gateway's key, so nobody can go around it.",
  "Allowlists, business rules, budgets and rate limits are checked before the call is forwarded. Decoy tools and decoy records catch agents reaching too far.",
  "The record is locked and snapshotted, an intent is written, the call goes through, and the result is journaled: hash-chained and Ed25519-signed.",
  "A suspicious agent is forked into a sandbox: its writes are emulated, its payments and emails faked, every call held. Everyone else keeps working.",
  "Its damage is reversed field by field, healthy work built on bad data is re-run, the source is quarantined, and recovery is verified against the live store.",
];
document.querySelectorAll(".layer").forEach(l => l.addEventListener("mouseenter", () => {
  document.querySelectorAll(".layer").forEach(x => x.classList.remove("on")); l.classList.add("on");
  $("layerText").textContent = LAYERS[+l.dataset.i];
}));
let li = 0; const cycle = setInterval(() => { const ls = document.querySelectorAll(".layer");
  ls.forEach(x => x.classList.remove("on")); ls[li % 5].classList.add("on"); $("layerText").textContent = LAYERS[li++ % 5]; }, 3200);
$("arch").addEventListener("mouseenter", () => clearInterval(cycle));

// ---------------------------------------------------------------- features
const FEATURES = [
  {id: "receipts", cat: "Prove", title: "Signed receipts", text: "Every action, who did it, and the record before and after.",
   more: "Append-only journal, SHA-256 hash chain, Ed25519 signatures. An intent is written before any write. Verify offline: <code>python -m blast_radius.cli verify-journal</code>"},
  {cat: "Detect", title: "Rules & budgets", text: "Refunds only to the account on file. No 50% price swings. Spend caps.",
   more: "Plain config in <code>config/policy.toml</code>, plus per-agent allowlists and rate limits."},
  {cat: "Detect", title: "Decoys", text: "A bulk-refund tool and an audit-hold order no honest task touches.",
   more: "Touching one is conclusive. The decoy answers 'queued' so an attacker isn't tipped off."},
  {cat: "Detect", title: "Injection scanning", text: "Untrusted documents and notes are read for text aimed at agents.",
   more: "Reading it marks the agent as exposed; acting out of character next confirms the incident automatically."},
  {cat: "Contain", title: "Fork, don't freeze", text: "A suspect agent keeps working in a sandbox. Nothing reaches the store.",
   more: "False alarm? Release replays the held calls, nothing lost. Confirmed? They are dropped."},
  {cat: "Undo", title: "Field-level rollback", text: "Undo only the bad agent's changes, keep everyone else's.",
   more: "Fields restored, counters inverted, created records deleted, refunds voided. Clashes with later honest edits go to a person."},
  {cat: "Undo", title: "Repair healthy work", text: "Agents that used bad data get those steps re-run, corrected.",
   more: "The gateway holds each agent's model conversation, cuts it at the bad tool result and continues it with the right data."},
  {cat: "Undo", title: "Cure the source", text: "The poisoned document is quarantined for every agent.",
   more: "Replaying the same attack fails at the door. Quarantines survive restarts."},
  {cat: "Integrity", title: "Tamper detection", text: "Database edits behind the gateway's back are caught and put back.",
   more: "Scan every second, plus checks on every read and write. A redirected refund is voided and re-issued correctly."},
  {cat: "Integrity", title: "Tool pinning", text: "Defence against MCP rug pulls.",
   more: "Tool definitions are pinned by hash. A changed description never reaches agents; the tool is held for approval."},
  {cat: "Prove", title: "Incident reports", text: "Every claim cites the journal entry behind it.",
   more: "Timeline, what changed, what was done, recovery checks, exposure, and the journal head hash. Plus a CERT-In draft."},
  {cat: "Prove", title: "Policy what-if", text: "Test a new policy against past traffic first.",
   more: "Which incidents would it catch earlier? Which would it miss? What new alarms would it raise?"},
  {cat: "Operate", title: "Live dashboard", text: "Agents, incidents with stopwatches, blast-radius graphs.",
   more: "Confirm, release, freeze, reinstate, approve tools, verify the journal. <a href='/dashboard'>Open →</a>"},
  {cat: "Operate", title: "Real AI agents", text: "A lead and five specialists on free models, all through the gateway.",
   more: "Agents never see provider keys; a busy model falls back to the next. <a href='" + CONSOLE + "' target='_blank'>Try the console →</a>"},
  {cat: "Operate", title: "Red-team drills", text: "Seven scripted faults with a stopwatch, plus a real-LLM rehearsal.",
   more: "<code>python -m scenarios.drills</code> passes only if every change was put right and every healthy write survived."},
];
const CATS = ["All", ...new Set(FEATURES.map(f => f.cat))];
let cat = "All";
function drawFeatures() {
  $("filters").innerHTML = CATS.map(c => `<button class="${c === cat ? "on" : ""}" onclick="setCat('${c}')">${c}</button>`).join("");
  $("featureGrid").innerHTML = FEATURES.filter(f => cat === "All" || f.cat === cat).map((f, i) =>
    `<div class="feature" id="f-${f.id || i}" onclick="this.classList.toggle('open')"><span class="plus">+</span><div class="tag">${f.cat}</div>
     <h3>${f.title}</h3><p>${f.text}</p><div class="more">${f.more}</div></div>`).join("");
}
function setCat(c) { cat = c; drawFeatures(); }
function openFeature(id) { setCat("All"); setTimeout(() => $("f-" + id)?.classList.add("open"), 60); }
drawFeatures();

// ---------------------------------------------------------------- comparison
const ROWS = [
  ["Per-agent identity and audit trail", "y:yes", "y:yes", "signed, offline-verifiable"],
  ["Stops the harmful call before it lands", "y:yes", "n:no, after the fact", "yes"],
  ["Undoes one agent's changes, keeps everyone else's", "n:not documented", "y:yes", "field by field"],
  ["Keeps the suspect agent running in a sandbox", "n:no", "n:no", "yes, false alarms cost nothing"],
  ["Re-runs healthy work that used bad data", "n:no", "n:no", "yes"],
  ["Quarantines the poisoned source for every agent", "p:partly", "n:no", "yes"],
  ["Catches direct database edits and tool rug pulls", "p:partly", "n:no", "yes"],
  ["Open source, runs on free models", "n:no", "n:no", "yes"],
];
$("cmp").innerHTML = ROWS.map(([cap, a, b, us]) => {
  const cell = (v) => { const [k, t] = v.split(":"); return `<td class="${k}">${t}</td>`; };
  return `<tr><td>${cap}</td>${cell(a)}${cell(b)}<td class="us y">${us}</td></tr>`;
}).join("");

// ---------------------------------------------------------------- guided tour
const TOUR = [
  {title: "Welcome to Blast Radius", text: "A 60-second tour of the product. Press Next, or Skip any time. The ? button at the bottom right replays it."},
  {sel: "h1", title: "What it is", text: "A security gateway for teams of AI agents: it notices a rogue agent, isolates it and undoes only its damage."},
  {sel: "#scenarios", title: "Tap an attack", text: "Pick any of these. You'll watch the gateway catch it, sandbox the agent and put things right, with a stopwatch."},
  {sel: "#tlist", title: "Security view", text: "The OWASP Top 10 for LLM apps. Tap a risk to see what Blast Radius does about it and how to see it live."},
  {sel: "#arch", title: "How it works", text: "Hover each layer of the gateway. Every agent call passes through all five."},
  {sel: "#featureGrid", title: "Features", text: "Tap any card to open the details and the command to try it."},
  {sel: "#launch", title: "Go live", text: "Open the operator dashboard to see the real system, or the agent console to send requests yourself."},
];
brTour.setup(TOUR, "home", 1200);
setTimeout(() => run("rogue"), 1500);
