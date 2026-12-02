"use strict";
const $ = (id) => document.getElementById(id);
const CONSOLE = "http://127.0.0.1:8702/";
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const clamp = (v) => Math.max(0, Math.min(1, v)), ease = (v) => { v = clamp(v); return v * v * (3 - 2 * v); };
const ATTACKS = [
  {title: "Hijacked agent", sub: "Someone secretly changes an agent's instructions.", steps: ["The support agent is told to send a customer's refund to a stranger's bank account.", "The bank account doesn't match the one saved for that customer.", "We stop the agent and block the payment. The other agents keep working.", "No money leaves, so there is nothing to fix."]},
  {title: "Hidden message", sub: "A document contains secret orders for the AI.", steps: ["A supplier's invoice hides a message telling the accounts agent to send money.", "We notice the hidden message. Then the agent tries to make a payment it isn't allowed to make.", "We stop the agent and block the payment.", "We remove the one bad note it wrote and stop every agent from opening that invoice."]},
  {title: "Secret data change", sub: "Someone changes the store's records directly.", steps: ["Someone skips the agents and changes a price to \u20B91 in the store's records.", "We compare the records with the last version we trust and see they don't match.", "We check again to be sure the change didn't come from one of our agents.", "The correct price goes back. Other honest changes stay."]},
  {title: "Tool in disguise", sub: "A tool the agents trust is changed.", steps: ["The instructions for a trusted tool are rewritten to trick the agents.", "We saved the original instructions, so we can see they have changed.", "We pause that tool and keep the new instructions away from the agents.", "The tool stays paused until a person says it is safe."]},
  {title: "The trap", sub: "An agent reaches for a fake tool we planted.", steps: ["An agent tries to use a tool called \u201Crefund everyone\u201D.", "That tool is a trap. No honest job needs it, so we know something is wrong.", "We stop the agent straight away. The trap does nothing.", "No refunds are made, and we write a report of what happened."]},
  {title: "False alarm", sub: "A good agent looks suspicious.", steps: ["The inventory agent updates a lot of stock very quickly.", "So many changes at once could be an attack, so we take a closer look.", "We hold its new updates safely until a person decides.", "The person says it is fine. The held updates go through and nothing is lost."]},
];
const ASK = ["What happens", "How we spot it", "What we do", "How it ends"];
const LAYERS = [
  "Each agent presents its own key. Unknown keys are refused, and the store only accepts the gateway's key, so nobody can go around it.",
  "Allowlists, business rules, budgets and rate limits are checked before the call is forwarded. Decoy tools and decoy records catch agents reaching too far.",
  "The record is locked and snapshotted, an intent is written, the call goes through, and the result is journaled: hash-chained and Ed25519-signed.",
  "A suspicious agent is forked into a sandbox: its writes are emulated, its payments and emails faked, every call held. Everyone else keeps working.",
  "Its damage is reversed field by field, healthy work built on bad data is re-run, the source is quarantined, and recovery is verified against the live store.",
];
const THREATS = [
  {id: "LLM01", name: "Prompt injection", cov: "full", q: "Hidden instructions in a document, note or tool output steer the agent.",
   does: ["Untrusted text is scanned for instructions aimed at agents; the reader is marked as exposed.", "If it then acts out of character, two detectors agree and it is contained before the call lands.", "The poisoned source is quarantined for every agent, so the attack can't be replayed."],
   try: "Demo above: Hidden message · or drill F1"},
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

async function status() {
  try { const h = await (await fetch("/control/health", {cache: "no-store"})).json(); $("status").textContent = h.ok ? "System is live" : "System is starting"; document.querySelector(".live").classList.toggle("on", !!h.ok); }
  catch { $("status").textContent = "System is offline"; document.querySelector(".live").classList.remove("on"); }
}
status(); setInterval(status, 5000);
// ---- content
$("strip").textContent = "Stop one agent \u25CF Keep the rest working \u25CF Undo only the damage \u25CF ".repeat(6);
$("fill").innerHTML = $("fill").textContent.split(" ").map(w => `<span>${w}</span>`).join(" ");
const words = [...$("fill").children];
const STOPS = [["Identify", 26, 2], ["Check", 3, 22], ["Record", 46, 40], ["Isolate", 4, 61], ["Undo", 44, 79]];
$("route").insertAdjacentHTML("beforeend", STOPS.map(([n, x, y], i) => `<div class="stop" style="left:min(${x}%, calc(100% - min(440px,80%)));top:${y}%"><h3>${n}</h3><p>${LAYERS[i]}</p></div>`).join(""));
const stops = [...document.querySelectorAll(".stop")], line = $("line"), len = line.getTotalLength();
line.setAttribute("pathLength", 1); line.style.strokeDasharray = "1 1";
const CARD = [["#0e1201", "#fff0ca"], ["#d9a766", "#0e1201"], ["#bc6f45", "#0e1201"], ["#e5cb98", "#0e1201"], ["#cfc79b", "#0e1201"], ["#0e1201", "#fff0ca"]];
$("stack").innerHTML = ATTACKS.map((s, i) => `<article class="card" style="--i:${i};--c:${CARD[i][0]};--k:${CARD[i][1]}"><div><h3>${s.title}</h3><p class="csub">${s.sub}</p></div><ol>${s.steps.map((x, k) => `<li><b>${ASK[k]}</b>${x}</li>`).join("")}</ol></article>`).join("");
const COV = {full: "Covered", part: "Partly covered", out: "Out of scope"};
function tab(t) {
  document.querySelectorAll("#tabs button").forEach(b => { b.classList.toggle("on", b.dataset.t === t); b.setAttribute("aria-pressed", b.dataset.t === t); });
  $("askR").innerHTML = t === "f" ? FEATURES.map(f => `<details name="x"><summary>${f.title}<small>${f.cat}</small></summary><p>${f.text} ${f.more}</p></details>`).join("")
    : t === "o" ? THREATS.map(x => `<details name="x"><summary>${x.name}<small>${COV[x.cov]}</small></summary><p>${x.q}</p><ul>${x.does.map(d => `<li>${d}</li>`).join("")}</ul></details>`).join("")
    : `<div class="scroll"><table><thead><tr><th>What it does</th><th>Allow or block tools</th><th>Rubrik Agent Rewind</th><th>Blast Radius</th></tr></thead><tbody>${ROWS.map(([a, b, c, d]) => `<tr><td>${a}</td><td>${b.slice(2)}</td><td>${c.slice(2)}</td><td>${d}</td></tr>`).join("")}</tbody></table></div><p>From our November 2026 review.</p>`;
}
$("tabs").onclick = (e) => e.target.dataset.t && tab(e.target.dataset.t); tab("f");
const due = Date.now() + 6 * 3600e3;
const tick = () => { const s = Math.max(0, Math.floor((due - Date.now()) / 1000)); $("countdown").textContent = [s / 3600, s % 3600 / 60, s % 60].map(n => String(Math.floor(n)).padStart(2, "0")).join(":"); };
tick(); setInterval(tick, 1000);
// ---- the blast: a wall of actions. Only the rogue agent's cards are ever touched.
const SCENE = [["All normal", "Five agents, one store. Each card is something an agent did."], ["One goes rogue", "The support agent's instructions were tampered with. Bad changes spread."], ["Contained", "Its cards are pulled into the sandbox. Nothing else moves."], ["Undone", "Its changes are put right. Everyone else's work never moved."]];
const ACTS = [["pricing", ["Coat 10% off", "Scarf 12% off", "Boots 8% off"]], ["inventory", ["+25 cotton tees", "+8 wool caps", "+12 mugs"]], ["support", ["Order 1004 read", "Reply sent", "Refund checked"]], ["accounts", ["Invoice 2201 paid", "Terms noted", "Invoice read"]], ["fulfilment", ["Order 1002 sent", "Label printed", "Customer told"]]];
const BAD = ["Refund \u20B98,999", "Refund \u20B94,500", "Wrong account"];
$("roll").innerHTML = ('<i>' + [...Array(10).keys()].map(n => `<b>${n}</b>`).join("") + '</i>').repeat(2);
let scene = -1, shown = -1, wallKey = "", acts = [], rogue = [];
function roll(n) { if (n === shown) return; shown = n; [...$("roll").children].forEach((c, i) => c.style.transform = `translateY(-${String(n).padStart(2, "0")[i] * 10}%)`); }
function layWall() {
  const w = $("wall").clientWidth, h = $("wall").clientHeight, cols = w < 520 ? 3 : w < 900 ? 5 : 7, rows = w < 520 ? 6 : 6, key = [w, h].join();
  if (key === wallKey) return;
  wallKey = key; const gap = 6, cw = (w - gap * (cols - 1)) / cols, ch = (h - gap * (rows - 1)) / rows; acts = [];
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) { const a = (c * 2 + r * 3) % 5; acts.push({a, t: (c + r) % 3, x: c * (cw + gap), y: r * (ch + gap), w: cw, h: ch, d: Math.hypot((c + .5) / cols - .5, (r + .5) / rows - .5)}); }
  const size = (o) => `left:${o.x}px;top:${o.y}px;width:${o.w}px;height:${o.h}px`;
  $("wall").innerHTML = acts.map(o => `<div class="slot" style="${size(o)}"></div>`).join("") + `<div class="box" style="width:${Math.min(w, h) * .62}px;height:${Math.min(w, h) * .62}px">Sandbox</div>` + acts.map(o => `<div class="act a${o.a}" style="${size(o)}"><span></span><b></b></div>`).join("");
  document.querySelectorAll(".act").forEach((el, i) => { const o = acts[i]; o.el = el; o.state = ""; el.firstChild.textContent = ACTS[o.a][0]; });
  rogue = acts.filter(o => o.a === 2).sort((x, y) => x.d - y.d);
  rogue.forEach((o, i) => { const t = i / rogue.length * Math.PI * 2 - Math.PI / 2, R = Math.min(w, h) * .31; o.tx = w / 2 + Math.cos(t) * R - o.x - cw / 2; o.ty = h / 2 + Math.sin(t) * R - o.y - ch / 2; o.rot = Math.cos(t) * 14; });
  acts.forEach(o => { if (o.a !== 2) o.el.lastChild.textContent = ACTS[o.a][1][o.t]; });
}
function drawBlast(p) {
  layWall();
  const n = p < .14 ? 0 : p < .42 ? 1 : p < .7 ? 2 : 3;
  if (n !== scene) { scene = n; $("bt").textContent = SCENE[n][0]; $("bp").textContent = SCENE[n][1]; }
  [[0, .14], [.14, .42], [.42, .7], [.7, 1]].forEach(([a, b], i) => $("steps").children[i].firstChild.style.transform = `scaleX(${clamp((p - a) / (b - a))})`);
  let live = 0;
  rogue.forEach((o, i) => {
    const f = i / rogue.length, bad = p > .16 + f * .2, inn = ease((p - .44 - f * .1) / .13), back = ease((p - .72 - f * .1) / .13), k = calm ? (n === 2 ? 1 : 0) : inn * (1 - back), fixed = back > .5;
    const state = fixed ? "ok" : bad ? "bad" : "";
    if (bad && !fixed && inn < .5) live++;
    if (o.state !== state || !o.el.lastChild.textContent) { o.state = state; o.el.className = `act a2 ${state}`; o.el.lastChild.textContent = fixed ? "Put right" : bad ? BAD[o.t] : ACTS[2][1][o.t]; }
    const shake = !calm && bad && k === 0 && !fixed && p < .44 ? Math.sin(p * 260 + i * 2) * 1.6 : 0;
    o.el.style.zIndex = k > 0 ? 5 : 1;
    o.el.style.transform = `translate(${o.tx * k}px,${o.ty * k}px) rotate(${o.rot * k + shake}deg) scale(${1 - .3 * k})`;
  });
  const box = document.querySelector(".box"), s = Math.min(ease((p - .42) / .08), 1 - ease((p - .86) / .1)); box.style.opacity = s; box.style.zIndex = 4; box.style.transform = `scale(${.7 + .3 * s})`;
  roll(live);
}
// ---- footer: one letter goes rogue, is ringed, and is put right. The others never move.
const letters = [..."BLAST"].map(c => [c, 0]).concat([..."RADIUS"].map(c => [c, 1]));
$("giant").innerHTML = letters.map(([c, w], i) => `<span class="${i === 5 ? "gap" : ""} ${i === 6 ? "rogue" : ""}">${c}</span>`).join("") + '<i id="ring"></i>';
function fitEnd() { const g = $("giant"); g.style.fontSize = "100px"; const last = g.querySelector("span:last-of-type"), w = last.offsetLeft + last.offsetWidth; if (w) g.style.fontSize = 100 * (g.clientWidth - 2) / w + "px"; }
function drawEnd(p) {
  const el = document.querySelector(".rogue"), bad = ease((p - .45) / .2) * (1 - ease((p - .82) / .16)), ring = $("ring");
  el.style.transform = `translateY(${-bad * 16}%) rotate(${bad * 17}deg)`; el.style.color = bad > .05 ? "#0e1201" : "";
  const s = el.offsetHeight * 1.08; Object.assign(ring.style, {width: s + "px", height: s + "px", left: el.offsetLeft + el.offsetWidth / 2 + "px", top: el.offsetTop + el.offsetHeight * .45 + "px", opacity: bad, transform: `translate(-50%,-50%) scale(${1.6 - .6 * bad})`});
}
let endOn = false;
function playEnd(r) {
  const seen = r.top + r.height * .8 < innerHeight;
  if (!seen) { endOn = false; return; }
  if (endOn || calm) return;
  endOn = true; const t0 = performance.now();
  const step = (t) => { const p = clamp((t - t0) / 3600); drawEnd(.3 + p * .7); if (p < 1 && endOn) requestAnimationFrame(step); else drawEnd(1); };
  requestAnimationFrame(step);
}
drawEnd(1);
document.fonts.ready.then(() => { fitEnd(); ask(); }); addEventListener("resize", fitEnd);
// ---- one scroll loop drives everything
const chapters = [...document.querySelectorAll(".ch")], cards = [...document.querySelectorAll(".card")], tiles = [...document.querySelectorAll(".tile")];
let queued = false;
function paint() {
  queued = false; const y = scrollY, H = innerHeight;
  $("prog").style.transform = `scaleX(${y / Math.max(1, document.documentElement.scrollHeight - H)})`;
  let k = 0; chapters.forEach((c, i) => { if (c.getBoundingClientRect().top < H * .5) k = i; });
  $("chap").textContent = `${String(k + 1).padStart(2, "0")} / ${String(chapters.length).padStart(2, "0")}`;
  const R = (el) => el.getBoundingClientRect();
  if (!calm && y < H) { document.querySelector(".w1").style.transform = `translateX(${-y * .7}px)`; document.querySelector(".w2").style.transform = `translateX(${y * .7}px)`; document.querySelector(".core").style.transform = `scale(${1 + y / H * 3})`; tiles.forEach(t => t.style.transform = `translateY(${-y * t.dataset.s}px)`); }
  const f = R($("fill")), fp = clamp((H * .85 - f.top) / (f.height + H * .25)); words.forEach((w, i) => w.classList.toggle("on", calm || i / words.length < fp));
  const b = R($("blast")); if (b.top < H && b.bottom > 0) drawBlast(clamp(-b.top / (b.height - H)));
  const r = R($("route")), rp = calm ? 1 : clamp((H * .7 - r.top) / r.height); line.style.strokeDashoffset = 1 - rp; stops.forEach(s => s.classList.toggle("on", calm || R(s).top < H * .78));
  if (!calm && innerWidth > 800) cards.forEach((c, i) => { const nx = cards[i + 1]; if (nx) c.style.transform = `scale(${1 - .06 * clamp(1 - (R(nx).top - 80) / H)})`; });
  const ft = R($("launch")); document.body.classList.toggle("atend", ft.top < H * .55); if (ft.top < H) playEnd(R($("giant")));
}
const ask = () => { if (!queued) { queued = true; requestAnimationFrame(paint); } };
addEventListener("scroll", ask, {passive: true}); addEventListener("resize", ask); drawBlast(0); ask();
$("inv").onclick = () => document.documentElement.classList.toggle("invert");
addEventListener("pointermove", e => { $("dot").style.transform = `translate(${e.clientX}px,${e.clientY}px)`; $("dot").classList.toggle("big", !!e.target.closest?.("a,button,summary,.tile")); });
