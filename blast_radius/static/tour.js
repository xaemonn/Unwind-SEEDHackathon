/* Guided tour: spotlight one element at a time with a short "tap this" note.
   Usage: brTour.start([{sel: "#x", title: "...", text: "..."}], "page-key")
   Runs automatically once per page (remembered in this browser); the "?" button replays it. */
(function () {
  "use strict";
  const css = `
  .brt-shade { position: fixed; inset: 0; z-index: 9998; pointer-events: none; }
  .brt-hole { position: fixed; z-index: 9999; border-radius: 10px; box-shadow: 0 0 0 9999px rgba(27,21,16,.66);
              outline: 2px solid #ff6a13; outline-offset: 2px; transition: all .35s ease; pointer-events: none; }
  .brt-card { position: fixed; z-index: 10000; width: 340px; background: #fffdf6; color: #1b1411; border: 1px solid #ddd3c1;
              border-radius: 12px; padding: 20px 20px 16px; font: 15px/1.5 Inter, system-ui, -apple-system, "Segoe UI", sans-serif;
              box-shadow: 0 30px 70px -20px rgba(27,21,16,.6); transition: top .35s ease, left .35s ease; }
  .brt-card .k { font: 500 11px "IBM Plex Mono", ui-monospace, Consolas, monospace; color: #c94d05; letter-spacing: .14em; text-transform: uppercase;
                 display: inline-flex; align-items: center; gap: 8px; }
  .brt-card .k::before { content: ""; width: 6px; height: 6px; background: #ff6a13; }
  .brt-card h4 { margin: 8px 0 6px; font: 400 26px/1.1 Newsreader, Georgia, serif; letter-spacing: -.02em; }
  .brt-card p { margin: 0 0 16px; color: #5a5047; }
  .brt-row { display: flex; gap: 8px; align-items: center; }
  .brt-row .sp { flex: 1; }
  .brt-btn { border-radius: 5px !important; padding: 8px 14px !important; font: 500 11.5px "IBM Plex Mono", ui-monospace, monospace; text-transform: uppercase; letter-spacing: .06em;
             cursor: pointer; border: 1px solid #ddd3c1; background: transparent; color: #1b1411; }
  .brt-btn:hover { border-color: #1b1411; }
  .brt-btn.go { background: #1f0f0f; color: #fff; border-color: #1f0f0f; }
  .brt-help { position: fixed; right: 20px; bottom: 20px; z-index: 9000; width: 48px; height: 48px; border-radius: 50% !important; padding: 0 !important; text-transform: none !important;
              background: #ff6a13; color: #fff; font: 500 20px Newsreader, Georgia, serif !important; border: 0; cursor: pointer;
              box-shadow: 0 10px 30px -6px rgba(201,77,5,.6); transition: transform .2s; }
  .brt-help:hover { transform: scale(1.06); }`;
  const style = document.createElement("style"); style.textContent = css; document.head.appendChild(style);

  let steps = [], i = 0, hole, card, key;
  function el(tag, cls) { const e = document.createElement(tag); if (cls) e.className = cls; return e; }

  function place() {
    const s = steps[i];
    const target = s.sel ? document.querySelector(s.sel) : null;
    if (target) target.scrollIntoView({block: "center", behavior: "smooth"});
    setTimeout(() => {
      const r = target ? target.getBoundingClientRect() : {left: innerWidth / 2 - 1, top: innerHeight / 2 - 1, width: 2, height: 2};
      const pad = target ? 8 : 0;
      Object.assign(hole.style, {left: r.left - pad + "px", top: r.top - pad + "px", width: r.width + pad * 2 + "px", height: r.height + pad * 2 + "px"});
      card.innerHTML = `<div class="k">Step ${i + 1} of ${steps.length}</div><h4>${s.title}</h4><p>${s.text}</p>
        <div class="brt-row"><button class="brt-btn" data-a="skip">Skip tour</button><span class="sp"></span>
        ${i ? '<button class="brt-btn" data-a="back">Back</button>' : ""}
        <button class="brt-btn go" data-a="next">${i === steps.length - 1 ? "Done" : "Next"}</button></div>`;
      const cw = 340, ch = card.offsetHeight || 190;
      let left = r.left + r.width + 20, top = r.top;
      if (left + cw > innerWidth - 12) left = Math.max(12, r.left - cw - 20);
      if (left < 12 || !target) { left = Math.min(innerWidth - cw - 12, Math.max(12, r.left)); top = r.top + r.height + 18; }
      if (top + ch > innerHeight - 12) top = Math.max(12, r.top - ch - 18);
      if (!target) { left = innerWidth / 2 - cw / 2; top = innerHeight / 2 - ch / 2; }
      Object.assign(card.style, {left: left + "px", top: Math.max(12, top) + "px"});
    }, target ? 380 : 0);
  }
  function stop() { hole?.remove(); card?.remove(); hole = card = null; try { localStorage.setItem("brTour:" + key, "seen"); } catch {} }
  function start(list, pageKey, force) {
    key = pageKey;
    let seen = false; try { seen = localStorage.getItem("brTour:" + key) === "seen"; } catch {}
    if (seen && !force) return;
    steps = list.filter(s => !s.sel || document.querySelector(s.sel)); i = 0;
    stop(); hole = el("div", "brt-hole"); card = el("div", "brt-card");
    document.body.append(hole, card);
    card.addEventListener("click", e => {
      const a = e.target.dataset.a; if (!a) return;
      if (a === "skip") return stop();
      if (a === "back") i = Math.max(0, i - 1);
      if (a === "next") { if (i === steps.length - 1) return stop(); i++; }
      place();
    });
    addEventListener("keydown", e => { if (e.key === "Escape" && card) stop(); });
    place();
  }
  function helpButton(list, pageKey) {
    const b = el("button", "brt-help"); b.textContent = "?"; b.title = "Show the guided tour";
    b.onclick = () => start(list, pageKey, true); document.body.appendChild(b);
  }
  window.brTour = {start, helpButton, setup(list, pageKey, delay) { helpButton(list, pageKey); setTimeout(() => start(list, pageKey), delay ?? 900); }};
})();
