/* Loading screen: counts up while fonts load, as the blast grows; then it closes to a point. Once per tab. */
(function(){"use strict";let seen;try{seen=sessionStorage.getItem("brLoaded");sessionStorage.setItem("brLoaded","1")}catch{}
window.brReady=new Promise(ok=>{if(seen||matchMedia("(prefers-reduced-motion: reduce)").matches)return ok();
const el=document.createElement("div");el.id="load";el.innerHTML='<i style="--c:#bc6f45"></i><i style="--c:#fff0ca"></i><i style="--c:#0e1201"></i><b>0</b><small>Arming the kill switch. Click to skip.</small>';document.body.append(el);
const n=el.querySelector("b"),r=[...el.querySelectorAll("i")],t0=performance.now();let done=false,fonts=false;(document.fonts?.ready||Promise.resolve()).then(()=>fonts=true);
const end=()=>{if(done)return;done=true;el.classList.add("out");setTimeout(()=>el.remove(),950);ok()};el.onclick=end;setTimeout(end,3500);
(function f(t){if(done)return;let k=Math.min(1,(t-t0)/1700);if(!fonts)k=Math.min(k,.92);k=k<0?0:k;const e=1-(1-k)**3;n.textContent=Math.round(e*100);r.forEach((x,i)=>x.style.setProperty("--s",Math.max(0,e*110-i*22)+"vmax"));k>=1?setTimeout(end,200):requestAnimationFrame(f)})(t0)})})();
