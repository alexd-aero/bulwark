// Bulwark's dashboard. Plain modules, no build step, no inline handlers (strict CSP):
// everything is wired through data-act attributes and one delegated listener. All
// paths are relative, so it works at / and under a host's mount (/__gate/bulwark/).
//   ui.js        words, icons, pieces of markup, painting, menus, dialogs
//   state.js     what the pages share, and how to ask the app
//   watch.js     overview, live log         threats.js   waves, patterns (graph.js)
//   addresses.js banned, devices, look up, the drawer (sources.js)
//   setup.js     blocklists, reporting, settings
import { $, $$, h, fmtN, ic, ICONS, card, empty, skeleton, closeMenu, toast, isIp } from "./ui.js?v=3.1.0";
import { S, api, underHost } from "./state.js?v=3.1.0";
import { overview, log, logLive, drawHeat, standing } from "./watch.js?v=3.1.0";
import { waves, patterns, words } from "./threats.js?v=3.1.0";
import { banned, devices, inspect, loadDevices, ipActs, openIp, closeDrawer } from "./addresses.js?v=3.1.0";
import { lists, vendors, settings, learnLists } from "./setup.js?v=3.1.0";

const PAGES = { overview, log, waves, patterns, inspect, addresses: banned, devices, lists, vendors, settings };
const app = $("#app"), nav = $("#nav"), side = $("#side");
for (const i of $$("[data-i]")) i.innerHTML = ICONS[i.dataset.i] || "";

// ------------------------------------------------------------------ the frame around every page
const mark = document.createElement("i"); mark.className = "nav-m"; nav.prepend(mark);
function moveMark() { const a = $(".nl.on", nav); mark.style.opacity = a ? 1 : 0; if (a) { mark.style.transform = `translateY(${a.offsetTop}px)`; mark.style.height = `${a.offsetHeight}px`; } }
addEventListener("resize", moveMark); document.fonts?.ready.then(moveMark);
function frame() {
  const o = S.ov; if (!o) return;
  const st = standing(o), hosts = [...new Set(o.sensors.map((s) => s.host || "your host"))], n = st.top.length, wb = $("#waveBadge");
  wb.hidden = !n; wb.textContent = n; wb.className = `badge${st.k === "bad" ? " bad" : ""}`;
  $("#banCount").textContent = o.bans ? fmtN(o.bans) : "";
  $("#brandSub").textContent = hosts.length > 1 ? `Guarding ${hosts.length} hosts` : hosts.length ? `Guarding ${hosts[0]}` : "No host connected";
  $("#version").textContent = `v${o.version}`;
  const s = $("#state"), gone = !S.live && S.wasLive, k = gone ? "" : hosts.length ? st.k : "warn", w = gone ? "Reconnecting" : hosts.length ? st.short : "No host connected";
  $(".dot", s).className = `dot ${k}`; $("span", s).textContent = w; s.title = w; s.setAttribute("aria-label", w); s.href = st.k === "ok" ? "#/" : "#/waves";
}
const small = async () => { const o = await api("overview?span=1h"); S.ov = S.ov ? { ...S.ov, alerts: o.alerts, bans: o.bans, sensors: o.sensors, strictUntil: o.strictUntil, version: o.version } : null; if (!S.ov) { S.ov = o; frame(); S.ov = null; } else frame(); };

// ------------------------------------------------------------------ going places
let turn = 0;
async function show(view) {
  const same = S.view === view, page = PAGES[view], t = ++turn;
  if (!same) { PAGES[S.view]?.leave?.(); app.replaceChildren(); app.classList.remove("enter"); if (S.view) scrollTo(0, 0); }
  S.view = view;
  for (const a of $$(".nl[data-v]", nav)) { const on = a.dataset.v === view; a.classList.toggle("on", on); if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
  moveMark(); side.classList.remove("on"); if (!$("#drawer").classList.contains("on")) $("#scrim").classList.remove("on");
  $("#crumb").innerHTML = page.group ? `<span>${page.group}</span>${ICONS.right}${page.title}` : page.title; document.title = view === "overview" ? "Bulwark" : `${page.title} · Bulwark`;
  const enter = () => { if (!same) { void app.offsetWidth; app.classList.add("enter"); setTimeout(() => app.classList.remove("enter"), 700); } };
  if (page.ready()) { page.render(); enter(); } else if (!same) app.innerHTML = skeleton(view === "overview" ? 3 : 2);
  const hadIt = page.ready();
  try { if (page.load) await page.load(); if (t !== turn) return; if (!hadIt) app.replaceChildren(); await page.render(); frame(); if (!hadIt) enter(); }
  catch (e) { if (t !== turn) return; if (hadIt) toast(e.message, "bad"); else app.innerHTML = `<div style="padding-top:20px">${card("", `${empty("alert", "This page couldn't load", h(e.message))}<div style="display:grid;justify-items:center;padding-bottom:36px"><button class="btn" data-act="again">Try again</button></div>`)}</div>`; }
}
S.repaint = async () => { const p = PAGES[S.view]; if (S.view === "vendors") await p.load(); p.render(); };
S.reload = () => show(S.view);
function route() {
  closeMenu(); closePalette();
  const [, name = "", rest = ""] = /^#\/?([^/?]*)\/?([^?]*)/.exec(location.hash) || [], arg = rest ? decodeURIComponent(rest).trim() : "";
  if (name === "ip" && arg) { if (!S.view) show("overview"); openIp(arg); return; }        // a notice on the host's dashboard links here
  if (name !== "inspect" || arg || S.view !== "inspect") closeDrawer();
  if (name === "inspect") { const was = S.insIp; S.insIp = arg; if (S.view === "inspect" && was !== arg) S.insTok = null; }
  show(PAGES[name] ? name : "overview");
}
addEventListener("hashchange", route);
if (underHost) $("#backHost").hidden = false;

// ------------------------------------------------------------------ kept fresh
const last = {};
setInterval(async () => {
  if (document.hidden || $(".dlg-w") || S.busy) return;
  const page = PAGES[S.view], now = Date.now();
  if (page?.every && now - (last.page || 0) >= page.every && page.ready()) {
    last.page = now; S.busy = true; const v = S.view;
    try { await page.load(); if (S.view === v && document.activeElement?.closest?.("#app") === null | !/INPUT|TEXTAREA/.test(document.activeElement?.nodeName || "")) page.render(); if (v === "overview") frame(); } catch { /* the next time */ } finally { S.busy = false; }
  }
  if (now - (last.small || 0) >= 20e3 && S.view !== "overview") { last.small = now; small().catch(() => {}); }
  if (now - (last.dev || now) >= 60e3 && S.view !== "devices") { last.dev = now; loadDevices().catch(() => {}); } else last.dev ||= now;
}, 1000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) last.page = last.small = 0; });
addEventListener("scroll", () => $("#top").classList.toggle("scrolled", scrollY > 6), { passive: true });
function live() {
  const es = new EventSource("api/stream"), set = (on) => { S.live = on; if (on) S.wasLive = true; $("#liveDot").classList.toggle("on", on); frame(); };
  es.onopen = () => { const again = S.wasLive && !S.live; set(true); if (again && S.view === "log" && !S.paused) S.reload(); }; es.onerror = () => set(false);
  es.addEventListener("log", (m) => logLive(JSON.parse(m.data)));
  es.addEventListener("alert", (m) => {
    const { change, alert } = JSON.parse(m.data);
    if (change !== "closed" && alert.sev !== "info" && (alert.members || []).join() !== S.told) { S.told = (alert.members || []).join(); toast(words(alert)[0], alert.sev === "critical" ? "bad" : ""); }
    if (S.ov) { S.ov.alerts = [alert, ...(S.ov.alerts || []).filter((a) => a.key !== alert.key)].filter((a) => a.open); frame(); }
  });
}

// ------------------------------------------------------------------ the palette: "/" or Ctrl K
let pal = null;
function closePalette() { if (!pal) return; const { el, back } = pal; pal = null; el.classList.remove("in"); setTimeout(() => el.remove(), 180); back?.focus?.({ preventScroll: true }); }
function openPalette() {
  if (pal) return;
  closeMenu();
  const el = document.createElement("div"); el.className = "pal"; el.setAttribute("role", "dialog"); el.setAttribute("aria-label", "Search");
  el.innerHTML = `<div><label>${ic("search")}<input placeholder="An address, a page, a pattern, or anything in the log" autocomplete="off" autocapitalize="off" spellcheck="false"><kbd>Esc</kbd></label><div class="pal-l"></div></div>`;
  $("#layer").append(el); pal = { el, back: document.activeElement }; requestAnimationFrame(() => el.classList.add("in"));
  const q = $("input", el), L = $(".pal-l", el); let items = [], at = 0;
  const icons = Object.fromEntries($$(".nl[data-v]", nav).map((a) => [a.dataset.v, a.firstElementChild.dataset.i]));
  const draw = () => {
    const s = q.value.trim(), low = s.toLowerCase(), go = (hash) => () => { location.hash = hash; if (location.hash === hash) S.reload(); }, inLog = (k, v) => () => { S.logF = { dec: "", sig: "", cat: "", q: "", ip: "", host: "", [k]: v }; if (S.view === "log") S.reload(); else location.hash = "#/log"; };
    items = [];
    if (isIp(s)) items.push({ g: "This address", i: "search", t: `Look up ${s}`, f: go(`#/inspect/${encodeURIComponent(s)}`) }, { i: "eye", t: "Quick look", f: () => openIp(s) }, { i: "list", t: "Its requests", f: inLog("ip", s) }, { i: "ban", t: `Ban ${s}`, f: () => run("ban", Object.assign(document.createElement("i"), { dataset: 0 }), s) });
    else {
      const pages = Object.entries(PAGES).filter(([, p]) => !s || p.title.toLowerCase().includes(low)); pages.forEach(([v, p], n) => items.push({ g: n ? "" : "Pages", i: icons[v], t: p.title, e: p.group || "", f: go(v === "overview" ? "#/" : `#/${v}`) }));
      if (s) { S.sigs.filter((x) => `${x.name} ${x.cve || ""}`.toLowerCase().includes(low)).slice(0, 5).forEach((x, n) => items.push({ g: n ? "" : "Patterns, in the log", i: "flow", t: x.name, e: x.cve || "", f: inLog("sig", x.id) })); (S.devices || []).filter((d) => d.name.toLowerCase().includes(low)).slice(0, 3).forEach((d, n) => items.push({ g: n ? "" : "Your devices", i: "device", t: d.name, f: go("#/devices") })); items.push({ g: "The log", i: "list", t: `Search it for "${s}"`, f: inLog("q", s) }); }
      else (S.insMeta?.recent || []).slice(0, 4).forEach((r, n) => items.push({ g: n ? "" : "Looked up lately", i: "search", t: r.ip, f: go(`#/inspect/${encodeURIComponent(r.ip)}`) }));
    }
    at = Math.min(at, items.length - 1);
    L.innerHTML = items.map((x, n) => `${x.g ? `<h6>${x.g}</h6>` : ""}<button data-n="${n}" class="${n === at ? "on" : ""}">${ic(x.i)}<span><b>${h(x.t)}</b>${x.e ? `<em>${h(x.e)}</em>` : ""}</span></button>`).join("");
  };
  const take = (n) => { const it = items[n]; if (!it) return; closePalette(); it.f(); };
  q.addEventListener("input", () => { at = 0; draw(); });
  el.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); closePalette(); } else if (e.key === "Enter") { e.preventDefault(); take(at); } else if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length; draw(); $(".on", L)?.scrollIntoView({ block: "nearest" }); } else if (e.key === "Tab") e.preventDefault(); });
  el.addEventListener("click", (e) => { e.stopPropagation(); const b = e.target.closest("[data-n]"); if (b) take(Number(b.dataset.n)); else if (e.target === el) closePalette(); });
  draw(); q.focus();
  if (!S.insMeta) api("inspect").then((m) => { S.insMeta = m; if (pal) draw(); }).catch(() => {});
}

// ------------------------------------------------------------------ events
const ACTS = {
  ...Object.assign({}, ...Object.values(PAGES).map((p) => p.acts || {})), ...ipActs,
  theme: (el) => window.bulwarkTheme(el.dataset.v), palette: openPalette, again: () => S.reload(),
  side() { side.classList.add("on"); $("#scrim").classList.add("on"); moveMark(); },
};
async function run(a, el, ip) { if (ip) el = { dataset: { ip } }; try { await ACTS[a]?.(el); } catch (e) { toast(e.message, "bad"); } }
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-act]");
  if (!e.target.closest(".menu") && !el?.dataset.act.startsWith("m-")) closeMenu();
  if (e.target.id === "scrim") { side.classList.remove("on"); if ($("#drawer").classList.contains("on")) closeDrawer(); else $("#scrim").classList.remove("on"); return; }
  if (!el || el.nodeName === "INPUT") return;
  if (el.nodeName === "A") { if (e.metaKey || e.ctrlKey || e.shiftKey) return; e.preventDefault(); }
  if (String(getSelection()) && el.matches(".lr, tr, div.row")) return;             // selecting text isn't a click
  run(el.dataset.act, el);
});
document.addEventListener("toggle", (e) => { const id = e.target?.dataset?.open; if (id) { const f = (S.folds ||= new Set()); if (e.target.open) f.add(id); else f.delete(id); } }, true);
document.addEventListener("keydown", (e) => {
  const typing = /INPUT|TEXTAREA/.test(document.activeElement?.nodeName || "");
  if ((e.key === "/" && !typing) || (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey))) { e.preventDefault(); openPalette(); }
  else if (e.key === "Escape" && !pal) { closeMenu(); if (side.classList.contains("on")) { side.classList.remove("on"); $("#scrim").classList.remove("on"); } else closeDrawer(); }
  else if ((e.key === "Enter" || e.key === " ") && e.target.matches?.('[role="button"][data-act]')) { e.preventDefault(); e.target.click(); }
});

// ------------------------------------------------------------------ go
api("lists").then((l) => { learnLists(l); if (S.view === "overview" && S.series) drawHeat(); else if (S.view === "log" && S.logs) PAGES.log.render(); }).catch(() => {});
loadDevices().catch(() => {});
live();
route();
if (S.view !== "overview") small().catch(() => {});
