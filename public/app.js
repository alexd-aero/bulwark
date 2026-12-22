// Bulwark's dashboard. Plain modules, no build step, no inline handlers (strict CSP):
// everything is wired through data-act attributes and one delegated listener.
// All paths are relative, so it works at / and under a host's mount (/__gate/bulwark/).
import { TimeChart, Heatmap, fmtN, netName } from "./charts.js?v=1.8.0";
import { Workflow } from "./graph.js?v=1.8.0";

const $ = (s, el = document) => el.querySelector(s);
const app = $("#app");
const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ago = (t) => { if (!t) return "never"; const s = Math.max(0, (Date.now() - t) / 1000); return s < 5 ? "now" : s < 60 ? Math.floor(s) + "s ago" : s < 3600 ? Math.floor(s / 60) + "m ago" : s < 86400 ? Math.floor(s / 3600) + "h ago" : Math.floor(s / 86400) + "d ago"; };
const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const fmtB = (b) => { if (!b) return "0 B"; const u = ["B", "KB", "MB", "GB", "TB"]; const i = Math.min(4, Math.floor(Math.log(b) / Math.log(1024))); return (b / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i]; };
const flag = (cc) => /^[A-Z]{2}$/.test(cc || "") ? `<span class="flag" title="${cc}">${String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)))}</span>` : "";
const ICONS = {
  back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>',
  grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
  list: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/></svg>',
  wave: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M2 12c2.5-5 5-5 7.5 0s5 5 7.5 0 3.5-3 5-2"/><path d="M2 18c2.5-3 5-3 7.5 0s5 3 7.5 0 3.5-2 5-1" opacity=".5"/></svg>',
  graph: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="7" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.2 7.2 10.6 16M16.8 8.6 13.4 16M7.5 6.2l9 .7"/></svg>',
  ban: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/></svg>',
  layers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 13 9 5 9-5" opacity=".6"/></svg>',
  send: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M21 3 10 14M21 3l-7 18-4-7-7-4 18-7Z"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m20 20-4.8-4.8"/><path d="M10.5 7.5v6M7.5 10.5h6" opacity=".55"/></svg>',
  ext: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
  device: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><rect x="2" y="4" width="14" height="10" rx="1.5"/><path d="M6 18h6M9 14v4"/><rect x="17" y="8" width="5" height="12" rx="1.2"/></svg>',
  phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><rect x="6.5" y="2.5" width="11" height="19" rx="2.2"/><path d="M10.5 18.5h3"/></svg>',
  laptop: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><rect x="4" y="4.5" width="16" height="11" rx="1.5"/><path d="M2 19.5h20"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2.2"/><path d="m3.8 6.8 8.2 6.2 8.2-6.2"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4 6v6c0 5 3.4 8.6 8 9.9 4.6-1.3 8-4.9 8-9.9V6l-8-3Z"/></svg>',
  gear: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/></svg>',
};
const icon = (k) => ICONS[k] || "";
for (const i of document.querySelectorAll("[data-i]")) i.innerHTML = ICONS[i.dataset.i] || "";

const DEC = { pass: ["pass", "through"], drop: ["drop", "payload dropped"], block: ["block", "blocked"], ban: ["ban", "banned"], seen: ["seen", "from the host's history"], check: ["check", "checked first"] };
const SEVP = { critical: "crit", warn: "warn", info: "info" };
const SPAN_KEYS = ["15m", "1h", "6h", "24h", "7d", "30d", "90d"];
// your devices (the host's device keys): id -> name, for the log and the address drawer
const devName = (id) => S.devices?.find((d) => d.id === id)?.name || "one of your devices";
const S = { devices: null, view: "overview", span: localStore("span") || "24h", gspan: "24h", ov: null, logs: [], logF: { dec: "", sig: "", cat: "", q: "", ip: "", host: "" }, paused: false,
            open: null, alerts: null, bl: null, lists: null, vendors: null, settings: null, ip: null, live: false, newIds: new Set() };
let charts = {};
function localStore(k, v) { try { if (v === undefined) return localStorage.getItem("bulwark-" + k); localStorage.setItem("bulwark-" + k, v); } catch { return null; } }

async function api(path, opts = {}) {
  const r = await fetch("api/" + path, { headers: { "Content-Type": "application/json" }, ...opts });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
const post = (path, body = {}) => api(path, { method: "POST", body: JSON.stringify(body) });
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(t._t); t._t = setTimeout(() => t.classList.remove("show"), 2600); }
const seg = (act, cur, keys = SPAN_KEYS) => `<div class="seg">${keys.map((k) => `<button data-act="${act}" data-v="${k}" class="${k === cur ? "on" : ""}">${k}</button>`).join("")}</div>`;
const decPill = (d) => `<span class="pill ${DEC[d]?.[0] || ""}">${h(DEC[d]?.[1] || d)}</span>`;
// the taxonomy (from api/lists): what a signature is, and its category
const catOf = (id) => S.catMap?.get(id) || null;
const sigOf = (id) => S.sigMap?.get(id) || null;
const catPill = (cat, full = false) => { const c = catOf(cat); return c ? `<span class="cat" style="--k:${h(c.color)}" title="${h(c.name)}">${h(full ? c.name : c.short)}</span>` : ""; };
const sevPill = (sev) => (sev ? `<span class="sev sev-${h(sev)}">${h(sev)}</span>` : "");
const cveLink = (cve) => (cve ? `<a class="cve" href="https://nvd.nist.gov/vuln/detail/${h(cve)}" target="_blank" rel="noopener noreferrer">${h(cve)}</a>` : "");
const catsOfProfile = (p) => { const m = new Map(); for (const [sig, n] of Object.entries(p?.sigs || {})) { const c = sigOf(sig)?.cat; if (c && sigOf(sig)?.sev !== "info") m.set(c, (m.get(c) || 0) + n); } return [...m].sort((a, b) => b[1] - a[1]); };
const ipBtn = (ip, cc) => `<a href="#" data-act="ip" data-ip="${h(ip)}" class="mono">${flag(cc)} ${h(ip)}</a>`;
const bars = (rows, label, n, cls = () => "") => { const max = Math.max(1, ...rows.map(n)); return `<div class="bars">${rows.map((r) => `<div class="bar"><span class="lbl">${label(r)}</span><span class="n">${fmtN(n(r))}</span><span class="track"><i class="${cls(r)}" style="width:${(100 * n(r)) / max}%"></i></span></div>`).join("")}</div>`; };

// categories as a grid of bars, each in its colour; click one for its requests
const catBars = (rows) => { const max = Math.max(1, ...rows.map((r) => r.n)); return `<div class="catbars">${rows.map((r) => `<a href="#" class="catbar" data-act="logf" data-k="cat" data-v="${h(r.id)}" style="--k:${h(r.color || "#888")}" title="${h(catOf(r.id)?.about || "")}">
  <span class="lbl">${h(r.name)}</span><span class="n">${fmtN(r.n)}</span><span class="track"><i style="width:${(100 * r.n) / max}%"></i></span></a>`).join("")}</div>`; };

// ------------------------------------------------------------------ overview
async function loadOverview() {
  const [ov, series, recent] = await Promise.all([api(`overview?span=${S.span}`), api(`series?span=${S.span}&points=${Math.max(60, Math.min(240, Math.floor(app.clientWidth / 6)))}`),
    api("logs?" + new URLSearchParams({ dec: "bad", limit: 12 })).catch(() => ({ logs: [] }))]);
  S.ov = ov; S.series = series; S.recent = recent.logs || [];
  chrome();
}
// How things stand, in one word: a critical alert is an attack, a warning or strict mode a wave being watched
function stateOf(o) {
  const top = (o.alerts || []).filter((a) => a.sev !== "info");
  if (top.some((a) => a.sev === "critical")) return { k: "attack", title: "Under attack", line: top[0].title };
  if (top.length || o.strictUntil > Date.now()) return { k: "watch", title: "Watching a wave", line: top[0]?.title || "Strict mode is on: the first payload bans." };
  return { k: "calm", title: "All quiet", line: "Nothing unusual. Every request is still checked, in microseconds." };
}
const SHIELD = '<svg viewBox="0 0 64 64" fill="none" aria-hidden="true"><path d="M32 5 9 13v17c0 14.6 9.7 25.6 23 29 13.3-3.4 23-14.4 23-29V13L32 5Z" class="sh-b"/><path d="M32 12 15 18v12c0 11 7.2 19.4 17 22.3 9.8-2.9 17-11.3 17-22.3V18L32 12Z" class="sh-i"/><path d="m24 32 6 6 11-12" class="sh-t"/></svg>';
// the stopped requests, minute by minute, as a small glowing line for the hero
function heroSpark(series) {
  const pts = (series?.points || []).map((p) => (p.drop || 0) + (p.block || 0) + (p.ban || 0) + (p.check || 0));
  if (pts.length < 2) return "";
  const w = 320, hg = 70, max = Math.max(1, ...pts);
  const xy = pts.map((v, i) => [(i / (pts.length - 1)) * w, hg - (v / max) * (hg - 6) - 3]);
  const d = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  return `<svg class="hero-spark" viewBox="0 0 ${w} ${hg}" preserveAspectRatio="none" aria-hidden="true"><path class="a" d="${d} L${w} ${hg} L0 ${hg} Z"/><path class="l" d="${d}" vector-effect="non-scaling-stroke"/></svg>`;
}
function alertBanner(alerts) {
  const top = (alerts || []).filter((a) => a.sev !== "info");
  if (!top.length) return "";
  const a = top[0], crit = a.sev === "critical";
  return `<div class="banner ${crit ? "" : "warn"}"><span class="pill ${SEVP[a.sev]}">${crit ? "CRITICAL" : "WARNING"}</span>
    <div class="grow"><b>${h(a.title)}</b> <span class="muted">${h(a.detail)}</span>${a.forecast ? ` <span class="forecast">· ~${a.forecast.nextHour} more expected next hour (${a.forecast.trend})</span>` : ""}</div>
    ${top.length > 1 ? `<span class="faint small">+${top.length - 1} more</span>` : ""}<a class="btn sm" href="#/waves">Open</a></div>`;
}
function renderOverview() {
  const o = S.ov;
  if (!o) { app.innerHTML = '<p class="muted"><span class="spin"></span> Loading…</p>'; return; }
  const T = o.totals || {}, bad = (T.drop || 0) + (T.block || 0) + (T.ban || 0) + (T.check || 0);
  const strict = o.strictUntil > Date.now(), st = stateOf(o);
  const hosts = o.sensors.length ? o.sensors.map((s) => h(s.host || "a host")).join(", ") : "";
  const cats = o.tops.cats || [], CATS = 8;
  app.innerHTML = `
    <div class="head"><div><h1>Overview</h1></div><div class="spacer"></div>${seg("span", S.span)}</div>
    ${!o.sensors.length ? `<div class="banner warn"><span class="pill warn">NO SENSOR</span><div class="grow">No host is connected yet. Install Bulwark in Aegis × Burrow (Burrow → Addons) and its guard connects here by itself.</div></div>` : ""}
    <section class="hero st-${st.k}">
      <div class="hero-shield">${SHIELD}<i class="ring"></i></div>
      <div class="hero-txt">
        <span class="kicker">${hosts ? `Guarding ${hosts}` : "Bulwark"}${strict ? ' · <b class="strict">strict mode</b>' : ""}</span>
        <h2>${h(st.title)}</h2>
        <p>${h(st.line)}</p>
        <div class="hero-nums"><span><b>${fmtN(T.req || 0)}</b> checked</span><span class="hot"><b>${fmtN(bad)}</b> stopped</span><span><b>${fmtN(o.bans)}</b> banned now</span></div>
        <div class="hero-acts">${st.k !== "calm" ? '<a class="btn primary sm" href="#/waves">See the wave</a>' : ""}<a class="btn sm" href="#/log">Live log</a><a class="btn sm ghost" href="#/inspect">Inspect an address</a></div>
      </div>
      <div class="hero-right"><span class="faint small">stopped, ${h(S.span)}</span>${heroSpark(S.series)}</div>
    </section>
    <div class="grid g4 stats">
      <div class="card stat"><i class="si">${icon("list")}</i><b>${fmtN(T.req || 0)}</b><span>requests</span><div class="sub">${fmtB(T.bytes || 0)} · ${fmtN(o.tops.seen)} addresses</div></div>
      <div class="card stat ${bad ? "hot" : ""}"><i class="si">${icon("ban")}</i><b>${fmtN(bad)}</b><span>stopped</span><div class="sub">${fmtN(T.drop || 0)} payloads · ${fmtN(T.block || 0)} blocked · ${fmtN(T.ban || 0)} bans${T.check ? ` · ${fmtN(T.check)} checked first` : ""}</div></div>
      <div class="card stat"><i class="si">${icon("shield")}</i><b>${fmtN(o.bans)}</b><span>banned now</span><div class="sub">${fmtN(T.newIp || 0)} new addresses · ${fmtN((T.payload || 0) + (T.probe || 0))} attacks from strangers</div></div>
      <div class="card stat ${strict ? "warm" : ""}"><i class="si">${icon("search")}</i><b>${o.latency ? fmtN(o.latency.p95) + '<span class="unit"> ms</span>' : "–"}</b><span>to size up a new address <span class="faint">(p95)</span></span>
        <div class="sub">${o.latency ? `median ${o.latency.p50} ms · ` : ""}${fmtN(o.stats.checked)} looked up${strict ? " · STRICT" : ""}</div></div>
    </div>
    <section class="card"><h3>Traffic <span class="faint">by what happened</span></h3><div id="cTraffic"></div>
      <div class="legend"><span><i style="background:var(--pass)"></i>through</span><span><i style="background:var(--drop)"></i>payload dropped</span><span><i style="background:var(--block)"></i>blocked</span><span><i style="background:var(--ban)"></i>banned</span><span><i style="background:var(--known)"></i>checked first</span><span><i style="background:var(--new)"></i>new addresses (right axis)</span></div></section>
    <div class="grid g2">
      <section class="card"><h3>What they're after <span class="faint">by category</span>${cats.length > CATS ? `<button class="lnk" data-act="cats-all">${S.catsAll ? "Fewer" : `All ${cats.length}`}</button>` : ""}</h3>${cats.length ? catBars(S.catsAll ? cats : cats.slice(0, CATS)) : '<p class="empty">No attacks in this window.</p>'}</section>
      <section class="card"><h3>Just stopped <span class="faint">the latest, live</span><a class="lnk" href="#/log">Live log</a></h3>${justStopped()}</section>
    </div>
    <section class="card"><h3>Attack patterns <span class="faint">over time</span><button class="lnk" data-act="heat-all" id="heatAll" hidden></button></h3><div id="cHeat"></div></section>
    <div class="grid g3">
      <section class="card"><h3>Patterns <span class="faint">(attack requests)</span></h3>${o.tops.sigs.length ? bars(o.tops.sigs.slice(0, 10), (r) => `${catPill(r.cat)} ${h(r.name)}${r.cve ? ` <span class="faint mono small">${h(r.cve)}</span>` : ""}`, (r) => r.n, (r) => "s" + r.score) : '<p class="empty">No attacks in this window.</p>'}</section>
      <section class="card"><h3>Networks <span class="faint">(strangers' requests)</span></h3>${o.tops.orgs.length ? bars(o.tops.orgs.slice(0, 10), (r) => `${h(r.org)} <span class="faint mono">AS${r.asn}</span>${r.dc ? ' <span class="pill dc">hosting</span>' : ""}`, (r) => r.n, (r) => (r.dc ? "dc" : "")) : '<p class="empty">–</p>'}</section>
      <section class="card"><h3>Countries <span class="faint">(strangers' addresses)</span></h3>${o.tops.countries.length ? bars(o.tops.countries.slice(0, 10), (r) => `${flag(r.cc)} ${h(r.cc)}`, (r) => r.n) : '<p class="empty">–</p>'}</section>
    </div>
    <div class="grid g21">
      <section class="card"><h3>Busiest strangers</h3>${o.tops.ips.length ? `<div class="scroll"><table><thead><tr><th>Address</th><th>Network</th><th>Requests</th><th>Patterns</th><th></th></tr></thead><tbody>
        ${o.tops.ips.map((p) => `<tr class="click" data-act="ip" data-ip="${h(p.ip)}"><td>${ipBtn(p.ip, p.cc)}</td><td class="why">${h(p.org || "–")}${p.dc ? ' <span class="pill dc">hosting</span>' : ""}</td><td class="mono">${fmtN(p.n)}</td><td class="mono">${p.sigs || ""}</td><td>${p.banned ? '<span class="pill ban">banned</span>' : ""}</td></tr>`).join("")}</tbody></table></div>` : '<p class="empty">Nobody yet.</p>'}</section>
      <section class="card"><h3>What Bulwark did</h3>${o.actions.length ? `<div class="scroll" style="max-height:420px"><table><tbody>${o.actions.slice(0, 30).map((a) => `<tr class="click" data-act="ip" data-ip="${h(a.ip)}"><td class="faint mono">${ago(a.t)}</td><td><span class="pill ${a.act.startsWith("banned") ? "ban" : a.act === "lifted" || a.act === "unbanned" || a.act === "trusted" ? "ok" : ""}">${h(a.act)}</span></td><td>${ipBtn(a.ip, a.cc)}</td><td class="why" title="${h(a.why)}">${h(a.why)}</td></tr>`).join("")}</tbody></table></div>` : '<p class="empty">Quiet.</p>'}</section>
    </div>`;
  charts.traffic = new TimeChart($("#cTraffic"), { height: 280,
    series: [{ key: "pass", label: "through", color: "#4a4440" }, { key: "drop", label: "payload dropped", color: "#f2b53c" }, { key: "block", label: "blocked", color: "#ff5a52" }, { key: "ban", label: "banned", color: "#e040fb" }, { key: "check", label: "checked first", color: "#8b7bff" }],
    line: { key: "newIp", label: "new addresses", color: "#46c2ff" } });
  charts.traffic.set(S.series);
  drawHeat($("#cHeat"), S.series);
}
// the latest stopped requests, newest first: when, what Bulwark did, who, what they tried
function justStopped() {
  const L = (S.recent || []).slice(0, 9);
  if (!L.length) return '<p class="empty">Nothing stopped lately.</p>';
  return `<div class="feed">${L.map((e) => { const sig = sigOf(e.sig);
    return `<a href="#" class="feed-row" data-act="ip" data-ip="${h(e.ip)}"><span class="feed-dec">${decPill(e.dec)}</span>
      <span class="feed-main"><b>${sig ? h(sig.name) : e.why ? h(e.why) : "–"}</b><span class="mono">${h((e.path || "").slice(0, 80))}</span></span>
      <span class="feed-who"><span class="feed-ip">${flag(e.cc)} <span class="mono">${h(e.ip)}</span></span><em>${ago(e.t)}</em></span></a>`; }).join("")}</div>`;
}
function drawHeat(el, series) {
  const seen = new Map();
  for (const p of series.points) for (const [id, n] of Object.entries(p.sig || {})) seen.set(id, (seen.get(id) || 0) + n);
  const sigs = (S.sigs || []).filter((s) => seen.has(s.id)).sort((a, b) => b.score - a.score || seen.get(b.id) - seen.get(a.id));
  if (!sigs.length) { el.innerHTML = '<p class="empty">No attack patterns in this window. When they come, each kind gets a row here.</p>'; return; }
  const TOP = 12, shown = S.heatAll ? sigs : sigs.slice(0, TOP), more = $("#heatAll");
  if (more) { more.hidden = sigs.length <= TOP; more.textContent = S.heatAll ? "Top 12" : `All ${sigs.length}`; }
  charts.heat = new Heatmap(el, { height: Math.min(S.heatAll ? 900 : 420, 30 + shown.length * 24) });
  charts.heat.set(series, shown);
}

// ------------------------------------------------------------------ live log
async function loadLog(more) {
  const f = Object.fromEntries(Object.entries(S.logF).filter(([, v]) => v));
  if (more && S.logs.length) f.before = S.logs[S.logs.length - 1].id;
  const r = await api("logs?" + new URLSearchParams({ ...f, limit: 300 }));
  S.logs = more ? [...S.logs, ...r.logs] : r.logs;
  S.logEnd = r.logs.length < 300;                // nothing older to fetch
  return r.logs;
}
const logMatches = (e) => { const f = S.logF; if (f.dec && (f.dec === "bad" ? e.dec === "pass" : e.dec !== f.dec)) return false; if (f.sig && (f.sig === "any" ? !e.sig : e.sig !== f.sig)) return false; if (f.cat && (e.cat || sigOf(e.sig)?.cat) !== f.cat) return false; if (f.ip && e.ip !== f.ip) return false; if (f.host && e.host !== f.host) return false; if (f.q && !`${e.ip} ${e.host} ${e.path} ${e.ua} ${e.why || ""} ${e.org || ""}`.toLowerCase().includes(f.q.toLowerCase())) return false; return true; };
function logRow(e) {
  return `<tr class="click d-${h(e.dec)} ${S.newIds.has(e.id) ? "new" : ""}" data-act="logrow" data-id="${e.id}">
    <td class="faint mono">${clock(e.t)}</td><td>${decPill(e.dec)}</td><td>${ipBtn(e.ip, e.cc)}${e.dc ? ' <span class="pill dc">hosting</span>' : ""}${e.dev ? ` <span class="pill ok dev" title="${h(devName(e.dev))}: recognized by its device key">${h(devName(e.dev))}</span>` : e.auth ? ' <span class="pill ok">you</span>' : ""}</td>
    <td class="mono">${h(e.m)}</td><td class="mono path" title="${h(e.path)}"><span class="faint">${h((e.host || "").split(".")[0])}</span>${h(e.path)}</td>
    <td class="mono st${String(e.st || 0)[0]}">${e.st || "–"}</td><td class="mono faint">${e.ms != null ? Math.round(e.ms) + " ms" : ""}</td>
    <td class="nowrap" title="${h(e.sig ? `${sigOf(e.sig)?.name || e.sig}${e.cve ? ` · ${e.cve}` : ""}` : "")}">${e.sig ? (catPill(e.cat || sigOf(e.sig)?.cat) || `<span class="sigid ${e.sc === 3 ? "pay" : ""}">${h(e.sig)}</span>`) : ""}</td><td class="why" title="${h(e.org || "")}">${h(e.org || "")}</td></tr>
    ${S.open === e.id ? `<tr class="logdetail"><td colspan="9">${logDetail(e)}</td></tr>` : ""}`;
}
function logDetail(e) {
  const kv = [["Time", new Date(e.t).toISOString()], ["Address", `${e.ip} ${e.cc ? "· " + e.cc : ""}`], ["Network", e.asn ? `AS${e.asn} ${e.org || ""}${e.dc ? " (hosting)" : ""}` : "–"],
    ["Host", `${e.host || "–"}${e.port ? ` (tunnel ${e.port})` : e.main ? " (dashboard)" : ""}`], ["Request", `${e.m} ${e.path}`], ["Status", `${e.st || "–"} · ${fmtB(e.b || 0)}${e.ms != null ? ` · ${Math.round(e.ms)} ms` : ""}${e.ws ? " · WebSocket" : ""}`],
    ["Decision", `${DEC[e.dec]?.[1] || e.dec}${e.why ? ` · ${e.why}` : ""}`],
    ["In plain words", e.expl || (e.dec === "pass" ? "Passed: nothing against it." : "–")],
    ...(e.crowd ? [["Judged as", `one client of about ${e.crowd} behind a shared address (not the address)${e.ck ? ` · client ${e.ck}` : ""}`]] : []), ["Pattern", e.sig ? { html: `${catPill(e.cat || sigOf(e.sig)?.cat, true)} ${sevPill(e.sev || sigOf(e.sig)?.sev)} <b>${h(sigOf(e.sig)?.name || e.sig)}</b> <span class="faint mono">${h(e.sig)}</span> · ${e.sc === 3 ? "a payload" : sigOf(e.sig)?.sev === "info" ? "a label" : "a probe"}${e.pts ? ` · ${e.pts} points` : ""}${e.cve ? ` · ${cveLink(e.cve)}` : ""}` } : "–"],
    ...(e.hits?.length ? [["All hits", { html: e.hits.map((x) => `${catPill(sigOf(x)?.cat)} <span class="mono small">${h(x)}</span>`).join(" &nbsp;") }]] : []), ...(e.det ? [["Why", e.det]] : []), ["Lists", (e.lists || []).join(", ") || "–"],
    ["User agent", e.ua || "–"], ["Referer", e.ref || "–"], ["Language", e.lang || "–"], ["Came via", `${e.via || "–"}${e.ray ? ` · ray ${e.ray}` : ""}${e.proto ? ` · HTTP/${e.proto}` : ""}`],
    ["Signed in", e.auth === undefined ? "not checked" : e.auth ? "yes" : "no"], ["Device", e.dev ? `${devName(e.dev)} (its device key)` : "not one of yours, or never signed in"], ["Log id", `#${e.id}${e.src ? ` · from ${e.src === "aegis-burrow" ? "Aegis's" : "the host's"} history` : ""}`]];
  return `<dl class="kv">${kv.map(([k, v]) => `<dt>${k}</dt><dd class="${k === "Request" || k === "User agent" ? "mono" : ""}">${v?.html ?? h(v)}</dd>`).join("")}</dl>
    <div class="row" style="margin-top:10px"><button class="btn sm" data-act="ip" data-ip="${h(e.ip)}">This address</button><a class="btn sm ghost" href="#/inspect/${encodeURIComponent(e.ip)}" data-act="goinspect">Inspect</a><button class="btn sm ghost" data-act="logf" data-k="ip" data-v="${h(e.ip)}">Only this address</button>${e.host ? `<button class="btn sm ghost" data-act="logf" data-k="host" data-v="${h(e.host)}">Only ${h(e.host)}</button>` : ""}</div>`;
}
function renderLog() {
  const f = S.logF;
  const keep = document.activeElement?.id === "lq" ? $("#lq").selectionStart : null;
  // where the reader is: kept across the repaint (new lines on top don't push it around)
  const sc = $("#logScroll"), top = sc ? sc.scrollTop : 0, tall = sc ? sc.scrollHeight : 0, winY = window.scrollY;
  app.innerHTML = `
    <div class="head"><div><h1>Live log</h1><p>Every request, in full: who, where from, what for, what Bulwark did and why. Click a row for everything; newest on top.</p></div></div>
    <div class="logbar">
      <input class="input" id="lq" placeholder="search address, path, user agent, network…" value="${h(f.q)}" style="flex:1;min-width:200px">
      <select class="input" data-act="logsel" data-k="dec"><option value="">everything</option>${[["bad", "stopped (any)"], ["drop", "payload dropped"], ["block", "blocked"], ["ban", "banned"], ["pass", "let through"]].map(([v, l]) => `<option value="${v}" ${f.dec === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      <select class="input" data-act="logsel" data-k="cat"><option value="">any category</option>${(S.cats || []).map((c) => `<option value="${c.id}" ${f.cat === c.id ? "selected" : ""}>${h(c.name)}</option>`).join("")}</select>
      <select class="input" data-act="logsel" data-k="sig"><option value="">any pattern</option><option value="any" ${f.sig === "any" ? "selected" : ""}>attacks only</option>${(S.sigs || []).map((s) => `<option value="${s.id}" ${f.sig === s.id ? "selected" : ""}>${h(s.name)}</option>`).join("")}</select>
      ${f.cat ? `<span class="pill">${h(catOf(f.cat)?.name || f.cat)} <a href="#" data-act="logf" data-k="cat" data-v="">✕</a></span>` : ""}${f.ip ? `<span class="pill">ip ${h(f.ip)} <a href="#" data-act="logf" data-k="ip" data-v="">✕</a></span>` : ""}${f.host ? `<span class="pill">host ${h(f.host)} <a href="#" data-act="logf" data-k="host" data-v="">✕</a></span>` : ""}
      <button class="btn sm" data-act="pause">${S.paused ? "▶ Resume" : "❚❚ Pause"}</button>
    </div>
    <section class="card" style="padding:6px 8px">${S.logs.length ? `<div class="scroll" id="logScroll" style="max-height:calc(100vh - 230px)"><table class="logtable"><thead><tr><th>Time</th><th></th><th>Address</th><th>Method</th><th>Path</th><th>Status</th><th>Took</th><th>Pattern</th><th>Network</th></tr></thead>
      <tbody id="logBody">${S.logs.map(logRow).join("")}</tbody></table>
      <div class="row" id="logMore" style="justify-content:center;padding:10px">${logMoreBtn()}</div></div>` : '<p class="empty">Nothing matches yet.</p>'}</section>`;
  if (keep !== null) { const i = $("#lq"); i.focus(); i.setSelectionRange(keep, keep); }
  const sc2 = $("#logScroll");
  if (sc2 && top > 0) sc2.scrollTop = top + (sc2.scrollHeight - tall);       // lines that arrived on top push the view down by as much
  if (winY) window.scrollTo(0, winY);
  S.newIds.clear();
}
const logMoreBtn = () => S.logEnd ? `<span class="faint small">That's everything${S.logF.q || S.logF.ip || S.logF.dec || S.logF.sig || S.logF.cat || S.logF.host ? " that matches" : " kept"} (${fmtN(S.logs.length)} lines).</span>`
  : `<button class="btn sm" data-act="logmore">Load older</button> <span class="faint small">${fmtN(S.logs.length)} shown</span>`;
// older lines go under the ones on screen: nothing is repainted, the view stays where it is
async function logMore(btn) {
  btn.disabled = true; btn.innerHTML = '<span class="spin"></span> Loading…';
  const before = S.logs.length;
  const got = await loadLog(true);
  const body = $("#logBody");
  if (!body) return renderLog();
  body.insertAdjacentHTML("beforeend", S.logs.slice(before).map(logRow).join(""));
  $("#logMore").innerHTML = logMoreBtn();
  if (!got.length) toast("Nothing older");
}

// ------------------------------------------------------------------ waves
async function loadWaves() { S.alerts = await api("alerts"); }
function alertCard(a) {
  const fc = a.forecast;
  return `<div class="alert ${h(a.sev)} ${a.open ? "" : "closed"}">
    <div class="top"><span class="pill ${SEVP[a.sev]}">${h(a.sev)}</span><span class="pill">${h(a.kind)}</span><span class="title">${h(a.title)}</span><span class="spacer"></span>
      <span class="faint small">${a.open ? `since ${ago(a.first)} · last ${ago(a.last)}` : `closed ${ago(a.closed || a.last)}`}</span>${a.open ? `<button class="btn sm ghost" data-act="dismiss" data-id="${h(a.id)}">Dismiss</button>` : ""}</div>
    <div class="muted">${h(a.detail)}</div>
    ${fc ? `<div class="forecast">Forecast: <b class="${fc.trend === "rising" ? "up" : fc.trend === "falling" ? "down" : ""}">~${fc.nextHour} more addresses in the next hour</b> · ${fc.perHour}/h · ${fc.trend}</div>` : ""}
    ${a.members?.length ? `<div class="members">${a.members.slice(0, 60).map((ip) => `<button data-act="ip" data-ip="${h(ip)}">${h(ip)}</button>`).join("")}${a.members.length > 60 ? `<span class="faint small">+${a.members.length - 60}</span>` : ""}</div>` : ""}
  </div>`;
}
function renderWaves() {
  const A = S.alerts;
  if (!A) { app.innerHTML = '<p class="muted"><span class="spin"></span> Loading…</p>'; return; }
  const open = A.alerts.filter((a) => a.open), closed = A.alerts.filter((a) => !a.open);
  const b = A.baseline || {};
  app.innerHTML = `
    <div class="head"><div><h1>Waves</h1><p>Many addresses moving together: surges against what's normal here, campaigns running the same attack, clusters from one network, and names suddenly found by scanners. Each open wave forecasts what's coming.</p></div></div>
    <div class="grid g4" style="margin-bottom:14px">
      <div class="card stat ${open.some((a) => a.sev === "critical") ? "hot" : open.length ? "warm" : ""}"><b>${open.length}</b><span>open waves</span><div class="sub">${A.alerts.length} on record</div></div>
      <div class="card stat ${A.strictUntil > Date.now() ? "hot" : ""}"><b>${A.strictUntil > Date.now() ? "ON" : "off"}</b><span>strict mode</span><div class="sub">${A.strictUntil > Date.now() ? `a first payload bans · until ${new Date(A.strictUntil).toLocaleTimeString()}` : "turns on during a critical wave"}</div></div>
      <div class="card stat"><b>${b.newIp ? b.newIp.mean.toFixed(1) : "–"}</b><span>new addresses a minute, usually</span><div class="sub">${b.newIp ? `± ${Math.sqrt(b.newIp.var).toFixed(1)} · learned from ${b.newIp.n} min` : "learning"}</div></div>
      <div class="card stat"><b>${b.attacks ? b.attacks.mean.toFixed(1) : "–"}</b><span>attacks a minute, usually</span><div class="sub">${b.attacks ? `± ${Math.sqrt(b.attacks.var).toFixed(1)} · learned from ${b.attacks.n} min` : "learning"}</div></div>
    </div>
    <div class="stack">${open.length ? open.map(alertCard).join("") : '<div class="card empty">No wave right now. Bulwark is watching: surges (z ≥ 4 against the baseline), 3+ addresses running one attack, 3–4+ probing from one network, names found by strangers.</div>'}</div>
    ${closed.length ? `<h3 style="margin:24px 0 10px;font-size:13px" class="muted">Earlier</h3><div class="stack">${closed.slice(0, 40).map(alertCard).join("")}</div>` : ""}`;
}

// ------------------------------------------------------------------ patterns graph
// Who tried what: the totals, a flow from networks to patterns, every pattern
// ranked, and the campaigns. Click anything for the addresses behind it.
const kindOf = (x) => (x.score === 3 ? "payload" : "probe");
async function renderPatterns() {
  app.innerHTML = `
    <div class="head"><div><h1>Patterns</h1><p>Every stranger that attacked: where they came from, what they tried, what Bulwark did, and the campaigns they joined. Click anything for the addresses behind it.</p></div>
      <div class="spacer"></div>${seg("gspan", S.gspan, ["1h", "6h", "24h", "7d", "30d"])}</div>
    <div id="patBody"><p class="muted"><span class="spin"></span> Loading…</p></div>`;
  const d = S.pat = await api(`patterns?span=${S.gspan}`);
  const T = d.totals, pct = (a, b) => (b ? Math.round((100 * a) / b) : 0);
  const maxReq = Math.max(1, ...d.sigs.map((x) => x.requests)), maxIps = Math.max(1, ...d.sigs.map((x) => x.ips));
  const sigRow = (x) => `<tr class="click" data-act="patpick" data-id="${h(x.id)}">
      <td title="${h(x.sig)}"><span class="pk ${kindOf(x)}" aria-hidden="true"></span><b>${h(x.name)}</b>${x.cve ? ` <span class="faint mono small">${h(x.cve)}</span>` : ""}</td>
      <td>${catPill(x.cat)}</td>
      <td class="pk-kind">${kindOf(x) === "payload" ? "payload" : "probe"}</td>
      <td class="num"><span class="pbar"><i class="${kindOf(x)}" style="width:${(100 * x.ips) / maxIps}%"></i></span>${fmtN(x.ips)}</td>
      <td class="num mono">${fmtN(x.requests)}</td>
      <td class="num">${x.banned ? `<span class="ban-share" title="${x.banned} of ${x.ips} banned">${pct(x.banned, x.ips)}%</span>` : '<span class="faint">–</span>'}</td>
      <td class="faint small">${ago(x.last)}</td></tr>`;
  const waveCard = (w) => `<button class="card wave-card" data-act="patpick" data-id="${h(w.id)}">
      <div class="row"><span class="pill ${SEVP[w.sev] || ""}">${h(w.sev)}</span>${w.open ? '<span class="pill">ongoing</span>' : ""}<span class="spacer"></span><span class="faint small">${ago(w.last)}</span></div>
      <b>${h(w.title)}</b>
      <span class="muted small">${fmtN(w.members)} addresses · ${fmtN(w.banned)} banned${w.sigs.length ? ` · ${w.sigs.map(h).join(", ")}` : ""}</span></button>`;
  $("#patBody").innerHTML = !T.ips ? '<div class="card empty-big"><b>Nothing hostile in this window.</b><span class="muted">Pick a longer one above.</span></div>' : `
    <div class="grid g5 pat-stats">
      <div class="card stat"><b>${fmtN(T.ips)}</b><span>hostile addresses</span><div class="sub">${fmtN(T.attacked ?? T.ips)} attacked${T.known ? ` · ${fmtN(T.known)} known bad, nothing tried` : ""}</div></div>
      <div class="card stat ${T.banned ? "hot" : ""}"><b>${fmtN(T.banned)}</b><span>banned</span><div class="sub">${pct(T.banned, T.ips)}% of them</div></div>
      <div class="card stat"><b>${fmtN(T.sigs)}</b><span>patterns</span><div class="sub">${fmtN(T.requests)} attack requests · ${fmtN(d.sigs.filter((x) => x.score === 3).length)} payloads · ${fmtN(d.sigs.filter((x) => x.score !== 3).length)} probes</div></div>
      <div class="card stat"><b>${fmtN(T.nets)}</b><span>networks</span><div class="sub">${fmtN(d.flow.nets.filter((n) => n.dc).length)} of the top ones are hosting</div></div>
      <div class="card stat ${T.campaigns ? "warm" : ""}"><b>${fmtN(T.campaigns)}</b><span>campaigns</span><div class="sub">many addresses, one playbook</div></div>
    </div>
    ${d.cats?.length ? `<section class="card" style="margin-bottom:14px"><h3>By category <span class="faint">click one for its addresses</span></h3>
      <div class="catgrid">${d.cats.map((c) => `<button class="catcard" data-act="patpick" data-id="cat:${h(c.id)}" style="--k:${h(c.color || "#888")}">
        <span class="cc-top"><b>${h(c.name)}</b><span class="faint small">${h(catOf(c.id)?.mitre?.[0] || "")}</span></span>
        <span class="cc-n"><b>${fmtN(c.ips)}</b> addresses · ${fmtN(c.requests)} requests${c.banned ? ` · <span class="ban-share">${fmtN(c.banned)} banned</span>` : ""}</span>
        <span class="cc-sigs faint small">${c.sigs.map(h).join(" · ")}</span></button>`).join("")}</div></section>` : ""}
    <section class="card flow-card">
      <div class="row flow-head"><div><h3>The attack workflow</h3><p class="muted small">Where attackers come from, what they tried, and what Bulwark did about it. A line's width is how many addresses took that path; the busiest are named, the rest folded into "other".</p></div>
        <span class="spacer"></span><div class="flow-legend"><span><i style="background:var(--pass-hi)"></i>network</span><span><i style="background:var(--block)"></i>payload</span><span><i style="background:var(--drop)"></i>probe</span><span><i style="background:var(--known)"></i>known bad</span><span><i style="background:var(--ban)"></i>banned</span></div></div>
      <div id="flow"></div></section>
    <div class="grid pat-two">
      <section class="card"><h3>Every pattern <span class="faint">${d.sigs.length}</span></h3>
        ${!d.sigs.length ? `<p class="muted small">No attack patterns in this window${T.known ? `: the ${fmtN(T.known)} hostile ${T.known === 1 ? "address was" : "addresses were"} stopped for who ${T.known === 1 ? "it is" : "they are"} (a blocklist, the lookups or you) before trying anything` : ""}.</p>` : ""}
        <div class="scroll pat-table"><table><thead><tr><th>Pattern</th><th>Category</th><th>Kind</th><th class="num">Addresses</th><th class="num">Requests</th><th class="num">Banned</th><th>Last</th></tr></thead>
          <tbody>${d.sigs.map(sigRow).join("")}</tbody></table></div></section>
      <section class="card"><h3>Campaigns <span class="faint">${d.waves.length}</span></h3>
        ${d.waves.length ? `<div class="wave-list">${d.waves.map(waveCard).join("")}</div>` : '<p class="muted small">None in this window. A campaign is many addresses running the same playbook at once (Waves has the details).</p>'}</section>
    </div>`;
  if (T.ips) {
    charts.flow = new Workflow($("#flow"), {
      span: S.gspan,
      who: async (id) => (await api(`patterns/who?span=${S.gspan}&id=${encodeURIComponent(id)}`)).ips,
      onIp: (ip) => openIp(ip),
      onLog: (sig) => { S.logF = { ...S.logF, sig }; location.hash = "#/log"; },
      cat: (id) => catOf(id),
    });
    charts.flow.set(d.flow);
  }
}
// A network, a pattern or a campaign, clicked: the addresses behind it, right here.
async function openPop(id, label) {
  const pop = $("#pop");
  const any = [...(S.pat?.sigs || []), ...(S.pat?.flow.nets || []), ...(S.pat?.flow.sigs || []), ...(S.pat?.waves || [])].find((x) => x.id === id) || {};
  if (id.startsWith("cat:")) Object.assign(any, { name: catOf(id.slice(4))?.name || id.slice(4) });
  const kind = id.startsWith("cat:") ? "attack category" : id.startsWith("wave:") ? "campaign" : id.startsWith("as:") ? (id === "as:other" ? "networks" : any.dc ? "hosting network" : "network") : any.score === 3 ? "payload pattern" : "probe pattern";
  const title = label || any.title || any.org || any.name || id;
  pop.innerHTML = `<div class="pop-card" role="dialog" aria-modal="true" aria-label="${h(title)}"><div class="row"><div><div class="faint small">${h(kind)} · ${S.gspan}</div><h2>${h(title)}</h2></div><span class="spacer"></span><button class="btn sm ghost" data-act="popclose" aria-label="Close">✕</button></div><p class="muted"><span class="spin"></span> Finding them…</p></div>`;
  pop.hidden = false;
  requestAnimationFrame(() => pop.classList.add("open"));
  let ips = [];
  try { ips = (await api(`patterns/who?span=${S.gspan}&id=${encodeURIComponent(id)}`)).ips; } catch (e) { toast(e.message); }
  const banned = ips.filter((x) => x.banned).length, sigOnly = id.startsWith("sig:") && !id.startsWith("sig:other");
  const logBtn = id.startsWith("cat:") ? `<button class="btn sm ghost" data-act="poplog" data-k="cat" data-v="${h(id.slice(4))}">Show its requests in the live log</button>` : sigOnly ? `<button class="btn sm ghost" data-act="poplog" data-k="sig" data-v="${h(id.slice(4))}">Show its requests in the live log</button>` : "";
  pop.innerHTML = `<div class="pop-card" role="dialog" aria-modal="true" aria-label="${h(title)}">
      <div class="row"><div><div class="faint small">${h(kind)} · ${S.gspan}</div><h2>${h(title)}</h2></div><span class="spacer"></span><button class="btn sm ghost" data-act="popclose" aria-label="Close">✕</button></div>
      <p class="muted small">${fmtN(ips.length)} address${ips.length === 1 ? "" : "es"}${banned ? ` · <b class="st4">${fmtN(banned)} banned</b>` : ""}. Click one for everything about it.</p>
      <div class="scroll pop-list"><table><thead><tr><th>Address</th><th>Network</th><th>${sigOnly ? "Tries" : "Requests"}</th><th></th></tr></thead><tbody>
        ${ips.map((x) => `<tr class="click" data-act="popip" data-ip="${h(x.ip)}"><td class="nowrap">${ipBtn(x.ip, x.cc)}</td><td class="why" title="${h(x.org || "")}">${h(x.org ? netName(x.org) : "–")}${x.dc ? ' <span class="pill dc">hosting</span>' : ""}</td>
          <td class="mono">${fmtN(x.n)}</td><td>${x.banned ? '<span class="pill ban">banned</span>' : ""}</td></tr>`).join("") || '<tr><td colspan="4" class="empty">Nobody in this window.</td></tr>'}
      </tbody></table></div>
      <div class="row end">${logBtn}<button class="btn sm" data-act="popclose">Close</button></div></div>`;
}
function closePop() { const p = $("#pop"); if (!p || p.hidden) return; p.classList.remove("open"); p.hidden = true; }

// ------------------------------------------------------------------ blocklist
async function loadBl() { S.bl = await api("blocklist"); S.blAt = S.bl.now; }
const SRC = { list: "blocklist", payload: "payloads", lookup: "lookup", manual: "by you", campaign: "campaign" };
const banRow = (b, fresh) => `<tr class="click ${fresh ? "new" : ""}" data-act="ip" data-ip="${h(b.ip)}"><td>${ipBtn(b.ip, b.country)}</td><td class="why" title="${h(b.reason)}">${h(b.reason)}</td><td><span class="pill">${h(SRC[b.source] || b.source)}</span></td>
        <td class="why">${h(b.org || "–")}${b.dc ? ' <span class="pill dc">hosting</span>' : ""}</td><td class="faint">${ago(b.at)}</td><td class="faint">${b.until ? new Date(b.until).toLocaleDateString() : "for good"}</td><td class="mono">${fmtN(b.hits || 0)}</td>
        <td>${b.reported ? '<span class="pill ok">reported</span>' : b.waiting ? '<span class="pill" title="goes out once a vendor is set up (Vendors)">waiting</span>' : ["payload", "campaign"].includes(b.source) ? '<span class="faint small" title="reported once a vendor is set up">not yet</span>' : '<span class="faint small" title="banned for being on a list: the vendors know it">known</span>'}</td>
        <td class="nowrap"><a class="btn sm ghost icon" href="#/inspect/${encodeURIComponent(b.ip)}" data-act="goinspect" title="Inspect ${h(b.ip)}" aria-label="Inspect ${h(b.ip)}">${ICONS.search}</a> <button class="btn sm" data-act="unban" data-ip="${h(b.ip)}">Unban</button></td></tr>`;
// every 5 s: only the bans that weren't there, put on top
async function blTick() {
  if (S.view !== "addresses" || !S.bl || document.hidden) return;
  const r = await api(`blocklist?since=${S.blAt || 0}`).catch(() => null);
  if (!r) return;
  S.blAt = r.now;
  const known = new Set(S.bl.bans.map((b) => b.ip)), fresh = r.bans.filter((b) => !known.has(b.ip));
  if (!fresh.length) return;
  S.bl.bans = [...fresh, ...S.bl.bans];
  const body = $("#blBody");
  if (!body) { renderBl(); return; }
  body.insertAdjacentHTML("afterbegin", fresh.map((b) => banRow(b, true)).join(""));
  $("#blCount").textContent = S.bl.bans.length;
  $("#banCount").textContent = fmtN(S.bl.bans.length);
}
setInterval(blTick, 5000);
function renderBl() {
  const B = S.bl;
  if (!B) { app.innerHTML = '<p class="muted"><span class="spin"></span> Loading…</p>'; return; }
  app.innerHTML = `
    <div class="head"><div><h1>Blocklist</h1><p>Every address Bulwark has banned, why, and whether the vendors have it. Bans cover every tunnel and the dashboard.</p></div><div class="spacer"></div>
      <div class="row">${["txt", "cidr", "nginx", "iptables", "csv", "json"].map((f) => `<a class="btn sm ghost" href="api/blocklist.txt?format=${f}" target="_blank" rel="noopener">${f}</a>`).join("")}</div></div>
    <div class="row" style="margin-bottom:12px"><input class="input mono" id="banIp" placeholder="ban an address…" style="width:240px"><input class="input" id="banWhy" placeholder="why (optional)" style="flex:1;min-width:160px"><button class="btn danger" data-act="banit">Ban</button></div>
    <section class="card" style="margin-bottom:14px"><h3>Banned <span class="faint" id="blCount">${B.bans.length}</span> <span class="faint small">· new ones appear here within 5 s</span></h3><div class="scroll tall"><table><thead><tr><th>Address</th><th>Why</th><th>By</th><th>Network</th><th>Since</th><th>Until</th><th>Hits</th><th>Vendors</th><th></th></tr></thead><tbody id="blBody">
      ${B.bans.map((b) => banRow(b)).join("")}</tbody></table>${B.bans.length ? "" : '<p class="empty">Nobody is banned.</p>'}</div></section>
    <div class="grid g2">
      <section class="card"><h3>Always allowed</h3><div class="row" style="margin-bottom:10px"><input class="input mono" id="allowIp" placeholder="an address to always let through" style="flex:1"><button class="btn" data-act="allowit">Allow</button></div>
        ${B.allow.length ? `<table><tbody>${B.allow.map((a) => `<tr><td class="mono">${h(a.ip)}</td><td class="faint">${ago(a.at)}</td><td><button class="btn sm ghost" data-act="disallow" data-ip="${h(a.ip)}">Remove</button></td></tr>`).join("")}</tbody></table>` : '<p class="faint small">Nobody yet.</p>'}</section>
      <section class="card"><h3>Yours <span class="faint">signed in, last 30 days: never banned</span></h3>${B.trusted.length ? `<table><tbody>${B.trusted.slice(0, 30).map((t) => `<tr class="click" data-act="ip" data-ip="${h(t.ip)}"><td class="mono">${h(t.ip)}</td><td class="faint">${ago(t.at)}</td></tr>`).join("")}</tbody></table>` : '<p class="faint small">Addresses you sign in from show up here.</p>'}</section>
    </div>`;
}

// ------------------------------------------------------------------ lists
setInterval(async () => { if (S.view === "lists" && !document.hidden) { try { S.lists = await api("lists"); renderLists(); } catch { /* next time */ } } }, 5000);
async function renderLists() {
  S.lists = S.lists || await api("lists");
  const L = S.lists;
  app.innerHTML = `
    <div class="head"><div><h1>Lists</h1><p>${fmtN(L.total)} addresses from ${L.lists.filter((x) => x.loadedNow).length} public blocklists, refreshed every few hours and looked up locally in microseconds, plus a network database of ${fmtN(L.asn.ranges)} ranges.</p></div><div class="spacer"></div><button class="btn" data-act="refreshlists">Update now</button></div>
    <section class="card" style="margin-bottom:14px"><div class="scroll"><table><thead><tr><th>List</th><th>What</th><th>Counts as</th><th>Addresses</th><th>Updated</th></tr></thead><tbody>
      ${L.lists.map((f) => `<tr><td><b>${h(f.name)}</b><div class="faint small">${h(f.vendor)}</div></td><td class="muted small">${h(f.about)}</td><td><span class="pill ${f.strength === "strong" ? "block" : f.strength === "weak" ? "drop" : ""}">${f.strength === "strong" ? "a ban" : f.strength === "weak" ? "a mark" : "shown"}</span></td>
        <td class="mono">${f.loadedNow ? fmtN(f.count) : "–"}${f.added ? ` <span class="pill ok" title="added since the last full read">+${fmtN(f.added)}</span>` : ""}</td>
        <td class="small ${f.error ? "st5" : "faint"}">${f.error ? h(f.error) : `${f.checked ? `checked ${ago(f.checked)}` : f.at ? ago(f.at) : f.loadedNow ? "from disk" : "downloading…"}${f.addedAt ? ` · new ${ago(f.addedAt)}` : ""}<div class="faint">asked every ${f.poll >= 60e3 ? Math.round(f.poll / 60e3) + " min" : Math.round(f.poll / 1e3) + " s"}</div>`}</td></tr>`).join("")}
      <tr><td><b>iptoasn</b><div class="faint small">networks</div></td><td class="muted small">who holds each address (AS number, name, country), for grouping waves</td><td><span class="pill">info</span></td><td class="mono">${fmtN(L.asn.ranges)}</td><td class="small faint">${L.asn.error ? h(L.asn.error) : L.asn.at ? ago(L.asn.at) : "loading"}</td></tr>
    </tbody></table></div></section>
    <section class="card" style="margin-bottom:14px"><h3>Just added <span class="faint">checked every 5 s · only addresses that weren't on the list yet</span></h3>${L.adds?.length ? `<div class="scroll"><table><tbody>${L.adds.slice(0, 20).map((a) => `<tr><td class="faint mono">${ago(a.t)}</td><td>${h((L.lists.find((f) => f.id === a.id) || {}).name || a.id)}</td><td class="mono">+${fmtN(a.n)}</td><td class="mono faint small">${a.sample.map(h).join(", ")}${a.n > a.sample.length ? "…" : ""}</td></tr>`).join("")}</tbody></table></div>` : '<p class="faint small" style="margin:0">Nothing new since Bulwark started; each source is asked whether it changed as often as it publishes.</p>'}</section>
    <section class="card"><h3>What Bulwark recognises <span class="faint">${fmtN(L.signatures.length)} signatures in ${L.categories.length} categories · ${fmtN(L.signatures.filter((x) => x.cve).length)} tagged with their CVE</span></h3>
      <p class="muted small" style="margin-top:0">Every request is decoded the way the app will see it (URL encoding up to three times, %u, overlong UTF-8, look-alike characters, entities, null bytes, dot segments), matched against these signatures in one pass, and SQL injection and XSS are judged by their shape. Each hit adds its severity's points (critical 5, high 4, medium 3, low 2); 5 makes a payload, dropped on the spot. An address's points add up: 10 bans it.</p>
      <div class="scroll"><table class="tax"><thead><tr><th>Category</th><th>Signatures</th><th>MITRE ATT&amp;CK</th><th>OWASP</th><th>Core Rule Set</th><th>AbuseIPDB</th></tr></thead><tbody>
      ${L.categories.map((c) => { const sg = L.signatures.filter((x) => x.cat === c.id); return `<tr><td>${catPill(c.id, true)}<div class="faint small tax-about">${h(c.about)}</div></td>
        <td class="small">${sg.map((x) => `<span class="sigchip ${x.score === 3 ? "pay" : ""}" title="${h(x.sev)}${x.cve ? " · " + h(x.cve) : ""}">${h(x.name)}${x.cve ? ` <span class="faint">${h(x.cve)}</span>` : ""}</span>`).join("")}</td>
        <td class="mono small">${c.mitre.map((t) => `<a href="https://attack.mitre.org/techniques/${h(t.replace(".", "/"))}/" target="_blank" rel="noopener noreferrer">${h(t)}</a>`).join(" ")}</td>
        <td class="mono small">${h(c.owasp || "–")}</td><td class="small faint">${h(c.crs || "–")}</td><td class="mono small">${[...c.abuse].sort((a, b) => a - b).join(", ")}</td></tr>`; }).join("")}
      </tbody></table></div>
      ${L.engine?.length ? `<p class="faint small" style="margin:10px 0 0">The matcher: ${L.engine.map((g) => `${fmtN(g.regexes)} patterns behind ${fmtN(g.literals)} literals (${g.surface.startsWith("u:") ? "User-Agent" : g.surface.split(":")[1]})`).join(" · ")}, one pass over each request.</p>` : ""}</section>`;
}

// ------------------------------------------------------------------ vendors
async function renderVendors() {
  const [v, s] = await Promise.all([api("vendors"), api("settings")]);
  if (S.view !== "vendors") return;
  const V = Object.fromEntries((v.vendors || []).map((x) => [x.id, x]));
  const ready = (v.vendors || []).filter((x) => x.ready);
  const state = (x) => !x?.ready ? '<span class="pill">not set up</span>' : x.error && (!x.ok || x.failed > x.ok) ? `<span class="pill block" title="${h(x.error)}">failing</span>` : x.ok ? '<span class="pill ok">working</span>' : '<span class="pill ok">set up</span>';
  const meter = (used, of = 900) => `<div class="vmeter"><i style="width:${Math.min(100, (100 * used) / of)}%"></i></div><span class="faint small">${fmtN(used)} of ${of} today</span>`;
  const waitingNote = v.waiting ? `<b>${fmtN(v.waiting)}</b> address${v.waiting === 1 ? "" : "es"} waiting${ready.length ? "" : " for a vendor"}` : "";
  app.innerHTML = `
    <div class="head"><div><h1>Vendors</h1><p>Addresses banned for what they did here are reported to the vendors that take reports, with the requests as evidence (never your host names). Their lists then reach thousands of other firewalls.</p></div></div>
    <section class="card vhero ${ready.length && s.report ? "on" : ""}">
      <div class="vh-main">
        <div class="vh-state">${ready.length ? (s.report ? '<span class="dotlive"></span> Reporting automatically' : "Automatic reports are off") : "No vendor set up yet"}</div>
        <p class="muted small">${ready.length ? `To ${ready.map((x) => h(x.name)).join(" and ")}.` : "Add a free AbuseIPDB key or a blocklist.de account below. Until then, what Bulwark would report waits here (a week, up to 1000 addresses) and goes out the moment one is set up."}</p>
        <div class="vh-stats"><span><b>${fmtN(v.reported)}</b> reported (30 days)</span>${waitingNote ? `<span class="${ready.length ? "" : "st4"}">${waitingNote}</span>` : ""}${v.queue ? `<span><b>${fmtN(v.queue)}</b> in line now</span>` : ""}${v.unreported ? `<span><b>${fmtN(v.unreported)}</b> of this week's attack bans not reported</span>` : ""}</div>
      </div>
      <div class="vh-act">
        <label class="row small muted"><span class="switch"><input type="checkbox" data-act="setting" data-k="report" ${s.report ? "checked" : ""}><i></i></span> report automatically</label>
        ${ready.length && (v.waiting || v.unreported) ? `<button class="btn primary" data-act="vresume">Send ${fmtN(Math.max(v.waiting, v.unreported))} now</button>` : ""}
      </div>
    </section>
    <div class="grid g2 vcards">
      <section class="card vcard"><div class="row"><h3>AbuseIPDB</h3>${state(V.abuseipdb)}<span class="spacer"></span><a class="faint small" href="https://www.abuseipdb.com/account/api" target="_blank" rel="noopener noreferrer">get a free key ${ICONS.ext}</a></div>
        <p class="muted small">The largest shared abuse database. Checked first, then reported if it has no fresh report. Firewalls, mail servers and other blocklists read it.</p>
        <label class="field"><span>API key</span><input class="input mono" id="abKey" placeholder="${s.abuseipdbKey ? h(s.abuseipdbKey) + " (saved)" : "paste your key"}" autocomplete="off" spellcheck="false"></label>
        <div class="row"><button class="btn primary" data-act="savekey">Save</button>${s.abuseipdbKey ? '<button class="btn ghost" data-act="testkey">Test</button><button class="btn ghost" data-act="clearkey">Remove</button>' : ""}<span class="spacer"></span>${V.abuseipdb?.ready ? meter(V.abuseipdb.used) : ""}</div>
        ${V.abuseipdb?.error ? `<p class="small st5 vfail">${h(V.abuseipdb.error)}</p>` : ""}</section>
      <section class="card vcard"><div class="row"><h3>blocklist.de</h3>${state(V.blocklistde)}<span class="spacer"></span><a class="faint small" href="https://www.blocklist.de/en/register.html" target="_blank" rel="noopener noreferrer">register a server ${ICONS.ext}</a></div>
        <p class="muted small">A German project whose lists feed FireHOL, fail2ban setups and many firewalls. Register this server (free), then paste the e-mail you registered and the API key it gives you.</p>
        <div class="grid g2" style="gap:8px"><label class="field"><span>Server e-mail</span><input class="input mono" id="blMail" value="${h(s.blocklistdeEmail || "")}" placeholder="you@example.com" autocomplete="off" spellcheck="false"></label>
          <label class="field"><span>API key</span><input class="input mono" id="blKey" placeholder="${s.blocklistdeKey ? h(s.blocklistdeKey) + " (saved)" : "paste the key"}" autocomplete="off" spellcheck="false"></label></div>
        <div class="row"><button class="btn primary" data-act="saveblde">Save</button>${s.blocklistdeKey ? '<button class="btn ghost" data-act="clearblde">Remove</button>' : ""}<span class="spacer"></span>${V.blocklistde?.ready ? meter(V.blocklistde.used) : ""}</div>
        ${V.blocklistde?.error ? `<p class="small st5 vfail">${h(V.blocklistde.error)}</p>` : ""}</section>
    </div>
    <section class="card"><h3>Who else sees an address</h3><p class="muted small" style="margin-top:0">For every banned address Bulwark shows which vendors know it already: FireHOL, blocklist.de, CINS, Emerging Threats, GreenSnow, IPsum and elsnet (their lists), Spamhaus and DroneBL (DNS), GreyNoise and StopForumSpam (their APIs), and AbuseIPDB. Open any address to see it. Spamhaus, GreyNoise and the others don't take reports from a program like this; they collect from their own sensors.</p></section>
    <section class="card"><h3>Reports <span class="faint">newest first</span></h3>${v.log?.length ? `<div class="scroll tall"><table><tbody>${v.log.map((x) => `<tr class="${x.ip ? "click" : ""}" ${x.ip ? `data-act="ip" data-ip="${h(x.ip)}"` : ""}><td class="faint mono nowrap">${ago(x.at)}</td><td>${x.ip ? ipBtn(x.ip) : ""}</td><td>${h(x.vendor)}</td><td><span class="pill ${x.ok ? (x.skipped ? "" : "ok") : "block"}">${x.ok ? (x.skipped ? "skipped" : x.ip ? "reported" : "sent") : "failed"}</span></td><td class="why">${h(x.why)}</td></tr>`).join("")}</tbody></table></div>`
      : `<p class="empty">${ready.length ? "Nothing reported yet: the next attack ban goes out by itself." : "Nothing goes out until a vendor is set up."}</p>`}</section>`;
}

// ------------------------------------------------------------------ settings
async function renderSettings() {
  const [s, hist] = await Promise.all([api("settings"), api("history").catch(() => null)]);
  const hl = hist?.last;
  const sw = (k, title, sub) => `<div class="switchrow"><div class="grow"><b>${title}</b><span class="muted small">${sub}</span></div><span class="switch"><input type="checkbox" data-act="setting" data-k="${k}" ${s[k] ? "checked" : ""}><i></i></span></div>`;
  app.innerHTML = `
    <div class="head"><div><h1>Settings</h1><p>Bulwark is on by default and stays out of the way: the guard in each host decides in microseconds; nothing here slows a request.</p></div></div>
    <div class="grid g2">
      <section class="card"><h3>Protection</h3>
        ${sw("auto", "Ban automatically", "Strong blocklists, known attackers, two payloads, or a probe from an address with any mark against it.")}
        ${sw("drop", "Drop payloads", "/.env, /.git, ../../etc/passwd, phpunit, ${jndi:…} get a 404 and never reach the app.")}
        ${sw("lookups", "Look up every new address", "Behind the request, never in its way: Spamhaus, DroneBL, StopForumSpam, GreyNoise for probes. Known services (search engines, scrapers) are left alone.")}
        ${sw("strict", "Strict mode during critical waves", "While a critical wave is on, a first payload bans.")}
        ${sw("scanFirst", "Scan before public tunnels", "Someone new gets a \"checking your connection\" page until their address is scanned (about a second; it reloads by itself), and only then the tunnel. With your VPS in front, they never reach this machine before that. Yours (signed in, your devices) pass at once.")}
        <label class="field"><span>Shared networks: a school's, an office's (addresses or networks like 203.0.113.0/24). Bulwark finds most shared addresses by itself (many browsers behind one); these are judged client by client from the first request, and one person's attack never bans the rest.</span><textarea class="input mono" id="sShared" rows="2" placeholder="203.0.113.0/26 198.51.100.7">${h(s.sharedNets || "")}</textarea></label>
        <button class="btn" data-act="saveshared">Save shared networks</button>
        <label class="field" style="margin-top:14px"><span>Names for programs: an API, webhooks, a chatbot's connector (like api.example.com). On a tunnel that doesn't check visitors' addresses, HTTP libraries (Python, Go, Java) are normally turned away as scanners; on these names they're let in. Attacks, floods and bans still count.</span><textarea class="input mono" id="sApi" rows="2" placeholder="api.example.com hooks.example.com">${h(s.apiHosts || "")}</textarea></label>
        <button class="btn" data-act="saveapi">Save names</button></section>
      <section class="card"><h3>Alerts &amp; logs</h3>
        <label class="field"><span>ntfy topic URL (push to your phone: ntfy.sh/your-secret-topic)</span><input class="input mono" id="sNtfy" value="${h(s.ntfy)}" placeholder="https://ntfy.sh/…"></label>
        <label class="field"><span>Webhook (JSON POST for every wave)</span><input class="input mono" id="sHook" value="${h(s.webhook)}" placeholder="https://…"></label>
        <label class="field"><span>Keep the full request log for (days)</span><input class="input mono" id="sKeep" type="number" min="1" max="365" value="${s.keepDays}" style="width:120px"></label>
        <button class="btn primary" data-act="savealerts">Save</button></section>
      <section class="card"><h3>Your host</h3>
        ${sw("hostNotices", "Warnings on your Aegis dashboard", "Waves and bans show up under the bell on Aegis × Burrow's dashboard (a critical wave as a banner too). One notice a minute at most for bans.")}
        <div class="switchrow"><div class="grow"><b>What the host remembers</b><span class="muted small">Every tunnel's clients and recent requests and the sign-in log, from before Bulwark was there: pulled in when Bulwark connects. Attackers in it are banned by the same rules.${hl ? `<br>Last: ${ago(hl.at)} · ${fmtN(hl.rows)} new lines · ${fmtN(hl.ips)} addresses${hl.banned?.length ? ` · banned ${hl.banned.map(h).join(", ")}` : ""}` : "<br>Not pulled yet."}</span></div>
          <button class="btn sm" data-act="pullhistory">Pull now</button></div></section>
    </div>
    ${s.email ? emailCard(s, sw) : ""}`;
}
// Email alerts: only while the selfmail addon is there (the API says email: null otherwise).
// Off: a card asking to turn it on. On: who gets it, which events, selfmail's state.
function emailCard(s, sw) {
  const e = s.email, sm = e.selfmail, L = e.limits || {};
  const from = sm.domains?.[0] ? `Bulwark &lt;bulwark@${h(sm.domains[0])}&gt;` : "Bulwark";
  if (!s.mailOn) return `
    <section class="card mail-cta" id="emailAlerts">
      <span class="mail-ic">${ICONS.mail}</span>
      <div class="grow">
        <h3>Email alerts <span class="pill ok">selfmail${sm.version ? " " + h(sm.version) : ""} is here</span></h3>
        <p>Get an email when a wave hits: requests a minute against normal, the networks behind it, the patterns they try and how many are banned, with a link back here. And when the guard goes down or the app keeps failing.</p>
        <p class="faint small">To <b class="mono">${h(e.to || "selfmail's address")}</b>, from ${from}. At most one about waves every ${L.waveMinutes || 15} minutes; what happens in between is summed up in the next. Off until you turn it on.</p>
      </div>
      <div class="mail-actions"><button class="btn primary" data-act="mailon">Turn on email alerts</button><button class="btn ghost" data-act="mailtest">Send a test email</button></div>
    </section>`;
  const last = e.lastSent, err = e.lastError;
  return `
    <section class="card mail-on" id="emailAlerts">
      <h3><span class="mail-ic sm">${ICONS.mail}</span> Email alerts <span class="pill ok">on</span><span class="faint">through selfmail${sm.version ? " " + h(sm.version) : ""}</span><span class="spacer"></span>
        <span class="switch" title="Email alerts"><input type="checkbox" data-act="mailsw" checked aria-label="Email alerts"><i></i></span></h3>
      <div class="mail-grid">
        <div>
          <div class="field"><span>Send to${e.defaultTo ? ` (empty: <span class="mono">${h(e.defaultTo)}</span>, selfmail's own)` : ""}</span>
            <div class="row"><input class="input mono grow" id="mTo" type="email" value="${h(s.mailTo)}" placeholder="${h(e.defaultTo || "you@example.com")}" aria-label="Send email alerts to" autocomplete="off" spellcheck="false"><button class="btn" data-act="mailto">Save</button></div></div>
          ${sw("mailWaves", "Waves and surges", "Surges against the usual traffic, clusters from one network, a name suddenly found.")}
          ${sw("mailCampaigns", "New campaigns and strict mode", "Several addresses running the same attack; a critical wave turning strict mode on.")}
          ${sw("mailCritical", "Critical", "The guard disconnected for 5 minutes, the app restarting after a crash, or failing again and again.")}
          ${sw("mailDigest", "Daily digest", `Every day at ${L.digestHour ?? 8}:00: the last 24 hours in one email.`)}
        </div>
        <div class="mail-side">
          <dl class="kv tight">
            <dt>selfmail</dt><dd><span class="pill ok">found</span> ${h(sm.name)}${sm.version ? " " + h(sm.version) : ""} · seen ${ago(sm.seen)}</dd>
            <dt>Sends to</dt><dd class="mono">${h(e.to || "–")}</dd>
            <dt>From</dt><dd>${from}</dd>
            <dt>Last sent</dt><dd>${last ? `${ago(last.at)} · ${h(last.subject || last.kind)}` : '<span class="faint">nothing yet</span>'}</dd>
            ${err ? `<dt>Last error</dt><dd class="st5">${ago(err.at)} · ${h(err.error)}</dd>` : ""}
            ${e.pending ? `<dt>Waiting</dt><dd>${e.pending} event${e.pending === 1 ? "" : "s"}${e.nextAt ? `, in the next email ${e.nextAt > Date.now() ? "in " + Math.max(1, Math.round((e.nextAt - Date.now()) / 60000)) + " min" : "soon"}` : ""}</dd>` : ""}
            ${e.pausedUntil ? `<dt>Paused</dt><dd class="st4">until ${clock(e.pausedUntil)} (selfmail asked to slow down, or failed)</dd>` : ""}
            <dt>This hour</dt><dd>${e.sentThisHour || 0} of ${L.perHour || 12}</dd>
          </dl>
          <div class="row" style="margin-top:14px"><button class="btn" data-act="mailtest">Send a test email</button></div>
          <p class="faint small" style="margin:12px 0 0">A wave goes out within seconds, then at most one email every ${L.waveMinutes || 15} minutes: what happens in between is summed up in the next one (a wave turning critical waits only a minute). Critical events: at most every ${L.systemMinutes || 30} minutes.</p>
        </div>
      </div>
    </section>`;
}

// ------------------------------------------------------------------ your devices
// Every browser that signed in to the host, recognized by its device key (sealed
// by the host, never guessed). Rename and forget go to the host itself.
const underHost = location.pathname.startsWith("/__gate/");
async function loadDevices(quiet) {
  const r = await api("devices");
  S.devices = r.devices; S.devAt = r.at; S.devHost = r.host;
  if (underHost) { try { const g = await (await fetch("/__gate/api/devices")).json(); S.devThis = g.devices?.find((d) => d.this)?.id || null; } catch { /* not signed in here */ } }
  const c = $("#devCount"); if (c) c.textContent = S.devices.length ? S.devices.length : "";
  if (!quiet && S.view === "log") renderLog();
}
const devKind = (d) => /iPhone|Android phone|Android tablet|iPad/.test(d.auto || d.name) ? "phone" : "laptop";
function devCard(d) {
  const ips = d.ips || [];
  return `<section class="card dev-card${d.id === S.devThis ? " this" : ""}">
    <div class="dev-top"><span class="dev-ic">${ICONS[devKind(d)]}</span>
      <div class="grow"><b>${h(d.name)}</b>${d.named ? `<span class="faint small"> · ${h(d.auto)}</span>` : ""}
        <div class="faint small">${d.id === S.devThis ? '<span class="pill ok">this device</span> ' : ""}last seen ${ago(d.last)} · signed in first ${new Date(d.first).toLocaleDateString()}</div></div>
      ${underHost ? `<div class="row"><button class="btn sm ghost" data-act="devname" data-id="${h(d.id)}">Rename</button><button class="btn sm ghost" data-act="devforget" data-id="${h(d.id)}">Forget</button></div>` : ""}</div>
    <div class="dev-ips">${ips.slice(0, 6).map((a) => `<div class="dev-ip">${ipBtn(a.ip, a.cc)}<span class="faint small">${h(a.org || "")}${a.dc ? ' <span class="pill dc">hosting</span>' : ""}</span><span class="faint small mono">${ago(a.last)}</span></div>`).join("")}
      ${ips.length > 6 ? `<div class="faint small">and ${ips.length - 6} more</div>` : ""}</div>
    ${d.hosts?.length ? `<div class="faint small dev-hosts">Opened ${d.hosts.slice(0, 4).map((x) => `<span class="mono">${h(x.host.split(".")[0])}</span>`).join(", ")}${d.hosts.length > 4 ? ` and ${d.hosts.length - 4} more` : ""}</div>` : ""}
  </section>`;
}
function renderDevices() {
  const list = S.devices || [];
  app.innerHTML = `
    <div class="head"><div><h1>Your devices</h1><p>Every browser that signed in to your host, from any address, signed in right now or not.</p></div></div>
    <section class="card dev-how"><div class="dev-how-in">
      <div><b>Recognized for sure</b><span class="muted small">A sign-in gives the browser a device key, sealed by your host. It can't be guessed or copied into another key, and it follows the browser onto your tunnels. Requests carrying it are yours: never dropped, never banned, marked in the live log.</span></div>
      <div><b>The rest is never guessed</b><span class="muted small">A device that never signed in (a phone on your Wi-Fi opening a public tunnel) carries nothing to recognize. No address or browser trick tells it apart for certain, so Bulwark doesn't pretend: the addresses your devices used lately are trusted instead, so nothing on them is banned automatically.</span></div>
    </div></section>
    ${!S.devHost ? '<div class="card muted">No host is connected right now: this is the last list it sent.</div>' : ""}
    ${list.length ? `<div class="grid g2">${list.map(devCard).join("")}</div>` : '<div class="card muted">No device has signed in since your host learned device keys. Sign in once on each device (or sign out and in again) and it shows up here.</div>'}`;
}
async function hostDevices(method, id, body) {
  const r = await fetch(`/__gate/api/devices/${encodeURIComponent(id)}`, { method, headers: { "Content-Type": "application/json", "X-Gate": "1" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  await post("devices/refresh").catch(() => {});
  await new Promise((res) => setTimeout(res, 600));
  await loadDevices(true); renderDevices();
}

// ------------------------------------------------------------------ one address
async function openIp(ip) {
  const d = $("#drawer"), inn = $("#drawerIn");
  d.classList.add("open"); d.setAttribute("aria-hidden", "false");
  const head = `<div class="row"><h2>${h(ip)}</h2><span class="spacer"></span><button class="btn sm ghost" data-act="closedrawer" aria-label="Close">✕</button></div>`;
  S.ipOpen = ip;
  inn.innerHTML = `${head}<p class="muted"><span class="spin"></span> Asking everyone about it…</p>`;
  try {
    const v = await api("ip/" + encodeURIComponent(ip));
    if (S.ipOpen !== ip) return;                      // closed, or another opened meanwhile
    S.ip = v; drawIp();
  } catch (e) { if (S.ipOpen === ip) inn.innerHTML = `${head}<p class="st5">${h(e.message)}</p>`; }
}
function drawIp() {
  const v = S.ip, p = v.profile, a = v.asn, i = v.intel || {}, o = i.owner || {};
  const verdict = i.verdict ? `<span class="pill ${i.verdict.level === "malicious" ? "block" : i.verdict.level === "suspicious" ? "drop" : i.verdict.level === "clean" ? "ok" : ""}">${h(i.verdict.level)}</span>` : "";
  $("#drawerIn").innerHTML = `
    <div class="row"><h2>${flag(p?.cc || a?.cc)} ${h(v.ip)}</h2>${verdict}${v.ban ? '<span class="pill ban">banned</span>' : ""}${v.shared ? `<span class="pill" title="Judged client by client: one client's attack bans that client, not the address">shared${v.shared.n ? ` · ${v.shared.n} clients` : ""}</span>` : ""}${v.devices?.length ? '<span class="pill ok">your device</span>' : v.trusted ? '<span class="pill ok">yours</span>' : ""}${v.own ? '<span class="pill drop">this machine</span>' : ""}${v.allowed ? '<span class="pill ok">allowed</span>' : ""}<span class="spacer"></span><button class="btn sm ghost" data-act="closedrawer">✕</button></div>
    <div class="muted">${h([a ? `AS${a.asn} ${a.name}` : o.org, o.city, a?.cc || o.country].filter(Boolean).join(" · "))}${a?.hosting ? ' <span class="pill dc">hosting</span>' : ""}${o.hostname ? ` <span class="mono faint">${h(o.hostname)}</span>` : ""}</div>
    ${i.verdict?.why?.length ? `<div class="row">${i.verdict.why.map((w) => `<span class="pill">${h(w)}</span>`).join("")}</div>` : ""}
    <div class="row">${v.ban ? `<button class="btn" data-act="unban" data-ip="${h(v.ip)}">Unban</button>` : `<button class="btn danger" data-act="ban" data-ip="${h(v.ip)}">Ban</button>`}
      ${v.allowed ? `<button class="btn ghost" data-act="disallow" data-ip="${h(v.ip)}">Stop allowing</button>` : `<button class="btn ghost" data-act="allow" data-ip="${h(v.ip)}">Always allow</button>`}
      <button class="btn ghost" data-act="report" data-ip="${h(v.ip)}">Report to vendors</button><button class="btn ghost" data-act="logf" data-k="ip" data-v="${h(v.ip)}">Its log</button>
      <a class="btn primary" href="#/inspect/${encodeURIComponent(v.ip)}" data-act="goinspect">${ICONS.search} Full inspection</a></div>
    ${catsOfProfile(p).length ? `<div class="row">${catsOfProfile(p).map(([c, n]) => `${catPill(c, true).replace("</span>", ` ×${n}</span>`)}`).join("")}${(p.cves || []).map(cveLink).join("")}</div>` : ""}
    ${v.devices?.length ? `<section class="card"><h3>Your devices on it</h3>${v.devices.map((d) => `<div class="row"><a href="#/devices" class="dev-link">${ICONS.device}${h(d.name)}</a><span class="faint small">${ago(d.last)}</span></div>`).join("")}<p class="faint small" style="margin:8px 0 0">Recognized by their device keys, so this address is trusted and never banned automatically.</p></section>` : ""}
    ${v.ban ? `<section class="card"><h3>Banned</h3><dl class="kv"><dt>Why</dt><dd>${h(v.ban.reason)}</dd><dt>By</dt><dd>${h(v.ban.source)}</dd><dt>Since</dt><dd>${new Date(v.ban.at).toLocaleString()}</dd><dt>Until</dt><dd>${v.ban.until ? new Date(v.ban.until).toLocaleString() : "for good"}</dd><dt>Turned away</dt><dd>${fmtN(v.ban.hits || 0)} requests since</dd>${v.ban.lines?.length ? `<dt>Evidence</dt><dd class="mono">${v.ban.lines.map(h).join("<br>")}</dd>` : ""}</dl></section>` : ""}
    ${v.clientBans?.length ? `<section class="card"><h3>Clients banned behind it <span class="faint">not the address</span></h3><div class="scroll" style="max-height:260px"><table><tbody>${v.clientBans.map((b) => `<tr><td class="faint mono nowrap">${ago(b.at)}</td><td class="why" title="${h(b.ua || "")}">${h(b.ua || b.key)}</td><td class="why" title="${h(b.reason)}">${h(b.reason)}</td><td class="faint nowrap">until ${new Date(b.until).toLocaleTimeString()}</td></tr>`).join("")}</tbody></table></div><p class="faint small" style="margin:8px 0 0">${v.shared?.marked ? "A network you marked as shared" : `About ${v.shared?.n || "several"} clients use this address`}: each is judged on its own. Unban lets these go too.</p></section>` : ""}
    <section class="card"><h3>Who knows it <span class="faint">vendors</span></h3><div class="cov">${v.coverage.map((c) => `<div class="${c.knows ? "k" : v.ban ? "miss" : ""}"><span>${h(c.vendor)}</span><span class="pill ${c.knows ? "ok" : ""}" title="${h(c.how)}">${c.knows ? "knows" : "missed"}</span></div>`).join("")}</div></section>
    ${p ? `<section class="card"><h3>Here</h3><dl class="kv"><dt>First seen</dt><dd>${new Date(p.first).toLocaleString()}</dd><dt>Last seen</dt><dd>${ago(p.last)}</dd><dt>Requests</dt><dd>${fmtN(p.n)} · ${fmtB(p.bytes)}</dd>
      <dt>What happened</dt><dd>${Object.entries(p.dec).map(([d, n]) => `${decPill(d)} ${n}`).join(" ")}</dd><dt>Patterns</dt><dd>${Object.entries(p.sigs).map(([s, n]) => `<span class="pill" style="border-color:${h(catOf(sigOf(s)?.cat)?.color || "")}55" title="${h(sigOf(s)?.name || s)}">${h(s)} ×${n}</span>`).join(" ") || "none"}</dd>
      ${p.seq?.length ? `<dt>In order</dt><dd class="mono">${p.seq.map(h).join(" → ")}</dd>` : ""}<dt>Hosts</dt><dd>${Object.entries(p.hosts).map(([x, n]) => `${h(x)} ×${n}`).join(", ") || "–"}</dd>
      <dt>User agents</dt><dd class="mono small">${p.uas.map(h).join("<br>") || "–"}</dd></dl></section>` : '<section class="card muted">Never seen here.</section>'}
    ${v.alerts.length ? `<section class="card"><h3>Waves</h3>${v.alerts.map((x) => `<div class="row"><span class="pill ${SEVP[x.sev]}">${h(x.sev)}</span>${h(x.title)} <span class="faint small">${ago(x.last)}</span></div>`).join("")}</section>` : ""}
    <section class="card"><h3>Lists &amp; lookups</h3><dl class="kv">
      <dt>Blocklists</dt><dd>${v.lists.length ? v.lists.map((l) => `<span class="pill ${l.strength === "strong" ? "block" : l.strength === "weak" ? "drop" : ""}">${h(l.name)}</span>`).join(" ") : "on none"}</dd>
      ${line("GreyNoise", i.sources?.greynoise, (g) => !g?.seen ? "never seen scanning" : [g.classification, g.scanner && "mass scanner", g.benign && "known service", g.name].filter(Boolean).join(", "))}
      ${line("DNS lists", i.sources?.dnsbl, (d) => d?.skipped || Object.entries(d || {}).map(([k, x]) => `${k}: ${x.listed ? "LISTED " + x.why.join("/") : x.error || "clean"}`).join(" · "))}
      ${line("StopForumSpam", i.sources?.sfs, (x) => x?.reports ? `${x.reports} reports` : "no reports")}
      ${line("Shodan", i.sources?.shodan, (x) => !x?.seen ? "nothing indexed" : `ports ${x.ports.join(", ") || "–"}${x.vulns ? ` · ${x.vulns} vulns` : ""}${x.tags.length ? ` · ${x.tags.join(", ")}` : ""}`)}
      ${line("Tor", i.sources?.tor, (x) => x?.skipped || (x?.exit ? "exit node" : "not an exit"))}
      <dt>Networks</dt><dd class="mono">${h(v.net24)} · ${h(v.net16)}</dd></dl></section>
    <section class="card"><h3>Its requests <span class="faint">${v.logs.length}</span></h3>${v.logs.length ? `<div class="scroll" style="max-height:420px"><table class="logtable"><tbody>${v.logs.map((e) => `<tr class="d-${h(e.dec)}"><td class="faint mono">${new Date(e.t).toLocaleString()}</td><td>${decPill(e.dec)}</td><td class="mono path" title="${h(e.path)}">${h(e.m)} ${h(e.path)}</td><td class="mono st${String(e.st || 0)[0]}">${e.st || ""}</td></tr>`).join("")}</tbody></table></div>` : '<p class="faint small">None on record.</p>'}</section>`;
}
const line = (name, x, fmt) => `<dt>${name}</dt><dd>${x?.error ? `<span class="faint">couldn't ask: ${h(x.error)}</span>` : h(fmt(x?.result))}</dd>`;
function closeDrawer() { $("#drawer").classList.remove("open"); $("#drawer").setAttribute("aria-hidden", "true"); S.ip = null; S.ipOpen = null; }

// ------------------------------------------------------------------ the IP Inspector
// One address, everything about it: a verdict with its reasons, every source's
// answer (raw JSON to expand), what it did here, its neighbours, where to look
// further. The scan runs on the app (progressively: this page polls until it's
// complete) and only when asked.
const LEVEL = { malicious: ["#ff5a52", "Malicious"], suspicious: ["#f2b53c", "Suspicious"], notice: ["#7aa7ff", "Worth a look"], clean: ["#35d39a", "Clean"], yours: ["#35d39a", "Yours"] };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function loadInspect() { S.insMeta = await api("inspect").catch(() => null); }
function renderInspect() {
  const ip = S.insIp, M = S.insMeta;
  app.innerHTML = `
    <div class="head"><div><h1>IP Inspector</h1><p>Everything about one address: who holds it, how it routes, what threat feeds and blocklists say, what it did here and who its neighbours are. Sources are asked only when you inspect, politely, and their answers are kept for hours. Nothing but the address leaves this machine.</p></div></div>
    <form class="ins-search" id="insForm" role="search"><span class="ins-ic">${ICONS.search}</span><input class="input mono" id="insIp" name="ip" placeholder="an IPv4 or IPv6 address" value="${h(ip || "")}" autocomplete="off" spellcheck="false" inputmode="text" aria-label="Address to inspect"><button class="btn primary" type="submit">Inspect</button></form>
    ${M?.recent?.length ? `<div class="ins-recent"><span class="faint small">Recent</span>${M.recent.map((r) => `<a href="#/inspect/${encodeURIComponent(r.ip)}" class="ins-chip" style="--k:${LEVEL[r.level]?.[0] || "#888"}">${flag(r.cc)} <span class="mono">${h(r.ip)}</span><i>${r.score}</i></a>`).join("")}</div>` : ""}
    <div id="insBody">${ip ? '<p class="muted"><span class="spin"></span> Starting…</p>' : inspectIntro(M)}</div>`;
  if (!ip) setTimeout(() => $("#insIp")?.focus(), 0);
  if (ip) runInspect(ip, S.insFresh);
  S.insFresh = false;
}
const inspectIntro = (M) => `<section class="card ins-intro"><h3>What it asks</h3><div class="ins-srclist">${(M?.sources || []).map((s) => `<div><b>${h(s.name)}</b>${s.needsKey ? ` <span class="pill ${M.abuseipdb ? "ok" : ""}">${M.abuseipdb ? "key set" : "needs a key"}</span>` : ""}<span class="muted small">${h(s.about)}</span></div>`).join("")}
  <div><b>Bulwark itself</b><span class="muted small">Its log, profile, bans, blocklists, waves and campaigns, your devices, and the neighbours seen here (same /24, same network).</span></div></div>
  <p class="faint small" style="margin:12px 0 0">Any address in the live log, the blocklist or the Patterns graph opens here too: click it, then <b>Full inspection</b>.</p></section>`;
async function runInspect(ip, fresh) {
  const tok = (S.insTok = {});
  let v;
  try { v = await api(`inspect/${encodeURIComponent(ip)}?wait=1500${fresh ? "&fresh=1" : ""}`); }
  catch (e) { if (S.insTok === tok) $("#insBody").innerHTML = `<div class="card"><b class="st5">${h(e.message)}</b></div>`; return; }
  for (;;) {
    if (S.insTok !== tok || S.view !== "inspect") return;
    S.ins = v; drawInspect(v);
    if (!v.running) { loadInspect(); return; }                  // the recent list, for next time
    await sleep(900);
    try { v = await api(`inspect/${encodeURIComponent(ip)}`); } catch { /* the next one */ }
  }
}
function gauge(score, level) {
  const [col] = LEVEL[level] || ["#888"], r = 46, c = 2 * Math.PI * r, f = Math.max(0.02, score / 100);
  return `<svg viewBox="0 0 120 120" class="gauge" aria-hidden="true"><circle cx="60" cy="60" r="${r}" fill="none" stroke="rgba(255,255,255,.07)" stroke-width="10"/>
    <circle cx="60" cy="60" r="${r}" fill="none" stroke="${col}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${(c * f).toFixed(1)} ${c.toFixed(1)}" transform="rotate(-90 60 60)" style="filter:drop-shadow(0 0 6px ${col}88)"/>
    <text x="60" y="66" text-anchor="middle" font-size="30" font-weight="700" fill="#e9ebee" font-family="Inter, system-ui, sans-serif">${score}</text></svg>`;
}
function timelineSvg(t) {
  if (!t) return "";
  const W = 720, H = 70, n = t.buckets.length, bw = W / n, max = Math.max(1, ...t.buckets.map((b) => b.pass + b.stopped));
  const bars = t.buckets.map((b, i) => { const hp = (b.pass / max) * (H - 14), hs = (b.stopped / max) * (H - 14), x = (i * bw + 1).toFixed(1), w = Math.max(1, bw - 2).toFixed(1);
    return `<rect x="${x}" y="${(H - hp - hs).toFixed(1)}" width="${w}" height="${hs.toFixed(1)}" rx="1.5" fill="#ff5a52"/><rect x="${x}" y="${(H - hp).toFixed(1)}" width="${w}" height="${hp.toFixed(1)}" rx="1.5" fill="#4b5563"/>${b.attack ? `<circle cx="${(i * bw + bw / 2).toFixed(1)}" cy="4" r="2.5" fill="#f2b53c"/>` : ""}`; }).join("");
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" class="ins-tl" role="img" aria-label="Its requests over time">${bars}</svg>
    <div class="ins-tl-axis faint small"><span>${new Date(t.from).toLocaleString()}</span><span class="legend"><span><i style="background:#4b5563"></i>through</span><span><i style="background:#ff5a52"></i>stopped</span><span><i style="background:#f2b53c;border-radius:50%"></i>attack</span></span><span>${new Date(t.to).toLocaleString()}</span></div>`;
}
const yes = (b) => (b ? '<span class="st5">yes</span>' : '<span class="st2">no</span>');
const mailto = (m) => `<a href="mailto:${h(m)}">${h(m)}</a>`;
const osm = (lat, lon) => (lat != null && lon != null ? ` <a class="faint" href="https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=8/${lat}/${lon}" target="_blank" rel="noopener noreferrer">${(+lat).toFixed(2)}, ${(+lon).toFixed(2)}</a>` : "");
// one source's answer, in a few lines
function srcSummary(id, d) {
  if (!d) return '<span class="faint">nothing on record</span>';
  const kv = (rows) => `<dl class="kv tight">${rows.filter((r) => r && r[1] !== null && r[1] !== undefined && r[1] !== "").map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>`;
  switch (id) {
    case "ptr": return d.names.length ? d.names.map((n) => `<div class="mono small">${h(n.name)} ${n.confirmed ? '<span class="pill ok">confirmed</span>' : '<span class="pill drop" title="the name does not lead back to this address">not confirmed</span>'}</div>`).join("") : '<span class="faint">no PTR record</span>';
    case "cymru": return kv([["Origin", d.asn ? `AS${d.asn} ${h(d.name || "")}` : "–"], ["Prefix", h(d.prefix)], ["Registry", h(`${d.registry || ""} ${d.cc ? `(${d.cc})` : ""}`)], ["Allocated", h(d.allocated)]]);
    case "rdap": return kv([["Network", h(`${d.name || ""} ${d.handle && d.handle !== d.name ? `(${d.handle})` : ""}`)], ["Owner", h(d.registrant?.name)], ["Range", h(d.cidr?.join(", ") || (d.start ? `${d.start} – ${d.end}` : ""))],
      ["Abuse", d.abuse ? `${h(d.abuse.name || "")} ${d.abuse.email ? d.abuse.email.split(", ").map(mailto).join(", ") : ""}${d.abuse.phone ? ` · ${h(d.abuse.phone)}` : ""}` : null], ["Type", h(d.type)], ["Country", h(d.country)],
      ["Registered", d.registered ? h(d.registered.slice(0, 10)) : null], ["Changed", d.changed ? h(d.changed.slice(0, 10)) : null], ["Source", d.source ? `<a href="${h(d.source)}" target="_blank" rel="noopener noreferrer" class="faint">${h(d.source.replace(/^https?:\/\//, "").slice(0, 60))}</a>` : null]]);
    case "ripestat": return kv([["Prefix", `${h(d.prefix)}${d.announced ? ' <span class="pill ok">announced</span>' : ""}`], ["Holder", h(d.holder ? `AS${d.asn} ${d.holder}` : null)], ["Seen by", d.visibility ? h(`${d.visibility.v4 || d.visibility.v6} RIS peers`) : null],
      ["First routed", d.firstSeen ? h(d.firstSeen.slice(0, 10)) : null], ["RPKI", d.rpki ? `<span class="pill ${d.rpki === "valid" ? "ok" : d.rpki === "invalid" ? "block" : ""}">${h(d.rpki)}</span>` : null], ["Location", d.geo ? `${h([d.geo.city, d.geo.country].filter(Boolean).join(", "))}${osm(d.geo.lat, d.geo.lon)}` : null],
      ["Abuse", d.abuse?.length ? d.abuse.map(mailto).join(", ") : null], ["Blocklists", d.blocklists?.length ? d.blocklists.map((b) => `<span class="pill block">${h(b.list)}</span>`).join(" ") : "none"],
      ["AS prefixes", d.asPrefixes?.count ? `${fmtN(d.asPrefixes.count)} <span class="faint mono small">${h(d.asPrefixes.sample.slice(0, 4).join(" "))}${d.asPrefixes.count > 4 ? " …" : ""}</span>` : null], ["Block", h(d.block)]]);
    case "internetdb": return !d.seen ? '<span class="faint">nothing indexed: no open service found</span>' : kv([["Ports", d.ports.map((p) => `<span class="pill">${p}</span>`).join(" ") || "–"], ["Vulnerabilities", d.vulns.length ? d.vulns.slice(0, 8).map(cveLink).join(" ") + (d.vulns.length > 8 ? ` <span class="faint">+${d.vulns.length - 8}</span>` : "") : "none known"],
      ["Software", d.cpes.length ? `<span class="mono small">${h(d.cpes.slice(0, 5).join(" · "))}</span>` : null], ["Tags", d.tags.length ? d.tags.map((t) => `<span class="pill ${/compromised|malware|c2/.test(t) ? "block" : ""}">${h(t)}</span>`).join(" ") : null], ["Names", d.hostnames.length ? `<span class="mono small">${h(d.hostnames.slice(0, 4).join(", "))}</span>` : null]]);
    case "greynoise": return !d.seen ? '<span class="faint">never seen scanning the internet, not a known service</span>' : kv([["Verdict", `<span class="pill ${d.classification === "malicious" ? "block" : d.benign ? "ok" : "drop"}">${h(d.classification || (d.benign ? "benign" : "unknown"))}</span>`], ["Scanner", yes(d.scanner)], ["Known service", d.benign ? `<span class="st2">yes${d.name ? `: ${h(d.name)}` : ""}</span>` : "no"], ["Last seen", h(d.lastSeen)]]);
    case "otx": return kv([["Pulses", d.pulses ? `<b class="st5">${d.pulses}</b>` : "none"], ["Latest", d.list?.length ? d.list.slice(0, 4).map((p) => `<div class="small"><a href="https://otx.alienvault.com/pulse/${h(p.id)}" target="_blank" rel="noopener noreferrer">${h(p.name)}</a> <span class="faint">${h((p.created || "").slice(0, 10))}</span></div>`).join("") : null],
      ["Malware", d.families?.length ? d.families.map((x) => `<span class="pill block">${h(x)}</span>`).join(" ") : null], ["Whitelisted", d.whitelisted?.length ? `<span class="st2">${h(d.whitelisted.join(", "))}</span>` : null]]);
    case "abuseipdb": return kv([["Confidence", `<b class="${d.score >= 50 ? "st5" : d.score ? "st4" : "st2"}">${d.score}%</b>${d.whitelisted ? ' <span class="pill ok">whitelisted</span>' : ""}`], ["Reports", `${fmtN(d.reports)} by ${fmtN(d.users)} users${d.last ? ` · last ${h(d.last.slice(0, 10))}` : ""}`],
      ["Usage", h(d.usage)], ["ISP", h(`${d.isp || ""}${d.domain ? ` (${d.domain})` : ""}`)], ["For", d.categories?.length ? d.categories.slice(0, 6).map((c) => `<span class="pill">${h(c.name)} ×${c.n}</span>`).join(" ") : null],
      ["Recent", d.comments?.length ? d.comments.slice(0, 3).map((c) => `<div class="small ins-comment"><span class="faint">${h((c.at || "").slice(0, 10))}${c.cc ? ` · ${h(c.cc)}` : ""}</span> ${h(c.comment || "(no comment)")}</div>`).join("") : null]]);
    case "dnsbl": { const all = Object.values(d), listed = all.filter((x) => x.listed), err = all.filter((x) => x.error);
      return `${listed.length ? listed.map((x) => `<div><span class="pill block">${h(x.name)}</span> <span class="small">${h(x.why.join(", "))}</span></div>`).join("") : '<div class="st2">on none of them</div>'}
        <div class="faint small" style="margin-top:6px">${all.filter((x) => !x.listed && !x.error).map((x) => h(x.name)).join(" · ")}${err.length ? ` · couldn't ask: ${err.map((x) => `${h(x.name)} (${h(x.error)})`).join(", ")}` : ""}</div>`; }
    case "tor": return kv([["Exit", yes(d.exit)], ["Relay", d.relay ? `<span class="mono">${h(d.relay.nickname)}</span> ${d.relay.flags.map((f) => `<span class="pill">${h(f)}</span>`).join(" ")}` : "not a relay"], ["Contact", d.relay?.contact ? h(d.relay.contact.slice(0, 120)) : null], ["Last seen", d.relay ? h(d.relay.lastSeen) : null]]);
    case "sfs": return d.reports ? `<b class="st4">${d.reports}</b> report${d.reports === 1 ? "" : "s"}${d.lastSeen ? `, last ${h(d.lastSeen)}` : ""}${d.confidence ? ` · confidence ${d.confidence}%` : ""}` : '<span class="st2">no reports</span>';
    case "ipinfo": return kv([["Where", `${h([d.city, d.region, d.country].filter(Boolean).join(", "))}${osm(d.lat, d.lon)}`], ["Network", h(d.org)], ["Host name", d.hostname ? `<span class="mono small">${h(d.hostname)}</span>` : null], ["Time zone", h(d.timezone)], ["Anycast", d.anycast ? "yes" : null]]);
    case "ipwhois": return kv([["Where", `${h([d.city, d.region, d.country].filter(Boolean).join(", "))}${osm(d.lat, d.lon)}`], ["ISP", h(d.isp)], ["Org", h(d.org)], ["AS", d.asn ? `AS${d.asn}` : null], ["Domain", h(d.domain)], ["Time zone", h(d.timezone)]]);
  }
  return `<pre class="raw">${h(JSON.stringify(d, null, 2))}</pre>`;
}
// one line per source, for the "who says what" strip: tone bad | warn | ok | info | off
function srcVerdict(x) {
  if (x.state === "pending") return ["wait", "asking…"];
  if (x.state === "error") return ["off", "couldn't ask"];
  if (x.state === "skipped") return ["off", x.why && /key/i.test(x.why) ? "needs a key" : "skipped"];
  const d = x.data;
  if (!d) return ["info", "nothing on record"];
  switch (x.id) {
    case "ptr": return ["info", d.names?.length ? d.names[0].name : "no reverse DNS"];
    case "cymru": return ["info", d.asn ? `AS${d.asn} ${d.name || ""}`.trim() : "unrouted"];
    case "rdap": return ["info", d.registrant?.name || d.name || "registered"];
    case "ripestat": return d.blocklists?.length ? ["bad", `on ${d.blocklists.length} blocklist${d.blocklists.length === 1 ? "" : "s"}`] : d.rpki === "invalid" ? ["warn", "RPKI invalid"] : ["info", d.announced ? `announced${d.rpki ? `, RPKI ${d.rpki}` : ""}` : "not announced"];
    case "internetdb": return !d.seen ? ["ok", "no open services"] : d.tags?.some((t) => /compromised|malware|c2/.test(t)) ? ["bad", d.tags.join(", ")] : d.vulns?.length ? ["warn", `${d.vulns.length} known vuln${d.vulns.length === 1 ? "" : "s"}`] : ["info", `port${d.ports.length === 1 ? "" : "s"} ${d.ports.slice(0, 4).join(", ")}${d.tags?.length ? ` · ${d.tags.slice(0, 2).join(", ")}` : ""}`];
    case "greynoise": return !d.seen ? ["ok", "not seen scanning"] : d.classification === "malicious" ? ["bad", "malicious scanner"] : d.benign ? ["ok", `known service${d.name ? `: ${d.name}` : ""}`] : ["warn", "scans the internet"];
    case "otx": return d.pulses ? ["bad", `${d.pulses} threat pulse${d.pulses === 1 ? "" : "s"}`] : ["ok", "no pulses"];
    case "abuseipdb": return d.score >= 50 ? ["bad", `${d.score}% · ${fmtN(d.reports)} reports`] : d.score > 0 || d.reports > 0 ? ["warn", `${d.score}% · ${fmtN(d.reports)} reports`] : ["ok", "0% · no reports"];
    case "dnsbl": { const l = Object.values(d).filter((y) => y.listed); return l.length ? ["bad", l.map((y) => y.name).join(", ")] : ["ok", "on none"]; }
    case "tor": return d.exit ? ["warn", "a Tor exit"] : d.relay ? ["info", "a Tor relay"] : ["ok", "not Tor"];
    case "sfs": return d.reports ? ["warn", `${d.reports} spam report${d.reports === 1 ? "" : "s"}`] : ["ok", "no reports"];
    case "ipinfo": case "ipwhois": return ["info", [d.city, d.country].filter(Boolean).join(", ") || d.org || "located"];
  }
  return ["info", "answered"];
}
function drawInspect(v) {
  const body = $("#insBody");
  if (!body) return;
  const Sm = v.summary, lv = LEVEL[Sm.level] || ["#888", Sm.level], H = v.here, P = H?.profile;
  const srcs = Object.values(v.sources), done = srcs.filter((x) => x.state !== "pending").length;
  const open = (S.insOpen ||= new Set());
  const nb = v.neighbours;
  const nbList = (rows) => rows.length ? `<div class="scroll ins-nb"><table><tbody>${rows.slice(0, 40).map((x) => `<tr class="click" data-act="ip" data-ip="${h(x.ip)}"><td class="nowrap">${ipBtn(x.ip, x.cc)}</td><td>${x.cats.slice(0, 3).map((c) => catPill(c)).join(" ")}</td><td class="mono faint">${fmtN(x.n)}</td><td>${x.banned ? '<span class="pill ban">banned</span>' : ""}</td><td class="faint small nowrap">${ago(x.last)}</td></tr>`).join("")}</tbody></table></div>` : '<p class="faint small">Nobody else seen here.</p>';
  const groups = [...new Set(v.links.map((l) => l.group))];
  // the verdict in words: the two heaviest reasons
  const top = [];
  for (const w of [...Sm.why].filter((x) => x.w > 0).sort((a, b) => b.w - a.w)) {
    if (top.length >= 2) break;
    if (!top.some((t) => t.text.toLowerCase().includes(w.text.toLowerCase().replace(/^[^:]*:\s*/, "")))) top.push(w);        // "DroneBL: HTTP proxy" is already in "banned: … dronebl: HTTP proxy"
  }
  const headline = H?.trusted || H?.devices?.length ? "One of your own addresses." : top.length ? top.map((w) => w.text).join("; ") + "." : v.running ? "Asking the sources…" : "Nothing against it anywhere.";
  const maxW = Math.max(1, ...Sm.why.map((w) => Math.abs(w.w)));
  // who says what: Bulwark's own view first, then every source
  const tones = { bad: 0, warn: 1, ok: 3, info: 2, off: 4, wait: 5 };
  const own = H?.ban ? ["bad", `banned: ${H.ban.reason}`] : P && Object.keys(P.sigs || {}).length ? ["warn", `${Object.keys(P.sigs).length} attack pattern${Object.keys(P.sigs).length === 1 ? "" : "s"} here`] : P ? ["ok", `${fmtN(P.n)} requests, nothing wrong`] : ["info", "never seen here"];
  const lists = (H?.lists || []).filter((l) => l.id !== "tor");
  const tiles = [{ name: "Bulwark", v: own, id: "__here" }, { name: "Blocklists", v: lists.length ? ["bad", lists.map((l) => l.name).join(", ")] : ["ok", "on none of the 10"], id: "__lists" },
                 ...srcs.map((x) => ({ name: x.name, v: srcVerdict(x), id: x.id, cached: x.cached, took: x.took, state: x.state }))]
    .sort((a, b) => (a.id.startsWith("__") ? -1 : 0) - (b.id.startsWith("__") ? -1 : 0) || tones[a.v[0]] - tones[b.v[0]]);
  const flagged = tiles.filter((t) => t.v[0] === "bad").length, warned = tiles.filter((t) => t.v[0] === "warn").length, clear = tiles.filter((t) => t.v[0] === "ok").length;
  const facts = [["Network", Sm.asn ? `AS${Sm.asn} ${h(Sm.asName || "")}` : null], ["Prefix", Sm.prefix ? `<span class="mono">${h(Sm.prefix)}</span>` : null],
    ["Owner", Sm.owner ? `${h(Sm.owner)}${Sm.netName && Sm.netName !== Sm.owner ? ` <span class="faint mono small">${h(Sm.netName)}</span>` : ""}` : null],
    ["Abuse contact", Sm.abuse.length ? Sm.abuse.map(mailto).join(", ") : null], ["Registry", h([Sm.registry, Sm.allocated ? `allocated ${String(Sm.allocated).slice(0, 10)}` : null].filter(Boolean).join(" · ")) || null],
    ["Reverse DNS", Sm.ptr.length ? Sm.ptr.map((n) => `<span class="mono">${h(n.name)}</span> ${n.confirmed ? "✓" : '<span class="st4" title="not confirmed forward">?</span>'}`).join("<br>") : null],
    ["Where", [Sm.city, Sm.country].filter(Boolean).length ? `${h([Sm.city, Sm.country].filter(Boolean).join(", "))}${osm(Sm.lat, Sm.lon)}` : null], ["Kind", h([Sm.usage, Sm.isp].filter(Boolean).join(" · ")) || null],
    ["Open ports", Sm.ports.length ? Sm.ports.map((p) => `<span class="pill">${p}</span>`).join(" ") : null],
    ["Here", Sm.here ? `${fmtN(Sm.here.requests)} requests · first ${new Date(Sm.here.first).toLocaleDateString()} · last ${ago(Sm.here.last)}` : null]].filter((r) => r[1]);
  const stopped = P ? (P.dec.drop || 0) + (P.dec.block || 0) + (P.dec.ban || 0) : 0;
  const busy = P && H.timeline && P.n >= 8 && H.timeline.to - H.timeline.from > 30 * 60e3;
  body.innerHTML = `
    <section class="card ins-hero" style="--lv:${lv[0]}">
      <div class="ins-id">
        <div class="ins-kicker">${v.version === 6 ? "IPv6" : "IPv4"} address${v.private ? " · private" : ""}${Sm.anycast ? " · anycast" : ""}${Sm.country ? ` · ${h(Sm.country)}` : ""}</div>
        <h2 class="ins-ip">${flag(Sm.country)} <span class="mono">${h(v.ip)}</span></h2>
        <p class="ins-headline" style="--lv:${lv[0]}">${h(headline)}</p>
        <div class="ins-sub">${Sm.asn ? `<b>AS${Sm.asn}</b> ${h(Sm.asName || "")}` : ""}${Sm.prefix ? ` · <span class="mono">${h(Sm.prefix)}</span>` : ""}${Sm.hostname ? ` · <span class="mono">${h(Sm.hostname)}</span>` : ""}</div>
        <div class="row ins-tags">${H?.ban ? '<span class="pill ban">banned here</span>' : ""}${H?.trusted || H?.devices?.length ? '<span class="pill ok">yours</span>' : ""}${H?.allowed ? '<span class="pill ok">allowed</span>' : ""}${Sm.tor ? '<span class="pill drop">Tor exit</span>' : ""}
          ${Sm.vulns ? `<span class="pill block">${Sm.vulns} known vulns</span>` : ""}${(H?.cats || []).slice(0, 5).map((c) => catPill(c.id)).join("")}${(H?.cves || []).slice(0, 3).map(cveLink).join("")}</div>
        <div class="row ins-actions">
          <button class="btn" data-act="insfresh" data-ip="${h(v.ip)}">${v.running ? '<span class="spin"></span> Scanning' : "Scan again"}</button>
          ${v.private ? "" : H?.ban ? `<button class="btn ghost" data-act="unban" data-ip="${h(v.ip)}">Unban</button>` : `<button class="btn danger" data-act="ban" data-ip="${h(v.ip)}">Ban</button>`}
          ${!v.private && P && Object.keys(P.sigs || {}).length ? `<button class="btn ghost" data-act="report" data-ip="${h(v.ip)}">Report to vendors</button>` : ""}
          <button class="btn ghost" data-act="logf" data-k="ip" data-v="${h(v.ip)}">Its log</button>
          <a class="btn ghost" href="api/inspect/${encodeURIComponent(v.ip)}/export" download>Export JSON</a></div>
      </div>
      <div class="ins-verdict">${gauge(Sm.score, Sm.level)}<b style="color:${lv[0]}">${h(lv[1])}</b><span class="faint small">risk ${Sm.score} / 100</span></div>
    </section>
    <section class="card ins-says">
      <div class="ins-says-head"><h3>Who says what</h3><span class="ins-tally"><span class="t-bad">${flagged} flag it</span><span class="t-warn">${warned} have doubts</span><span class="t-ok">${clear} see nothing</span></span>
        <span class="faint small">${v.running ? `<span class="spin"></span> asking ${srcs.length - done} more…` : `${done} sources · ${new Date(v.at).toLocaleTimeString()} · ${srcs.filter((x) => x.cached).length} from cache`}</span><i class="ins-bar" style="width:${(100 * done) / srcs.length}%"></i></div>
      <div class="ins-tiles">${tiles.map((t) => `<div class="tile t-${t.v[0]}" title="${h(t.v[1])}"><span class="dot">${t.v[0] === "wait" ? '<span class="spin"></span>' : ""}</span><b>${h(t.name)}</b><span class="tv">${h(t.v[1])}</span></div>`).join("")}</div>
    </section>
    <div class="ins-grid">
      <div class="ins-main">
        <section class="card"><h3>Why <span class="faint">every reason, and what it weighed</span></h3>
          ${Sm.why.length ? `<ul class="ins-why">${Sm.why.map((w) => `<li><span class="w ${w.w < 0 ? "neg" : w.w === 0 ? "zero" : ""}">${w.w > 0 ? "+" : ""}${w.w}</span><span class="t">${h(w.text)}<i class="wbar ${w.w < 0 ? "neg" : ""}" style="width:${Math.max(3, (100 * Math.abs(w.w)) / maxW)}%"></i></span><span class="wsrc">${h(w.source)}</span></li>`).join("")}</ul>` : `<p class="muted small">${v.running ? "Waiting for the sources…" : "Nothing against it anywhere."}</p>`}</section>
        <section class="card ins-here"><h3>Here <span class="faint">what it did on your hosts</span></h3>
          ${P ? `<div class="ins-stats"><span><b>${fmtN(P.n)}</b> requests</span><span class="${stopped ? "st5" : ""}"><b>${fmtN(stopped)}</b> stopped</span><span><b>${fmtN(Object.keys(P.sigs || {}).length)}</b> attack patterns</span><span><b>${H.alerts.length}</b> waves &amp; campaigns</span><span class="faint">first ${new Date(P.first).toLocaleString()} · last ${ago(P.last)}</span></div>
            ${busy ? timelineSvg(H.timeline) : ""}
            ${H.cats.length ? `<div class="row" style="margin-top:10px">${H.cats.map((c) => catPill(c.id, true).replace("</span>", ` ×${c.n}</span>`)).join("")}${(H.cves || []).map(cveLink).join("")}</div>` : ""}
            ${H.ban ? `<p class="small ins-ban"><span class="pill ban">banned</span> ${h(H.ban.reason)} <span class="faint">· ${ago(H.ban.at)}${H.ban.until ? ` · until ${new Date(H.ban.until).toLocaleDateString()}` : ""}</span>${H.reported ? ` · <span class="pill ok">reported</span>` : ""}</p>` : ""}
            ${H.alerts.length ? `<div class="ins-waves">${H.alerts.map((a) => `<a href="#/waves" class="row"><span class="pill ${SEVP[a.sev]}">${h(a.sev)}</span><span class="pill">${h(a.kind)}</span>${h(a.title)} <span class="faint small">${fmtN(a.members)} addresses · ${ago(a.last)}</span></a>`).join("")}</div>` : ""}
            <div class="scroll ins-log"><table class="logtable"><tbody>${H.logs.slice(0, 120).map((e) => `<tr class="d-${h(e.dec)}"><td class="faint mono nowrap">${new Date(e.t).toLocaleString()}</td><td>${decPill(e.dec)}</td><td class="mono path" title="${h(e.path)}"><span class="faint">${h((e.host || "").split(".")[0])}</span> ${h(e.m)} ${h(e.path)}${e.det ? `<div class="faint small ins-det">${h(e.det)}</div>` : ""}</td><td>${e.sig ? catPill(e.cat || sigOf(e.sig)?.cat) : ""}</td><td class="mono st${String(e.st || 0)[0]}">${e.st || ""}</td></tr>`).join("")}</tbody></table></div>`
          : '<p class="muted small">Never seen on your hosts.</p>'}</section>
      </div>
      <aside class="ins-side">
        <section class="card"><h3>Identity</h3>${facts.length ? `<dl class="kv ins-facts">${facts.map(([k, x]) => `<dt>${k}</dt><dd>${x}</dd>`).join("")}</dl>` : '<p class="faint small">Asking…</p>'}</section>
        ${nb ? `<section class="card"><h3>Neighbours</h3>
          <div class="ins-nbhead"><span>Same ${v.version === 6 ? "/48" : "/24"} <span class="mono faint">${h(nb.net || "")}</span></span><span class="faint">${fmtN(nb.sameCount)} seen · <b class="${nb.sameBanned ? "st5" : ""}">${fmtN(nb.sameBanned)}</b> banned</span></div>${nbList(nb.same)}
          <div class="ins-nbhead"><span>Same network${nb.asn ? ` <span class="faint">AS${nb.asn}</span>` : ""}</span><span class="faint">${fmtN(nb.networkCount)} seen · <b class="${nb.networkBanned ? "st5" : ""}">${fmtN(nb.networkBanned)}</b> banned</span></div>${nb.asn ? nbList(nb.network) : '<p class="faint small">Network unknown.</p>'}</section>` : ""}
      </aside>
    </div>
    <details class="ins-details" data-open="__src" ${open.has("__src") ? "open" : ""}><summary><b>Every source's answer</b> <span class="faint">${srcs.length} sources, in full</span></summary>
      <div class="ins-sources">${srcs.map((x) => `<article class="src s-${x.state}">
        <header><b>${h(x.name)}</b><span class="spacer"></span>${x.state === "pending" ? '<span class="spin"></span>' : `<span class="pill ${x.state === "ok" ? "ok" : x.state === "error" ? "block" : ""}">${x.state === "ok" ? (x.cached ? "cached" : "ok") : h(x.state)}</span>`}${x.took != null && x.state !== "pending" ? `<span class="faint small mono">${x.took} ms</span>` : ""}</header>
        <div class="src-body">${x.state === "ok" ? srcSummary(x.id, x.data) : x.state === "error" ? `<span class="st5 small">${h(x.error)}</span>` : x.state === "skipped" ? `<span class="faint small">${h(x.why || "skipped")}</span>` : '<span class="faint small">asking…</span>'}</div>
        ${x.raw ? `<details data-open="${h(x.id)}" ${open.has(x.id) ? "open" : ""}><summary>raw</summary><pre class="raw">${h(JSON.stringify(x.raw, null, 2))}</pre></details>` : ""}
      </article>`).join("")}</div></details>
    <section class="card"><h3>Look further <span class="faint">opens in a new tab, without telling them where you came from</span></h3>
      <div class="ins-links">${groups.map((g) => `<div><span class="faint small">${h(g)}</span>${v.links.filter((l) => l.group === g).map((l) => `<a class="btn sm ghost" href="${h(l.url)}" target="_blank" rel="noopener noreferrer">${h(l.name)} ${ICONS.ext}</a>`).join("")}</div>`).join("")}</div></section>
    <section class="card ins-sent"><details data-open="__sent" ${open.has("__sent") ? "open" : ""}><summary>What left this machine for this scan <span class="faint">${v.sent.length} request${v.sent.length === 1 ? "" : "s"}, plus DNS lookups · only the address (and its network)</span></summary>
      <div class="scroll"><table><tbody>${v.sent.map((c) => `<tr><td class="faint mono small nowrap">${new Date(c.at).toLocaleTimeString()}</td><td class="mono small">${h(c.host)}</td><td class="mono small path" title="${h(c.path)}">${h(c.path)}</td></tr>`).join("") || '<tr><td class="faint small">Nothing yet (or all from cache).</td></tr>'}</tbody></table></div></details></section>`;
}

// ------------------------------------------------------------------ chrome, routing, live
function chrome() {
  const o = S.ov;
  if (!o) return;
  const crit = o.alerts.filter((a) => a.sev === "critical").length, warn = o.alerts.filter((a) => a.sev === "warn").length;
  const wb = $("#waveBadge"); wb.hidden = !(crit + warn); wb.textContent = crit + warn; wb.className = "badge" + (crit ? "" : " warn");
  $("#banCount").textContent = o.bans ? fmtN(o.bans) : "";
  $("#railFoot").innerHTML = `<div><b>${o.sensors.length}</b> ${o.sensors.length === 1 ? "host" : "hosts"} guarded</div><div><b>${fmtN(o.lists.total)}</b> on ${o.lists.loaded} lists</div><div class="faint">v${h(o.version)}</div>`;
}
const VIEWS = { overview: [loadOverview, renderOverview], log: [loadLog, renderLog], waves: [loadWaves, renderWaves], patterns: [null, renderPatterns],
                devices: [loadDevices, renderDevices], addresses: [loadBl, renderBl], lists: [null, renderLists], vendors: [null, renderVendors], settings: [null, renderSettings], inspect: [loadInspect, renderInspect] };
async function show(view) {
  S.view = VIEWS[view] ? view : "overview";
  for (const a of document.querySelectorAll("#nav a")) a.classList.toggle("on", a.dataset.v === S.view);
  const [load, render] = VIEWS[S.view];
  charts.flow?.destroy?.(); charts = {};
  try { if (load) { if (S.view !== "overview" || !S.ov) app.innerHTML = '<p class="muted"><span class="spin"></span> Loading…</p>'; await load(); } await render(); }
  catch (e) { app.innerHTML = `<div class="card"><b class="st5">Couldn't load this.</b> <span class="muted">${h(e.message)}</span></div>`; }
}
// the way back to the host's dashboard, when Bulwark is opened through one (Aegis: /__gate/bulwark/)
if (location.pathname.startsWith("/__gate/")) { const b = $("#backHost"); if (b) b.hidden = false; }
function route() {
  closePop();
  // #/ip/<address> (a notice on the host's dashboard links here): the address, over the overview
  const ip = /^#\/ip\/(.+)$/.exec(location.hash)?.[1];
  if (ip) { if (S.view !== "overview" || !S.ov) show("overview"); openIp(decodeURIComponent(ip)); return; }
  // #/inspect/<address>: the Inspector, on it
  const ins = /^#\/inspect(?:\/(.+))?$/.exec(location.hash);
  if (ins) { closeDrawer(); S.insIp = ins[1] ? decodeURIComponent(ins[1]).trim() : ""; show("inspect"); return; }
  show((location.hash.replace(/^#\/?/, "") || "overview").split("?")[0]);
}
window.addEventListener("hashchange", route);
loadDevices(true).catch(() => {});
// the rail's footer and badges, whichever page opened first
const railInfo = () => { if (document.hidden || S.view === "overview") return; api("overview?span=1h").then((o) => { S.ov = S.ov ? { ...S.ov, alerts: o.alerts, bans: o.bans, sensors: o.sensors, lists: o.lists, version: o.version } : o; chrome(); }).catch(() => {}); };
setTimeout(railInfo, 400);
setInterval(() => { if (["log", "patterns", "settings", "vendors", "inspect"].includes(S.view)) railInfo(); }, 60e3);
setInterval(() => { if (!document.hidden) loadDevices(true).catch(() => {}); }, 60e3);

// refresh what's on screen (not the log: that one is live)
setInterval(async () => {
  if (document.hidden || S.view === "log" || S.view === "patterns" || S.view === "settings" || S.view === "vendors" || S.view === "inspect") return;
  try {
    if (S.view === "overview") { await loadOverview(); renderOverview(); }
    else { const o = await api("overview?span=1h"); S.ov = S.ov ? { ...S.ov, alerts: o.alerts, bans: o.bans, sensors: o.sensors, lists: o.lists, version: o.version } : o; chrome();
           if (S.view === "waves") { await loadWaves(); renderWaves(); } }
  } catch { /* the next one */ }
}, 15000);

function live() {
  const es = new EventSource("api/stream");
  es.onopen = () => { S.live = true; $("#liveDot").classList.add("on"); };
  es.onerror = () => { S.live = false; $("#liveDot").classList.remove("on"); };
  let pending = false;
  es.addEventListener("log", (m) => {
    const e = JSON.parse(m.data);
    if (S.view !== "log" || S.paused || !logMatches(e)) return;
    S.logs.unshift(e); S.newIds.add(e.id);
    if (S.logs.length > 6000) S.logs.length = 6000;
    if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; if (S.view === "log" && document.activeElement?.tagName !== "SELECT") renderLog(); }); }
  });
  es.addEventListener("alert", (m) => {
    const { change, alert } = JSON.parse(m.data);
    if (change !== "closed" && alert.sev !== "info") toast(`${alert.sev === "critical" ? "CRITICAL" : "Warning"}: ${alert.title}`);
    if (S.ov) { S.ov.alerts = [alert, ...(S.ov.alerts || []).filter((a) => a.key !== alert.key)].filter((a) => a.open); chrome(); }
  });
}

// ------------------------------------------------------------------ events
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-act]");
  if (!el) {
    if ($("#drawer").classList.contains("open") && !e.target.closest("#drawer")) closeDrawer();
    else if (e.target.id === "pop") closePop();
    return;
  }
  const act = el.dataset.act, ip = el.dataset.ip;
  if (el.tagName === "A") e.preventDefault();
  try {
    if (act === "span") { S.span = el.dataset.v; localStore("span", S.span); await loadOverview(); renderOverview(); }
    else if (act === "cats-all") { S.catsAll = !S.catsAll; renderOverview(); }
    else if (act === "heat-all") { S.heatAll = !S.heatAll; drawHeat($("#cHeat"), S.series); }
    else if (act === "gspan") { S.gspan = el.dataset.v; charts.flow?.destroy?.(); charts.flow = null; await renderPatterns(); }
    else if (act === "patpick") {
      // on the graph: pick it there (the panel has everything); a campaign or a folded pattern: the list
      if (charts.flow?.has(el.dataset.id)) { charts.flow.select({ node: el.dataset.id }, { toggle: false }); $("#flow").scrollIntoView({ behavior: "smooth", block: "center" }); }
      else openPop(el.dataset.id);
    }
    else if (act === "ip") { e.stopPropagation(); openIp(ip); }
    else if (act === "closedrawer") closeDrawer();
    else if (act === "goinspect") { e.stopPropagation(); closePop(); location.hash = el.getAttribute("href"); }
    else if (act === "insfresh") { S.insFresh = true; if (S.view === "inspect" && S.insIp === ip) runInspect(ip, true); else location.hash = `#/inspect/${encodeURIComponent(ip)}`; }
    else if (act === "devname") {
      const d = S.devices.find((x) => x.id === el.dataset.id), name = prompt("A name for this device (empty: its browser and system)", d?.named ? d.name : "");
      if (name !== null) { await hostDevices("PATCH", el.dataset.id, { name }); toast("Renamed"); }
    }
    else if (act === "devforget") {
      const d = S.devices.find((x) => x.id === el.dataset.id);
      if (confirm(`Forget ${d?.name || "this device"}? Its device key stops working; it's recognized again once it signs in.`)) { await hostDevices("DELETE", el.dataset.id); toast("Forgotten"); }
    }
    else if (act === "logrow") { if (e.target.closest("a")) return; const id = Number(el.dataset.id); S.open = S.open === id ? null : id; renderLog(); }
    else if (act === "logf") { S.logF[el.dataset.k] = el.dataset.v; closeDrawer(); if (location.hash !== "#/log") location.hash = "#/log"; else { await loadLog(); renderLog(); } }
    else if (act === "logmore") await logMore(el);
    else if (act === "popclose") closePop();
    else if (act === "popip") { e.stopPropagation(); openIp(ip); }
    else if (act === "poplog") { const k = el.dataset.k, v = el.dataset.v; closePop(); S.logF = { ...S.logF, [k]: v }; location.hash = "#/log"; }
    else if (act === "pullhistory") {
      el.disabled = true; el.innerHTML = '<span class="spin"></span> Asking…';
      try { await post("history/pull"); } catch (x) { el.disabled = false; el.textContent = "Pull now"; throw x; }
      setTimeout(async () => { try { S.hist = await api("history"); if (S.view === "settings") await renderSettings(); toast("Pulled"); } catch (x) { toast(x.message); } }, 2500);
    }
    else if (act === "pause") { S.paused = !S.paused; if (!S.paused) await loadLog(); renderLog(); }
    else if (act === "dismiss") { S.alerts = { ...S.alerts, ...(await post("alerts/close", { id: el.dataset.id })) }; renderWaves(); }
    else if (act === "ban") { await post(`ip/${ip}/ban`, {}); toast(`${ip} banned everywhere`); refreshAfter(ip); }
    else if (act === "unban") { e.stopPropagation(); await post(`ip/${ip}/unban`); toast(`${ip} unbanned`); refreshAfter(ip); }
    else if (act === "allow") { await post(`ip/${ip}/allow`); toast(`${ip} is always let through`); refreshAfter(ip); }
    else if (act === "disallow") { await post(`ip/${ip}/disallow`); toast("Removed"); refreshAfter(ip); }
    else if (act === "report") { const r = (await post(`ip/${ip}/report`)).report; toast(r?.queued ? `Reporting: ${r.why}` : r?.waiting ? "Kept: it goes out once a vendor is set up (Vendors)" : `Not sent: ${r?.why || "nothing to report"}`); }
    else if (act === "vresume") { el.disabled = true; const r = await post("vendors/resume"); toast(`${fmtN(r.sent)} sent to report`); await renderVendors(); }
    else if (act === "testkey") { el.disabled = true; try { const r = await post("vendors/test"); toast(`The key works${r.remaining ? ` (${r.remaining} checks left today)` : ""}`); } finally { el.disabled = false; } }
    else if (act === "saveblde") { const mail = $("#blMail").value.trim(), key = $("#blKey").value.trim(); if (mail && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mail)) return toast("That isn't an e-mail address"); await api("settings", { method: "PUT", body: JSON.stringify({ blocklistdeEmail: mail, blocklistdeKey: key }) }); toast("Saved"); await renderVendors(); }
    else if (act === "clearblde") { await api("settings", { method: "PUT", body: JSON.stringify({ blocklistdeEmail: "", blocklistdeKey: null }) }); toast("Removed"); await renderVendors(); }
    else if (act === "banit") { const x = $("#banIp").value.trim(); if (!x) return; await post(`ip/${encodeURIComponent(x)}/ban`, { reason: $("#banWhy").value.trim() || undefined }); toast(`${x} banned`); await loadBl(); renderBl(); }
    else if (act === "allowit") { const x = $("#allowIp").value.trim(); if (!x) return; await post(`ip/${encodeURIComponent(x)}/allow`); toast(`${x} allowed`); await loadBl(); renderBl(); }
    else if (act === "refreshlists") { el.disabled = true; el.innerHTML = '<span class="spin"></span> Updating…'; try { await post("lists/refresh"); S.lists = await api("lists"); } finally { el.disabled = false; } if (S.view === "lists") renderLists(); }
    else if (act === "savekey") { const k = $("#abKey").value.trim(); if (!k) return toast("Paste a key first"); await api("settings", { method: "PUT", body: JSON.stringify({ abuseipdbKey: k }) }); toast("Saved"); await renderVendors(); }
    else if (act === "clearkey") { if (!confirm("Remove the AbuseIPDB key? Reports to it stop.")) return; await api("settings", { method: "PUT", body: JSON.stringify({ abuseipdbKey: null }) }); toast("Removed"); await renderVendors(); }
    else if (act === "mailon") { await api("settings", { method: "PUT", body: JSON.stringify({ mailOn: true }) }); toast("Email alerts on"); await renderSettings(); }
    else if (act === "mailto") { await api("settings", { method: "PUT", body: JSON.stringify({ mailTo: $("#mTo").value.trim() }) }); toast("Saved"); await renderSettings(); }
    else if (act === "mailtest") {
      el.disabled = true; const was = el.innerHTML; el.innerHTML = '<span class="spin"></span> Sending…';
      try { const r = await post("email/test"); toast(`Sent${r.to ? " to " + r.to : ""}`); } finally { el.disabled = false; el.innerHTML = was; }
      if (S.view === "settings") await renderSettings();
    }
    else if (act === "saveshared") { await api("settings", { method: "PUT", body: JSON.stringify({ sharedNets: $("#sShared").value }) }); toast("Saved"); await renderSettings(); }
    else if (act === "saveapi") { await api("settings", { method: "PUT", body: JSON.stringify({ apiHosts: $("#sApi").value }) }); toast("Saved"); await renderSettings(); }
    else if (act === "savealerts") { await api("settings", { method: "PUT", body: JSON.stringify({ ntfy: $("#sNtfy").value, webhook: $("#sHook").value, keepDays: Number($("#sKeep").value) }) }); toast("Saved"); }
  } catch (ex) { toast(ex.message); }
});
// the Inspector's search, and which raw answers are open (kept across its repaints)
document.addEventListener("submit", (e) => {
  if (e.target.id !== "insForm") return;
  e.preventDefault();
  const ip = $("#insIp").value.trim().replace(/^\[|\]$/g, "");
  if (!ip) return;
  if (S.insIp === ip && S.view === "inspect") runInspect(ip, true);
  else location.hash = `#/inspect/${encodeURIComponent(ip)}`;
});
document.addEventListener("toggle", (e) => { const id = e.target?.dataset?.open; if (id) { const o = (S.insOpen ||= new Set()); if (e.target.open) o.add(id); else o.delete(id); } }, true);
async function refreshAfter(ip) {
  if (S.ip?.ip === ip) { S.ip = await api("ip/" + encodeURIComponent(ip)); drawIp(); }
  if (S.view === "addresses") { await loadBl(); renderBl(); }
  if (S.view === "inspect" && S.insIp === ip) runInspect(ip);
}
document.addEventListener("change", async (e) => {
  const el = e.target;
  if (el.dataset.act === "mailsw") {
    try { await api("settings", { method: "PUT", body: JSON.stringify({ mailOn: el.checked }) }); toast(el.checked ? "Email alerts on" : "Email alerts off"); await renderSettings(); } catch (ex) { el.checked = !el.checked; toast(ex.message); }
  } else if (el.dataset.act === "setting") {
    try { await api("settings", { method: "PUT", body: JSON.stringify({ [el.dataset.k]: el.checked }) }); toast("Saved"); if (S.view === "vendors") await renderVendors(); } catch (ex) { el.checked = !el.checked; toast(ex.message); }
  } else if (el.dataset.act === "logsel") { S.logF[el.dataset.k] = el.value; try { await loadLog(); } catch (ex) { toast(ex.message); } renderLog(); }
});
let qTimer;
document.addEventListener("input", (e) => {
  if (e.target.id !== "lq") return;
  clearTimeout(qTimer); qTimer = setTimeout(async () => { S.logF.q = e.target.value.trim(); try { await loadLog(); } catch (ex) { toast(ex.message); } renderLog(); }, 300);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { if ($("#drawer").classList.contains("open")) closeDrawer(); else closePop(); }
  if (e.key === "Enter" && e.target.id === "banIp") $('[data-act="banit"]').click();
  if (e.key === "Enter" && e.target.id === "allowIp") $('[data-act="allowit"]').click();
  if (e.key === "Enter" && e.target.id === "mTo") $('[data-act="mailto"]').click();
});

api("lists").then((l) => { S.sigs = l.signatures; S.lists = l; S.cats = l.categories || []; S.catMap = new Map(S.cats.map((c) => [c.id, c])); S.sigMap = new Map(S.sigs.map((x) => [x.id, x]));
  if (S.view === "log") renderLog(); if (S.view === "overview" && S.series) drawHeat($("#cHeat"), S.series); }).catch(() => {});
live();
route();
