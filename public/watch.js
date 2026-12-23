// Overview and the live log.
import { $, h, ago, clock, fmtN, fmtB, many, netName, country, flag, SPAN_WORDS, ic, ICONS, DEC, decPill, tag, seg, pick, empty, card, head, meter, spin, paint, menu, toast } from "./ui.js?v=3.1.0";
import { S, api, keep, sigOf, sigName, catName, devName, stopped, shortHost, ipLink } from "./state.js?v=3.1.0";
import { TimeChart, Heatmap } from "./charts.js?v=3.1.0";
import { waveRow, crowds } from "./threats.js?v=3.1.0";

const app = $("#app");
let charts = {};
const drop = () => { for (const c of Object.values(charts)) c.destroy?.(); charts = {}; };

// ------------------------------------------------------------------ overview
const STOPPED = [{ key: "check", label: "Checked first", color: "--c-check" }, { key: "drop", label: "Dropped", color: "--c-drop" }, { key: "block", label: "Blocked", color: "--c-block" }, { key: "ban", label: "Banned", color: "--c-ban" }];
const METRICS = {
  req: { title: "Every request", series: [{ key: "pass", label: "Let through", color: "--c-pass" }, { key: "bad", label: "Stopped", color: "--c-block" }] },
  bad: { title: "Stopped, by what Bulwark did", series: STOPPED },
  ban: { title: "Requests that got an address banned", series: [{ key: "ban", label: "Banned", color: "--c-ban" }] },
  newIp: { title: "Addresses never seen before", series: [{ key: "newIp", label: "New addresses", color: "--c-new" }] },
};
async function loadOverview() {
  const points = Math.max(24, Math.min(96, Math.floor((app.clientWidth - 90) / 12)));
  const [ov, series, recent] = await Promise.all([api(`overview?span=${S.span}`), api(`series?span=${S.span}&points=${points}`), api("logs?dec=bad&limit=12").catch(() => ({ logs: [] }))]);
  for (const p of series.points) p.bad = stopped(p);
  Object.assign(S, { ov, series, recent: recent.logs || [] });
}
// how things stand: a critical wave is an attack; a warning or strict mode is something being watched
export function standing(o) {
  const top = crowds(o?.alerts || []).filter((a) => a.sev !== "info").sort((a, b) => (b.sev === "critical") - (a.sev === "critical"));
  if (top.some((a) => a.sev === "critical")) return { k: "bad", title: "Under attack", short: "Under attack", top };
  if (top.length || o?.strictUntil > Date.now()) return { k: "warn", title: "Watching a wave", short: "Watching a wave", top };
  return { k: "ok", title: "All quiet", short: "All quiet", top };
}
const list = (names) => names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
function renderOverview() {
  const o = S.ov, T = o.totals || {}, bad = stopped(T), st = standing(o), hosts = [...new Set(o.sensors.map((s) => s.host || "Your host"))];
  const M = METRICS[S.metric] || METRICS.bad;
  const tile = (k, label, value, sub, tone = "") => `<button class="st ${tone}" role="tab" aria-selected="${S.metric === k}" data-act="metric" data-v="${k}"><span>${label}</span><b>${value}</b><em>${sub}</em></button>`;
  const strict = o.strictUntil > Date.now() ? ` ${tag("Strict mode until " + new Date(o.strictUntil).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }), "warn", "The first attack from an address bans it")}` : "";
  const cats = o.tops.cats || [], catMax = Math.max(1, ...cats.map((c) => c.n)), CATS = 10;
  const nets = o.tops.orgs || [], lands = o.tops.countries || [], rows = S.where === "nets" ? nets.slice(0, 9) : lands.slice(0, 9), rowMax = Math.max(1, ...rows.map((r) => r.n));
  paint(app, `
    ${head(st.title, `${bad ? `<b>${fmtN(bad)}</b> of ${fmtN(T.req || 0)} requests were stopped in ${SPAN_WORDS[S.span]}.` : `Nothing had to be stopped in ${SPAN_WORDS[S.span]}.`} ${hosts.length ? `${h(list(hosts))} ${hosts.length === 1 ? "is" : "are"} guarded.` : ""}${strict}`, seg("span", S.span, ["15m", "1h", "6h", "24h", "7d", "30d", "90d"]))}
    ${o.sensors.length ? "" : `<div class="note warn" data-key="nohost">${ic("alert")}<span><b>No host is connected.</b> Install Bulwark in Aegis × Burrow (Burrow, then Addons) and its guard connects here by itself. Until then nothing is being checked.</span></div>`}
    ${st.top.length ? `<section class="card" data-key="now" style="margin-bottom:20px">${st.top.slice(0, 2).map((a) => waveRow(a, { brief: true })).join("")}${st.top.length > 2 ? `<div class="cf"><span class="grow">${many(st.top.length - 2, "more wave")} open</span><a class="btn sm" href="#/waves">See them all</a></div>` : ""}</section>` : ""}
    <section class="card chartcard" data-key="traffic">
      <div class="strip n4" role="tablist" aria-label="What the chart shows">
        ${tile("req", "Requests", fmtN(T.req || 0), `${fmtB(T.bytes || 0)} from ${many(o.tops.seen || 0, "address", "addresses")}`)}
        ${tile("bad", "Stopped", fmtN(bad), T.req ? `${bad && bad / T.req < 0.01 ? "under 1" : Math.round((100 * bad) / T.req)}% of everything` : "nothing yet")}
        ${tile("ban", "Banned now", fmtN(o.bans), "on every tunnel and the dashboard")}
        ${tile("newIp", "New addresses", fmtN(T.newIp || 0), o.latency?.p50 >= 1 ? `each looked up in about ${fmtN(o.latency.p50)} ms` : "looked up behind the request")}
      </div>
      <div class="legend"><b>${M.title}</b>${M.series.length > 1 ? M.series.map((s) => `<span><i style="background:var(${s.color})"></i>${s.label} <em>${fmtN(s.key === "bad" ? bad : T[s.key] || 0)}</em></span>`).join("") : ""}</div>
      <div class="chart-p" data-keep><div id="cTraffic"></div></div>
    </section>
    <div class="cols wide even fold1" data-key="now2">
      ${card("Just stopped", `<div class="rows" style="min-height:300px">${justStopped()}</div>`, { sub: "newest first", right: '<a class="btn sm quiet" href="#/log">Live log</a>' })}
      ${card("What they're after", cats.length ? `<div class="bars">${(S.catsAll ? cats : cats.slice(0, CATS)).map((c) => `<button class="bar" data-act="logf" data-k="cat" data-v="${h(c.id)}" title="${h(S.catMap.get(c.id)?.about || "")}"><span><span class="cut">${h(c.name)}</span></span><b>${fmtN(c.n)}</b>${meter((100 * c.n) / catMax)}</button>`).join("")}</div>` : empty("shield", "No attacks", `Nobody tried anything in ${SPAN_WORDS[S.span]}.`), { right: cats.length > CATS ? `<button class="btn sm quiet" data-act="cats-all">${S.catsAll ? "Fewer" : `All ${cats.length}`}</button>` : "" })}
    </div>
    ${card("Attacks over time", '<div class="heat-p" data-keep><div id="cHeat"></div></div><div id="heat0"></div>', { key: "heat", sub: "a row for each thing they tried", right: '<button class="btn sm quiet" data-act="heat-all" id="heatAll" hidden></button>' })}
    <div class="cols wide even fold1" data-key="who">
      ${card("Busiest strangers", o.tops.ips.length ? `<div class="tw"><table><thead><tr><th>Address</th><th class="hide-s">Network</th><th class="num">Requests</th><th class="num">Patterns</th><th></th></tr></thead><tbody>${o.tops.ips.slice(0, 9).map((p) => `<tr class="press" data-key="${h(p.ip)}" data-act="ip" data-ip="${h(p.ip)}"><td>${ipLink(p.ip, p.cc)}</td><td class="hide-s"><span class="cut" style="display:block;max-width:220px">${h(p.org ? netName(p.org) : "–")}</span></td><td class="num">${fmtN(p.n)}</td><td class="num">${p.sigs || "–"}</td><td style="text-align:right">${p.banned ? tag("banned", "vio") : p.dc ? tag("hosting") : ""}</td></tr>`).join("")}</tbody></table></div>` : empty("users", "Nobody yet"))}
      ${card("From where", rows.length ? `<div class="bars">${rows.map((r) => `<div class="bar" data-key="${h(r.cc || r.asn || r.org)}"><span>${S.where === "nets" ? `<span class="cut">${h(netName(r.org))}</span>${r.dc ? tag("hosting") : ""}` : `${flag(r.cc)}<span class="cut">${h(country(r.cc))}</span>`}</span><b>${fmtN(r.n)}</b>${meter((100 * r.n) / rowMax)}</div>`).join("")}</div>` : empty("globe", "Nobody yet"), { right: seg("where", S.where, [["nets", "Networks"], ["lands", "Countries"]]) })}
    </div>
    ${card("What Bulwark did", o.actions.length ? `<div class="rows tall">${o.actions.slice(0, 30).map(actionRow).join("")}</div>` : empty("shield", "Nothing yet", "Bans and everything else it does on its own show up here."), { key: "did", sub: "bans, and what it let go" })}`);
  if (!charts.traffic || !document.contains(charts.traffic.el)) { drop(); charts.traffic = new TimeChart($("#cTraffic"), { height: 250 }); }
  charts.traffic.set(S.series, M.series);
  drawHeat();
}
function justStopped() {
  const L = (S.recent || []).slice(0, 8);
  if (!L.length) return empty("shield", "Nothing stopped lately", "When something is, it shows up here within seconds.");
  return L.map((e) => `<div class="row press" data-key="${e.id}" data-act="req" data-id="${e.id}" role="button" tabindex="0"><div class="lr-dec js-dec">${decPill(e.dec)}</div>
    <div class="row-t"><b>${h(e.sig ? sigName(e.sig) : whyShort(e))}</b><span class="mono">${h(e.path || "/")}</span></div><div class="row-e hide-s"><div><div>${ipLink(e.ip, e.cc)}</div><div>${ago(e.t)}</div></div></div></div>`).join("");
}
const whyShort = (e) => { const w = String(e.why || ""); return /blocklist|list:/i.test(w) || e.lists?.length ? "Known from a blocklist" : /^banned/i.test(w) ? "Banned before" : w ? w[0].toUpperCase() + w.slice(1) : DEC[e.dec]?.[1] || "Stopped"; };
function actionRow(a) {
  const bad = a.act.startsWith("banned"), ok = /^(lifted|unbanned|trusted|allowed)/.test(a.act);
  return `<div class="row press" data-key="${a.t}-${h(a.ip)}" data-act="ip" data-ip="${h(a.ip)}" role="button" tabindex="0"><span class="tile ${bad ? "vio" : ok ? "ok" : ""}">${ICONS[bad ? "ban" : ok ? "check" : "shield"]}</span>
    <div class="row-t"><b>${h(a.act[0].toUpperCase() + a.act.slice(1))} <span class="mono" style="font-weight:500">${h(a.ip)}</span></b><span title="${h(a.why)}">${h(a.why)}</span></div><div class="row-e">${flag(a.cc)} ${ago(a.t)}</div></div>`;
}
export function drawHeat() {
  const el = $("#cHeat"); if (!el || !S.series) return;
  const seen = new Map();
  for (const p of S.series.points) for (const [id, n] of Object.entries(p.sig || {})) seen.set(id, (seen.get(id) || 0) + n);
  const sigs = S.sigs.filter((s) => seen.has(s.id)).sort((a, b) => b.score - a.score || seen.get(b.id) - seen.get(a.id)), TOP = 10, more = $("#heatAll");
  if (more) { more.hidden = sigs.length <= TOP; more.textContent = S.heatAll ? "Top 10" : `All ${sigs.length}`; }
  el.parentElement.hidden = !sigs.length;
  paint($("#heat0"), sigs.length ? "" : empty("wave", "No attacks in this window", "When they come, each kind gets a row here."));
  if (!sigs.length) return;
  if (!charts.heat || charts.heat.el !== el) charts.heat = new Heatmap(el, { onPick: (r) => { S.logF = { ...S.logF, sig: r.id }; location.hash = "#/log"; } });
  charts.heat.set(S.series, S.heatAll ? sigs : sigs.slice(0, TOP));
}
export const overview = {
  title: "Overview", load: loadOverview, render: renderOverview, leave: drop, ready: () => !!(S.ov && S.series), every: 15e3,
  acts: {
    async span(el) { keep("span", el.dataset.v); for (const b of el.parentElement.children) b.setAttribute("aria-selected", b === el); await loadOverview(); renderOverview(); },
    metric(el) { keep("metric", el.dataset.v); renderOverview(); },
    where(el) { S.where = el.dataset.v; renderOverview(); },
    "cats-all"() { S.catsAll = !S.catsAll; renderOverview(); },
    "heat-all"() { S.heatAll = !S.heatAll; drawHeat(); },
  },
};

// ------------------------------------------------------------------ the live log
const PAGE = 200;
async function loadLog(more) {
  const f = Object.fromEntries(Object.entries(S.logF).filter(([, v]) => v));
  if (more && S.logs?.length) f.before = S.logs.at(-1).id;
  const r = await api(`logs?${new URLSearchParams({ ...f, limit: PAGE })}`);
  S.logs = more ? [...S.logs, ...r.logs] : r.logs;
  S.logEnd = r.logs.length < PAGE;
  return r.logs;
}
export const logMatches = (e) => { const f = S.logF;
  if (f.dec && (f.dec === "bad" ? e.dec === "pass" : e.dec !== f.dec)) return false;
  if (f.sig && (f.sig === "any" ? !e.sig : e.sig !== f.sig)) return false;
  if (f.cat && (e.cat || sigOf(e.sig)?.cat) !== f.cat) return false;
  if ((f.ip && e.ip !== f.ip) || (f.host && e.host !== f.host)) return false;
  return !f.q || `${e.ip} ${e.host} ${e.path} ${e.ua} ${e.why || ""} ${e.org || ""} ${e.trace || ""}`.toLowerCase().includes(f.q.toLowerCase()); };
const dayOf = (t) => { const d = new Date(t).toDateString(); return d === new Date().toDateString() ? "Today" : d === new Date(Date.now() - 864e5).toDateString() ? "Yesterday" : new Date(t).toLocaleDateString([], { weekday: "long", month: "long", day: "numeric" }); };
const logRow = (e, fresh) => `<div class="lr${fresh ? " fresh" : ""}${S.reqOpen === e.id ? " on" : ""}" data-key="${e.id}" data-act="req" data-id="${e.id}" role="button" tabindex="0">
  <div class="lr-t">${clock(e.t)}</div><div class="lr-dec">${decPill(e.dec)}</div>
  <div class="lr-w">${ipLink(e.ip, e.cc)}<div class="lr-s">${e.dev ? `<span class="tone-ok">${h(devName(e.dev))}</span>` : e.auth ? '<span class="tone-ok">You, signed in</span>' : h(e.org ? netName(e.org) : country(e.cc) || "")}</div></div>
  <div class="lr-r"><div class="lr-p" title="${h(e.path)}"><em>${h(e.m)}</em> ${h(e.path)}</div><div class="lr-s">${h(shortHost(e.host))}${e.sig ? ` · ${h(sigName(e.sig))}` : ""}</div></div>
  <div class="lr-e"><b class="s${String(e.st || 0)[0]}">${e.st || "–"}</b>${e.ms ? `<span> · ${Math.round(e.ms)} ms</span>` : ""}</div></div>`;
const logRows = (rows, prev = "") => rows.map((e) => { const d = dayOf(e.t), hd = d !== prev ? `<div class="lr-day" data-day="${h(d)}">${h(d)}</div>` : ""; prev = d; return hd + logRow(e); }).join("");
const filtered = () => Object.values(S.logF).some(Boolean);
const moreRow = () => S.logEnd ? `That's everything${filtered() ? " that matches" : " that's kept"}, ${many(S.logs.length, "request")}.` : `<button class="btn sm" data-act="logmore">Load older</button> ${fmtN(S.logs.length)} shown`;
const DECS = [["", "Everything"], ["bad", "Stopped"], ["ban", "Banned"], ["pass", "Let through"]];
function renderLog() {
  const f = S.logF, chip = (k, label) => f[k] ? `<span class="chip" data-key="${k}">${h(label)}<button data-act="logf" data-k="${k}" data-v="" aria-label="Remove this filter">${ICONS.close}</button></span>` : "";
  const chips = chip("ip", f.ip) + chip("host", f.host) + chip("cat", catName(f.cat)) + chip("sig", f.sig === "any" ? "Any attack" : sigName(f.sig));
  paint(app, `
    ${head("Live log", "Every request, who sent it, and what Bulwark did about it. Click one for the whole story.", `<button class="btn" data-act="pause">${ic(S.paused ? "play" : "pause")}${S.paused ? "Resume" : "Pause"}</button>`)}
    <div class="logbar" data-key="bar"><label class="q">${ic("search")}<input class="input" id="lq" placeholder="Address, path, network, browser or trace ID" value="${h(f.q)}" autocomplete="off" spellcheck="false" aria-label="Search the log"></label>
      ${seg("logdec", DECS.some(([v]) => v === f.dec) ? f.dec : "bad", DECS)}
      ${pick("m-cat", f.cat ? catName(f.cat) : "Category", { on: !!f.cat })}${pick("m-sig", f.sig ? (f.sig === "any" ? "Any attack" : sigName(f.sig)) : "Pattern", { on: !!f.sig })}</div>
    ${chips ? `<div class="chips" data-key="chips">${chips}<button class="btn sm quiet" data-act="logclear">Clear all</button></div>` : ""}
    <section class="card log" data-key="log"><div class="log-s" id="logS">${S.logs.length ? `<div id="logBody">${logRows(S.logs)}</div><div class="log-more" id="logMore">${moreRow()}</div>` : empty("list", Object.values(S.logF).some(Boolean) ? "Nothing matches" : "Nothing yet", filtered() ? "Try fewer filters." : "The first request shows up here the moment it comes in.")}</div></section>`);
}
// one more line on top: only that line is drawn, and what you're reading stays where it is
let waiting = [], raf = 0;
export function logLive(e) {
  if (S.view !== "log" || S.paused || !S.logs || !logMatches(e)) return;
  waiting.push(e);
  raf ||= requestAnimationFrame(() => {
    raf = 0; const got = waiting; waiting = [];
    const body = $("#logBody"), sc = $("#logS");
    S.logs.unshift(...[...got].reverse());
    if (S.logs.length > 4000) S.logs.length = 4000;
    if (!body) { renderLog(); return; }
    const top = sc.scrollTop, tall = sc.scrollHeight;
    for (const x of got) { const d = dayOf(x.t), first = body.firstElementChild; if (first?.dataset.day === d) first.insertAdjacentHTML("afterend", logRow(x, true)); else body.insertAdjacentHTML("afterbegin", logRows([x])); }
    while (body.children.length > 4100) body.lastElementChild.remove();
    if (top > 8) { sc.scrollTop = top + sc.scrollHeight - tall; S.unread = (S.unread || 0) + got.length; newPill(); }
  });
}
function newPill() {
  let b = $(".log-new"); if (!S.unread) { b?.remove(); return; }
  if (!b) { b = document.createElement("button"); b.className = "log-new"; b.dataset.act = "logtop"; $(".log")?.append(b); }
  b.innerHTML = `${ic("up")}${fmtN(S.unread)} new`;
}
document.addEventListener("scroll", (e) => { if (e.target.id === "logS" && e.target.scrollTop < 8 && S.unread) { S.unread = 0; newPill(); } }, true);
async function refilter() { S.unread = 0; newPill(); await loadLog(); renderLog(); const s = $("#logS"); if (s) s.scrollTop = 0; }
let qT;
document.addEventListener("input", (e) => { if (e.target.id !== "lq") return; clearTimeout(qT); qT = setTimeout(() => { S.logF.q = e.target.value.trim(); refilter().catch((x) => toast(x.message, "bad")); }, 280); });
export const log = {
  title: "Live log", load: () => loadLog(), render: renderLog, ready: () => false, leave() { S.unread = 0; },
  acts: {
    async logf(el) { S.logF[el.dataset.k] = el.dataset.v; S.closeDrawer(); if (S.view === "log") await refilter(); else location.hash = "#/log"; },
    async logonly(el) { S.logF = { dec: "", sig: "", cat: "", q: "", ip: "", host: "", [el.dataset.k]: el.dataset.v }; S.closeDrawer(); if (S.view === "log") await refilter(); else location.hash = "#/log"; },
    async logclear() { S.logF = { dec: S.logF.dec, sig: "", cat: "", q: "", ip: "", host: "" }; const q = $("#lq"); if (q) q.value = ""; await refilter(); },
    async logdec(el) { S.logF.dec = el.dataset.v; for (const b of el.parentElement.children) b.setAttribute("aria-selected", b === el); await refilter(); },
    "m-cat"(el) { menu(el, [{ label: "Any category", v: "", on: !S.logF.cat }, ...S.cats.map((c) => ({ label: c.name, v: c.id, on: S.logF.cat === c.id }))], (x) => { S.logF.cat = x.v; refilter().catch((e) => toast(e.message, "bad")); }, { search: "Find a category", width: 300 }); },
    "m-sig"(el) { menu(el, [{ label: "Any pattern, or none", v: "", on: !S.logF.sig }, { label: "Any attack", v: "any", on: S.logF.sig === "any" }, ...S.sigs.map((s) => ({ label: s.name, note: s.cve || "", v: s.id, on: S.logF.sig === s.id }))], (x) => { S.logF.sig = x.v; refilter().catch((e) => toast(e.message, "bad")); }, { search: "Find a pattern or a CVE", width: 330 }); },
    async pause() { S.paused = !S.paused; if (!S.paused) await refilter(); else renderLog(); },
    logtop() { $("#logS")?.scrollTo({ top: 0, behavior: "smooth" }); },
    async logmore(el) {
      el.disabled = true; el.innerHTML = `${spin} Loading`;
      const n = S.logs.length, last = S.logs.at(-1); await loadLog(true);
      $("#logBody")?.insertAdjacentHTML("beforeend", logRows(S.logs.slice(n), last ? dayOf(last.t) : "")); const m = $("#logMore"); if (m) m.innerHTML = moreRow();
    },
  },
};
