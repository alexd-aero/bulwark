// Waves (many addresses moving together) and Patterns (who tried what).
import { $, h, cap, ago, fmtN, many, netName, SPAN_WORDS, ICONS, tag, seg, stat, strip, empty, card, head, meter, spin, paint, dialog, toast } from "./ui.js?v=3.1.0";
import { S, api, post, catOf, catName, ipLink, SEV } from "./state.js?v=3.1.0";
import { Workflow } from "./graph.js?v=3.1.0";

const app = $("#app");
const KIND = { campaign: ["users", "One attack, many addresses"], network: ["server", "One network"], surge: ["wave", "More traffic than usual"], discovery: ["eye", "A name was found"] };
const tone = (sev) => SEV[sev]?.[0] || "";
const RANK = { critical: 0, warn: 1, info: 2 };

// One crowd raises up to three alerts: its /24, its /16 and its network. The same
// addresses, so it's shown once, under the name of whoever they belong to.
const bits = (x) => Number(/\/(\d+)$/.exec(x.network || "")?.[1] || 99);            // 99: a whole network, by name
export function crowds(alerts) {
  const out = [], nets = [];
  for (const a of alerts) if (a.kind !== "network" || !a.members?.length) out.push({ all: [a] });
  for (const a of alerts.filter((x) => x.kind === "network" && x.members?.length).sort((x, y) => bits(y) - bits(x))) {
    const g = nets.find((n) => { const [x, y] = [n.all[0].members, a.members]; if (!n.all[0].open !== !a.open || Math.max(x.length, y.length) > 1.34 * Math.min(x.length, y.length)) return false; const has = new Set(x); return y.filter((ip) => has.has(ip)).length >= 0.8 * Math.min(x.length, y.length); });
    if (g) g.all.push(a); else nets.push({ all: [a] });
  }
  return [...out, ...nets].map(({ all }) => {
    const who = all[0], net = all.find((x) => bits(x) < 99);
    return { ...who, ids: all.map((x) => x.id), range: net && net !== who ? net.network : "", sev: [...all].sort((x, y) => RANK[x.sev] - RANK[y.sev])[0].sev, first: Math.min(...all.map((x) => x.first)), last: Math.max(...all.map((x) => x.last)) };
  }).sort((x, y) => y.last - x.last);
}
export function words(a) {
  if (a.kind === "network") { const as = / \(AS\d+\)$/.exec(a.network || ""), n = a.members?.length || 0; return [`${many(n, "address", "addresses")} from ${as ? netName(a.network.slice(0, as.index)) : a.network} ${n === 1 ? "is" : "are"} probing`, a.range ? `In ${a.range}, within half an hour.` : "Within half an hour."]; }
  return [cap(a.title.replace(/^Campaign: /, "")), cap(a.detail)];
}

// ------------------------------------------------------------------ waves
export function waveRow(a, { brief = false } = {}) {
  const [icon, kind] = KIND[a.kind] || ["alert", a.kind], [title, detail] = words(a), fc = a.forecast, M = a.members || [];
  return `<article class="wv" data-key="${h(a.id)}"><span class="tile ${tone(a.sev)}">${ICONS[icon]}</span>
    <div><h4>${h(title)}</h4><p>${h(detail)}</p>
      <div class="wv-f"><span class="${a.sev === "critical" ? "tone-bad" : a.sev === "warn" ? "tone-warn" : ""}">${h(SEV[a.sev]?.[1] || a.sev)}</span>${brief ? "" : `<span>${h(kind)}</span>`}<span>${a.open ? `Started ${ago(a.first)}, last seen ${ago(a.last)}` : `Ended ${ago(a.closed || a.last)}`}</span>${fc && a.open ? `<span>About <b>${many(fc.nextHour, "more address", "more addresses")}</b> in the next hour, ${h(fc.trend)}</span>` : ""}</div>
      ${!brief && M.length ? `<div class="wv-m">${M.slice(0, 24).map((ip) => `<button data-act="ip" data-ip="${h(ip)}">${h(ip)}</button>`).join("")}${M.length > 24 ? `<button data-act="wavewho" data-id="${h(a.id)}">All ${fmtN(M.length)}</button>` : ""}</div>` : ""}</div>
    ${brief ? '<a class="btn sm" href="#/waves">Look closer</a>' : a.open ? `<button class="btn sm" data-act="dismiss" data-id="${h((a.ids || [a.id]).join(" "))}">Dismiss</button>` : ""}</article>`;
}
function renderWaves() {
  const A = S.alerts, all = crowds(A.alerts), open = all.filter((a) => a.open).sort((a, b) => RANK[a.sev] - RANK[b.sev]), real = open.filter((a) => a.sev !== "info"), closed = all.filter((a) => !a.open), b = A.baseline || {}, strict = A.strictUntil > Date.now();
  const usual = (x) => x ? `give or take ${Math.sqrt(x.var).toFixed(1)}, from ${x.n >= 120 ? many(Math.round(x.n / 60), "hour") : many(x.n, "minute")}` : "still learning";
  const max = S.wavesAll ? 200 : 8;
  paint(app, `
    ${head("Waves", "Many addresses moving together: far more traffic than usual, one attack from many places, one network probing, or scanners finding a new name of yours.")}
    ${strip([stat("Open now", real.length, open.length > real.length ? `${fmtN(open.length - real.length)} more may be forming` : `${many(all.length, "wave")} on record`, open.some((a) => a.sev === "critical") ? "bad" : open.some((a) => a.sev === "warn") ? "warn" : ""),
      stat("Strict mode", strict ? "On" : "Off", strict ? `a first attack bans, until ${new Date(A.strictUntil).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}` : "turns on during a critical wave", strict ? "warn" : ""),
      stat("New addresses, usually", b.newIp ? `${b.newIp.mean.toFixed(1)}<small>a minute</small>` : "–", usual(b.newIp)), stat("Attacks, usually", b.attacks ? `${b.attacks.mean.toFixed(1)}<small>a minute</small>` : "–", usual(b.attacks))])}
    ${card("Happening now", open.length ? open.map((a) => waveRow(a)).join("") : empty("shield", "No wave right now", "Bulwark compares every minute with what's usual here, and speaks up when something isn't."), { key: "open" })}
    ${closed.length ? card("Earlier", `<div>${closed.slice(0, max).map((a) => waveRow(a)).join("")}</div>`, { key: "closed", sub: many(closed.length, "wave"), foot: closed.length > 8 ? `<span class="grow">${S.wavesAll ? "" : `${fmtN(closed.length - 8)} older`}</span><button class="btn sm" data-act="wavesall">${S.wavesAll ? "Show fewer" : "Show all"}</button>` : "" }) : ""}`);
}
export const waves = {
  title: "Waves", group: "Threats", load: async () => { S.alerts = await api("alerts"); }, render: renderWaves, ready: () => !!S.alerts, every: 15e3,
  acts: {
    async dismiss(el) { el.disabled = true; for (const id of el.dataset.id.split(" ")) S.alerts = { ...S.alerts, ...(await post("alerts/close", { id })) }; renderWaves(); toast("Dismissed"); },
    wavesall() { S.wavesAll = !S.wavesAll; renderWaves(); },
    wavewho(el) { const a = S.alerts?.alerts.find((x) => x.id === el.dataset.id); if (a) dialog({ title: words(a)[0], text: many(a.members.length, "address", "addresses"), ok: "", body: `<div class="wv-m" style="max-height:50dvh;overflow:auto">${a.members.map((ip) => `<button type="button" data-x data-act="ip" data-ip="${h(ip)}">${h(ip)}</button>`).join("")}</div>` }); },
  },
};

// ------------------------------------------------------------------ patterns
let flow = null;
const pct = (a, b) => (b ? Math.round((100 * a) / b) : 0);
const runs = (id) => { const k = /\|([a-z0-9 ._-]+)$/i.exec(id)?.[1]; return k ? (k === "none" ? ", with no browser name" : `, all using ${h(k)}`) : ""; };      // what the machines of a campaign call themselves
async function loadPatterns() { S.pat = await api(`patterns?span=${S.gspan}`); }
function renderPatterns() {
  const d = S.pat, T = d.totals, sort = S.patSort || "ips", maxIps = Math.max(1, ...d.sigs.map((x) => x.ips));
  const sigs = [...d.sigs].sort((a, b) => b[sort] - a[sort]), shown = S.patAll ? sigs : sigs.slice(0, 12), cats = d.cats || [], catMax = Math.max(1, ...cats.map((c) => c.ips));
  const th = (k, l) => `<th class="num"><button data-act="patsort" data-v="${k}" style="${sort === k ? "color:var(--t1)" : ""}">${l}${sort === k ? " ↓" : ""}</button></th>`;
  paint(app, `
    ${head("Patterns", "Every stranger that attacked: where they came from, what they tried, and what Bulwark did.", seg("gspan", S.gspan, ["1h", "6h", "24h", "7d", "30d"]))}
    ${!T.ips ? `<section class="card" data-key="none">${empty("shield", "Nothing hostile", `Nobody tried anything in ${SPAN_WORDS[S.gspan]}. Pick a longer time above.`)}</section>` : `
    ${strip([stat("Hostile addresses", fmtN(T.ips), T.known ? `${fmtN(T.known)} ${T.known === 1 ? "was" : "were"} known bad already` : "all of them tried something"), stat("Banned", fmtN(T.banned), `${pct(T.banned, T.ips)}% of them`), stat("Attack requests", fmtN(T.requests), `${many(T.sigs, "pattern")}`), stat("Networks", fmtN(T.nets), T.campaigns ? `${many(T.campaigns, "campaign")} among them` : "no campaign among them")])}
    ${card("From where, to what, to what end", '<div id="flow" data-keep></div>', { key: "flow", cls: "flowcard", sub: "a thicker line is more addresses", right: '<button class="btn sm quiet hide-s" data-act="flowfull">Full screen</button>' })}
    <div class="cols wide fold1" data-key="two">
      ${card("Every pattern", d.sigs.length ? `<div class="tw"><table><thead><tr><th>What they tried</th>${th("ips", "Addresses")}${th("requests", "Requests").replace("num", "num hide-l")}${th("banned", "Banned")}<th class="hide-l">Last</th></tr></thead><tbody>${shown.map((x) => `<tr class="press" data-key="${h(x.id)}" data-act="patpick" data-id="${h(x.id)}"><td><b style="font-weight:550">${h(cap(x.name))}</b><span class="sub">${h(catName(x.cat))}${x.cve ? ` · ${h(x.cve)}` : ""}${x.score === 3 ? "" : " · a probe"}</span></td><td class="num" style="min-width:104px">${fmtN(x.ips)}<span style="display:block;margin-top:5px">${meter((100 * x.ips) / maxIps)}</span></td><td class="num hide-l">${fmtN(x.requests)}</td><td class="num">${x.banned ? `${pct(x.banned, x.ips)}%` : "–"}</td><td class="hide-l faint nowrap">${ago(x.last)}</td></tr>`).join("")}</tbody></table></div>`
        : empty("list", "No attack patterns", `The ${fmtN(T.known)} hostile addresses were stopped for who they are, before they tried anything.`), { sub: many(d.sigs.length, "pattern"), foot: sigs.length > 12 ? `<span class="grow">${S.patAll ? "" : `${sigs.length - 12} more`}</span><button class="btn sm" data-act="patall">${S.patAll ? "Show fewer" : "Show all"}</button>` : "" })}
      <div>${card("By kind", `<div class="bars">${cats.map((c) => `<button class="bar" data-key="${h(c.id)}" data-act="patpick" data-id="cat:${h(c.id)}"><span><span class="cut">${h(c.name)}</span></span><b>${fmtN(c.ips)}</b>${meter((100 * c.ips) / catMax)}</button>`).join("")}</div>`, { sub: "addresses" })}
        ${card("Campaigns", d.waves.length ? `<div class="rows">${d.waves.map((w) => `<button class="row" data-key="${h(w.id)}" data-act="patpick" data-id="${h(w.id)}"><span class="tile ${tone(w.sev)}">${ICONS.users}</span><span class="row-t"><b title="${h(w.sigs?.join(", ") || "")}">${h(w.sigs?.length ? w.sigs.map(cap).join(" → ") : w.title)}</b><span>${many(w.members, "address", "addresses")}${runs(w.id)}, ${fmtN(w.banned)} banned · ${w.open ? "going on" : ago(w.last)}</span></span></button>`).join("")}</div>` : empty("users", "None", "A campaign is many addresses doing the same thing at once."))}</div>
    </div>`}`);
  const el = $("#flow");
  if (el && (!flow || flow.el !== el || flow.data !== d.flow)) {
    if (!flow || flow.el !== el) { flow?.destroy(); flow = new Workflow(el, { span: S.gspan, cat: (id) => catOf(id), onIp: (ip) => S.openIp(ip), onLog: (sig) => { S.logF = { ...S.logF, sig }; location.hash = "#/log"; },
      who: async (id) => (await api(`patterns/who?span=${S.gspan}&id=${encodeURIComponent(id)}`)).ips }); }
    flow.data = d.flow; flow.set(d.flow, { span: S.gspan });
  }
}
// a category, a campaign or a folded pattern: the addresses behind it
async function openWho(id) {
  const d = S.pat, any = [...d.sigs, ...d.flow.nets, ...d.flow.sigs, ...d.waves].find((x) => x.id === id) || {}, isCat = id.startsWith("cat:");
  const title = isCat ? catName(id.slice(4)) : any.title || any.org || any.name || id, k = isCat ? "cat" : id.startsWith("sig:") && id !== "sig:none" && !id.startsWith("sig:other") ? "sig" : "";
  dialog({ title, text: isCat ? catOf(id.slice(4))?.about || "" : "", wide: true, ok: "", foot: k ? `<button type="button" class="btn" data-x data-act="logonly" data-k="${k}" data-v="${h(id.slice(4))}">Its requests in the log</button>` : "", body: `<div class="dlg-list" id="who"><div class="empty">${spin}</div></div>` });
  const box = $("#who", dialog.last);
  try {
    const { ips } = await api(`patterns/who?span=${S.gspan}&id=${encodeURIComponent(id)}`);
    box.innerHTML = ips.length ? ips.map((x) => `<button type="button" class="row" data-x data-act="ip" data-ip="${h(x.ip)}"><span class="row-t"><b>${ipLink(x.ip, x.cc)}</b><span>${h(x.org ? netName(x.org) : "Unknown network")}${x.dc ? " · hosting" : ""}</span></span><span class="row-e">${x.banned ? tag("banned", "vio") : ""}${many(x.n, "request")}</span></button>`).join("") : empty("users", "Nobody in this window");
  } catch (e) { box.innerHTML = empty("alert", "Couldn't find them", h(e.message)); }
}
export const patterns = {
  title: "Patterns", group: "Threats", load: loadPatterns, render: renderPatterns, ready: () => !!S.pat, leave() { flow?.destroy(); flow = null; },
  acts: {
    async gspan(el) { S.gspan = el.dataset.v; for (const b of el.parentElement.children) b.setAttribute("aria-selected", b === el); await loadPatterns(); renderPatterns(); },
    patsort(el) { S.patSort = el.dataset.v; renderPatterns(); }, patall() { S.patAll = !S.patAll; renderPatterns(); }, flowfull() { flow?.toggleFull(); },
    patpick(el) { const id = el.dataset.id; if (flow?.has(id)) { flow.select({ node: id }, { toggle: false }); $("#flow").scrollIntoView({ behavior: "smooth", block: "center" }); } else openWho(id); },
  },
};
