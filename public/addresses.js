// Everything about an address: the banned ones, your devices, the look-up page, and
// the drawer that opens over any page for one address or one request.
import { $, $$, h, ago, when, date, clock, fmtN, fmtB, many, netName, country, flag, ic, ICONS, decPill, DEC, tag, seg, pick, stat, strip, empty, card, head, spin, paint, menu, dialog, toast, copy, isIp } from "./ui.js?v=3.1.0";
import { S, api, post, underHost, sigOf, sigName, catName, devName, stopped, shortHost, ipLink, cveLink, SEV } from "./state.js?v=3.1.0";
import { crowds, words } from "./threats.js?v=3.1.0";
import { srcSummary, srcVerdict, mapLink } from "./sources.js?v=3.1.0";

const app = $("#app");
const ASKED = {                                            // the sources in plain words
  ptr: "The name behind the address, and whether it really leads back there", cymru: "Which network it belongs to, and since when", rdap: "Who it's registered to, and where to complain", ripestat: "The network, where it is, and whether its route is genuine",
  internetdb: "Open ports, what runs on them, and known holes", greynoise: "Does it scan the whole internet? Is it a known service?", otx: "Threat reports that name it", abuseipdb: "Reports from other people, with their comments", dnsbl: "Spamhaus, SpamCop, DroneBL and five more spam lists",
  tor: "Is it a way out of Tor?", sfs: "Forum and sign-up spam", ipinfo: "City, name and network", ipwhois: "City and provider, to compare with the others",
};
const LEVEL = { malicious: ["bad", "Malicious", "--c-block"], suspicious: ["warn", "Suspicious", "--c-drop"], notice: ["", "Worth a look", "--c-check"], clean: ["ok", "Clean", "--ok"], yours: ["ok", "Yours", "--ok"] };

// ------------------------------------------------------------------ banned
const SRC = { list: "A blocklist", payload: "An attack", lookup: "A look-up", manual: "You", campaign: "A campaign" };
async function loadBl() { S.bl = await api("blocklist"); S.blAt = S.bl.now; }
const banFilter = (b) => (!S.blSrc || b.source === S.blSrc) && (!S.blQ || `${b.ip} ${b.reason} ${b.org || ""} ${b.country || ""}`.toLowerCase().includes(S.blQ.toLowerCase()));
function renderBl() {
  const B = S.bl, tab = S.blTab, rows = B.bans.filter(banFilter).sort((a, b) => b.at - a.at), show = rows.slice(0, S.blMax), day = Date.now() - 864e5;
  const banRow = (b) => `<tr class="press${b.fresh ? " fresh" : ""}" data-key="${h(b.ip)}" data-act="ip" data-ip="${h(b.ip)}"><td>${ipLink(b.ip, b.country)}<span class="sub cut" style="max-width:210px">${h(b.org ? netName(b.org) : country(b.country) || "")}</span></td>
    <td class="hide-s"><span class="cut cap why-t" title="${h(b.reason)}">${h(b.reason)}</span><span class="sub">by ${h((SRC[b.source] || b.source || "").replace(/^[AY]/, (c) => c.toLowerCase()))}</span></td>
    <td class="nowrap hide-m">${ago(b.at)}<span class="sub">${b.until ? `until ${date(b.until)}` : "for good"}</span></td><td class="num hide-m">${fmtN(b.hits || 0)}</td><td class="hide-l">${b.reported ? tag("Reported", "ok") : b.waiting ? tag("Waiting", "", "Goes out once a list is set up (Reporting)") : ""}</td>
    <td style="text-align:right"><button class="btn sm" data-act="unban" data-ip="${h(b.ip)}">Unban</button></td></tr>`;
  const simple = (list, what, btn) => list.length ? `<div class="rows">${list.slice(0, 200).map((a) => `<div class="row press" data-key="${h(a.ip)}" data-act="ip" data-ip="${h(a.ip)}" role="button" tabindex="0"><div class="row-t"><b>${ipLink(a.ip)}</b><span>${what} ${ago(a.at)}</span></div>${btn ? `<button class="btn sm" data-act="disallow" data-ip="${h(a.ip)}">Remove</button>` : ""}</div>`).join("")}</div>` : btn ? empty("check", "Nobody on it", "An address you allow is never checked, counted or banned.") : empty("device", "Nobody yet", "Addresses you sign in from show up here.");
  paint(app, `
    ${head("Banned", "Turned away everywhere: every tunnel and the dashboard.", `<button class="btn" data-act="m-export" aria-haspopup="menu">${ic("download")}Export</button><button class="btn main" data-act="banask">${ic("ban")}Ban an address</button>`)}
    ${strip([stat("Banned now", fmtN(B.bans.length), `${many(B.bans.filter((b) => b.at > day).length, "new one")} in the last day`), stat("Requests turned away", fmtN(B.bans.reduce((a, b) => a + (b.hits || 0), 0)), "from addresses banned right now"), stat("Reported", fmtN(B.bans.filter((b) => b.reported).length), "to the public blocklists"), stat("Never banned", fmtN(B.allow.length + B.trusted.length), `${fmtN(B.allow.length)} allowed by you, ${fmtN(B.trusted.length)} yours`)])}
    <div class="logbar" data-key="bar" style="margin-top:20px">${seg("bltab", tab, [["bans", "Banned"], ["allow", "Always allowed"], ["mine", "Yours"]])}<span class="grow"></span>${tab === "bans" ? `<label class="q" style="flex-shrink:1;flex-grow:0;width:300px">${ic("search")}<input class="input" id="blQ" placeholder="Address, reason or network" value="${h(S.blQ)}" autocomplete="off" spellcheck="false" aria-label="Search the banned"></label>${pick("m-src", S.blSrc ? SRC[S.blSrc] || S.blSrc : "Banned by", { on: !!S.blSrc })}` : tab === "allow" ? `<button class="btn" data-act="allowask">${ic("plus")}Allow an address</button>` : ""}</div>
    <section class="card" data-key="t-${tab}" style="margin-top:0">${tab === "bans" ? (rows.length ? `<div class="tw"><table><thead><tr><th>Address</th><th class="hide-s">Why</th><th class="hide-m">Since</th><th class="num hide-m">Turned away</th><th class="hide-l"></th><th></th></tr></thead><tbody>${show.map(banRow).join("")}</tbody></table></div>${rows.length > show.length ? `<div class="cf"><span class="grow">${fmtN(show.length)} of ${fmtN(rows.length)}</span><button class="btn sm" data-act="blmore">Show more</button></div>` : ""}` : empty("ban", B.bans.length ? "Nothing like that" : "Nobody is banned", B.bans.length ? "Try another search." : "The first attacker shows up here within seconds."))
      : tab === "allow" ? simple(B.allow, "allowed", true) : simple(B.trusted, "signed in", false)}</section>`);
}
// every 5 s: only the bans that weren't there yet
async function moreBans() {
  const r = await api(`blocklist?since=${S.blAt || 0}`); S.blAt = r.now;
  const known = new Set(S.bl.bans.map((b) => b.ip)), fresh = r.bans.filter((b) => !known.has(b.ip));
  if (fresh.length) { for (const b of fresh) b.fresh = true; S.bl.bans = [...fresh, ...S.bl.bans]; }
}
const askIp = (o) => dialog({ ...o, check: (v) => isIp(v.ip.trim()) ? null : { field: "ip", why: "An address looks like 203.0.113.7 or 2001:db8::7." }, fields: [{ name: "ip", label: "Address", mono: true, required: true, placeholder: "203.0.113.7" }, ...(o.fields || [])] });
export const banned = {
  title: "Banned", group: "Addresses", load: () => (S.bl ? moreBans() : loadBl()), render: renderBl, ready: () => !!S.bl, every: 5e3,
  acts: {
    bltab(el) { S.blTab = el.dataset.v; renderBl(); }, blmore() { S.blMax += 200; renderBl(); },
    "m-src"(el) { menu(el, [{ label: "Anything", v: "", on: !S.blSrc }, ...Object.entries(SRC).map(([v, label]) => ({ v, label, on: S.blSrc === v }))], (x) => { S.blSrc = x.v; renderBl(); }, { width: 200 }); },
    "m-export"(el) { menu(el, [["txt", "Plain list", "one address a line"], ["cidr", "Networks", "CIDR notation"], ["nginx", "nginx", "deny rules"], ["iptables", "iptables", "firewall rules"], ["csv", "Spreadsheet", "CSV, with reasons"], ["json", "JSON", "everything"]].map(([v, label, note]) => ({ v, label, note })), (x) => window.open(`api/blocklist.txt?format=${x.v}`, "_blank", "noopener"), { width: 230 }); },
    async banask() { const v = await askIp({ title: "Ban an address", text: "It's turned away everywhere from the next request on.", ok: "Ban", danger: true, fields: [{ name: "why", label: "Why", placeholder: "Optional, for you" }] }); if (v?.ip.trim()) await act("ban", v.ip.trim(), v.why.trim()); },
    async allowask() { const v = await askIp({ title: "Always let an address through", text: "It's never checked, counted or banned. Only for addresses you know.", ok: "Allow" }); if (v?.ip.trim()) await act("allow", v.ip.trim()); },
  },
};
document.addEventListener("input", (e) => { if (e.target.id === "blQ") { S.blQ = e.target.value.trim(); S.blMax = 120; renderBl(); } });

// ------------------------------------------------------------------ doing something about an address
const DID = { ban: (ip) => `${ip} is banned everywhere`, unban: (ip) => `${ip} can come back`, allow: (ip) => `${ip} is always let through`, disallow: (ip) => `${ip} is checked like anyone again` };
async function act(what, ip, reason) {
  await post(`ip/${encodeURIComponent(ip)}/${what}`, reason ? { reason } : {});
  toast(DID[what](ip)); await after(ip);
}
async function after(ip) {
  if (S.view === "addresses") { await loadBl(); renderBl(); } else S.bl = null;
  if (S.ipOpen === ip) { const v = await api(`ip/${encodeURIComponent(ip)}`); if (S.ipOpen === ip) { S.ip = v; drawIp(); } }
  if (S.view === "inspect" && S.insIp === ip) runInspect(ip);
}
export const ipActs = {
  ban: (el) => act("ban", el.dataset.ip), unban: (el) => act("unban", el.dataset.ip), allow: (el) => act("allow", el.dataset.ip), disallow: (el) => act("disallow", el.dataset.ip),
  async report(el) { await report(el.dataset.ip); },
  ip(el) { openIp(el.dataset.ip); }, req(el) { openReq(Number(el.dataset.id)); }, closedrawer() { closeDrawer(); }, backreq() { const e = S.backTo; if (e) drawReq(e); },
  copy: (el) => copy(el.dataset.v),
  "m-ip"(el) {
    const ip = el.dataset.ip, v = S.ipOpen === ip ? S.ip : null, allowed = v ? v.allowed : S.ins?.here?.allowed;
    menu(el, [{ k: "log", label: "Its requests", icon: "list" }, allowed ? { k: "disallow", label: "Stop always allowing it", icon: "undo" } : { k: "allow", label: "Always let it through", icon: "check" }, { k: "report", label: "Report it", note: "to the public blocklists", icon: "send" }, { k: "copy", label: "Copy the address", icon: "copy" }, ...(S.view === "inspect" && !v ? [{ k: "json", label: "Save everything as JSON", icon: "download" }] : [])],
      async (x) => { try { if (x.k === "log") { S.logF = { dec: "", sig: "", cat: "", q: "", ip, host: "" }; closeDrawer(); if (S.view === "log") S.reload(); else location.hash = "#/log"; } else if (x.k === "copy") copy(ip); else if (x.k === "report") await report(ip); else if (x.k === "json") location.href = `api/inspect/${encodeURIComponent(ip)}/export`; else await act(x.k, ip); } catch (e) { toast(e.message, "bad"); } }, { width: 262 });
  },
};
async function report(ip) { const r = (await post(`ip/${encodeURIComponent(ip)}/report`)).report; toast(r?.queued ? "On its way to the blocklists" : r?.waiting ? "Kept. It goes out once a list is set up under Reporting" : `Not sent: ${r?.why || "there is nothing to report"}`); }

// ------------------------------------------------------------------ the drawer
const D = $("#drawer"), DI = $("#drawerIn");
let backFocus = null;
function openDrawer() { if (!D.classList.contains("on")) backFocus = document.activeElement; D.classList.add("on"); D.setAttribute("aria-hidden", "false"); $("#scrim").classList.add("on"); }
export function closeDrawer() {
  if (!D.classList.contains("on")) return;
  D.classList.remove("on"); D.setAttribute("aria-hidden", "true"); $("#scrim").classList.remove("on");
  S.ip = S.ipOpen = S.backTo = S.reqOpen = null; $$(".lr.on").forEach((x) => x.classList.remove("on"));
  if (location.hash.startsWith("#/ip/")) history.replaceState(null, "", "#/");
  backFocus?.focus?.({ preventScroll: true });
}
S.closeDrawer = closeDrawer; S.openIp = (ip) => openIp(ip);
const dhead = (title, { mono = false, extra = "" } = {}) => `<div class="dh">${S.backTo && S.ipOpen ? `<button class="ib" data-act="backreq" aria-label="Back to the request" style="margin-left:-9px">${ICONS.back}</button>` : ""}<h2 class="${mono ? "mono" : ""}">${title}</h2>${extra}<span class="grow"></span><button class="ib" data-act="closedrawer" aria-label="Close" style="margin-right:-8px">${ICONS.close}</button></div>`;
const kv = (rows, cls = "") => `<dl class="kv ${cls}">${rows.filter((r) => r && r[1] !== null && r[1] !== undefined && r[1] !== "").map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("")}</dl>`;

// one request: what happened to it, in words first
const TONE = { pass: ["ok", "check"], drop: ["warn", "drop"], block: ["bad", "ban"], ban: ["vio", "ban"], check: ["", "eye"], seen: ["", "clockI"] };
const HAPPENED = { pass: "It reached your app. There was nothing against it.", drop: "It got a plain \"not found\" and never reached your app.", block: "It was turned away and never reached your app.", ban: "It was turned away, and the address was banned.", check: "The address was looked up first, before anything was shown to it.", seen: "From before Bulwark was here: read from the host's own records." };
export function openReq(id) {
  const e = (S.logs || []).find((x) => x.id === id) || (S.recent || []).find((x) => x.id === id) || (S.ip?.logs || []).find((x) => x.id === id);
  if (e) drawReq(e);
}
function drawReq(e) {
  S.ipOpen = null; S.ip = null; S.backTo = null; S.reqOpen = e.id;
  $$(".lr.on").forEach((x) => x.classList.remove("on")); $(`.lr[data-id="${e.id}"]`)?.classList.add("on");
  const sig = sigOf(e.sig), sev = SEV[e.sev || sig?.sev], [tn, icon] = TONE[e.dec] || TONE.pass, sent = String(e.expl || "").replace(/^(dropped|blocked|banned|let through|checked first): /i, "");
  DI.innerHTML = `${dhead("Request", { extra: `<span class="faint">${when(e.t)}</span>` })}
    <div class="say"><span class="tile ${tn}">${ICONS[icon]}</span><div class="grow"><b>${h(DEC[e.dec]?.[1] || e.dec)}</b><p>${sent ? h(sent[0].toUpperCase() + sent.slice(1)) + (/[.!?]$/.test(sent) ? "" : ".") : HAPPENED[e.dec] || ""}${!sent && e.why ? ` ${h(e.why[0].toUpperCase() + e.why.slice(1))}.` : ""}</p></div></div>
    ${card("What it asked for", `<div class="cb"><div class="code">${h(e.m)} ${h(e.path)}</div><div style="height:16px"></div>${kv([["Host", `${h(e.host || "–")}${e.port ? ` <span class="faint">tunnel ${e.port}</span>` : e.main ? ' <span class="faint">the dashboard</span>' : ""}`], ["Answer", `${e.st || "none"} <span class="faint">${fmtB(e.b || 0)}${e.ms != null ? `, ${Math.round(e.ms)} ms` : ""}${e.ws ? ", a WebSocket" : ""}</span>`], ["Browser", h(e.ua) || '<span class="faint">it didn\'t say</span>'], ["Came from", h(e.ref)], ["Language", h(e.lang)], ["Way in", h([({ relay: "The relay", cloudflare: "Cloudflare", worker: "Cloudflare", direct: "Direct", serveo: "Serveo" })[e.via] || e.via, e.proto && `HTTP/${e.proto}`].filter(Boolean).join(", "))],
      ["Trace ID", e.trace ? `<span class="trace">${underHost ? `<a class="lnk" href="/__gate/trace?id=${encodeURIComponent(e.trace)}">${h(e.trace)}</a>` : h(e.trace)}<button class="ib sm" data-act="copy" data-v="${h(e.trace)}" aria-label="Copy">${ICONS.copy}</button></span>` : null], ["Cloudflare ray", h(e.ray)], ["Time", new Date(e.t).toLocaleString([], { dateStyle: "medium", timeStyle: "long" })]])}</div>`)}
    ${e.sig ? card("What Bulwark saw in it", `<div class="cb">${kv([["Pattern", `<b>${h(sigName(e.sig))}</b>`], ["Kind", h(catName(e.cat || sig?.cat))], ["How bad", sev ? `<span class="${sev[0] ? `tone-${sev[0]}` : ""}">${sev[1]}</span>${e.pts ? ` <span class="faint">${many(e.pts, "point")}, 10 is a ban</span>` : ""}` : null], ["Exploit", cveLink(e.cve || sig?.cve)], ["Because", h(e.det)], ["Also matched", e.hits?.length > 1 ? e.hits.filter((x) => x !== e.sig).map((x) => tag(h(sigName(x)))).join("") : null]])}</div>`) : ""}
    ${card("Who sent it", `<div class="rows"><button class="row" data-act="ip" data-ip="${h(e.ip)}"><span class="tile">${flag(e.cc) || ICONS.globe}</span><span class="row-t"><b class="mono" style="font-weight:500">${h(e.ip)}</b><span>${h([e.org && netName(e.org), country(e.cc)].filter(Boolean).join(", ") || "Unknown network")}</span></span>${e.dev ? tag(h(devName(e.dev)), "ok") : e.auth ? tag("You", "ok") : e.dc ? tag("hosting") : ""}${ic("right")}</button></div>${e.lists?.length || e.crowd ? `<div class="cb" style="border-top:1px solid var(--line)">${kv([["On", e.lists?.map((l) => tag(h(S.lists?.lists.find((x) => x.id === l)?.name || l), "bad")).join("")], ["Shared", e.crowd ? `About ${fmtN(e.crowd)} people use this address, so only this one was judged` : null]])}</div>` : ""}`)}
    <div class="d-acts"><button class="btn" data-act="logonly" data-k="ip" data-v="${h(e.ip)}">Everything from this address</button>${e.host ? `<button class="btn" data-act="logonly" data-k="host" data-v="${h(e.host)}">Everything to ${h(shortHost(e.host))}</button>` : ""}</div>`;
  DI.scrollTop = 0; openDrawer();
}

// one address
export async function openIp(ip) {
  const from = S.reqOpen ? [...(S.logs || []), ...(S.recent || [])].find((x) => x.id === S.reqOpen) : null;
  S.ipOpen = ip; S.ip = null; S.reqOpen = null; if (from) S.backTo = from; else if (!D.classList.contains("on")) S.backTo = null;
  DI.innerHTML = `${dhead(h(ip), { mono: true })}<div class="empty">${spin}<span style="margin-top:12px">Asking around about it</span></div>`;
  DI.scrollTop = 0; openDrawer();
  try { const v = await api(`ip/${encodeURIComponent(ip)}`); if (S.ipOpen !== ip) return; S.ip = v; drawIp(); DI.scrollTop = 0; }
  catch (e) { if (S.ipOpen === ip) DI.innerHTML = `${dhead(h(ip), { mono: true })}${empty("alert", "Couldn't look it up", h(e.message))}`; }
}
function verdictOf(v) {
  const i = v.intel || {}, w = i.verdict, b = v.ban;
  if (b) return ["vio", "ban", b.until ? `Banned until ${date(b.until)}` : "Banned for good", `${b.reason ? `${b.reason[0].toUpperCase()}${b.reason.slice(1)}. ` : ""}${b.hits ? `Turned away ${many(b.hits, "time")} since.` : ""}`];
  if (v.devices?.length) return ["ok", "device", "One of your devices", `${v.devices.map((d) => d.name).join(", ")}. Never banned by itself.`];
  if (v.own) return ["ok", "server", "This machine", "Never banned."];
  if (v.allowed) return ["ok", "check", "Always let through", "You put it on the list."];
  if (v.trusted) return ["ok", "check", "Yours", "Somebody signed in from it lately, so it's never banned by itself."];
  if (w?.level === "malicious") return ["bad", "alert", "Known for attacks", (w.why || []).join(". ")];
  if (w?.level === "suspicious") return ["warn", "alert", "Something's off", (w.why || []).join(". ")];
  return ["ok", "check", "Nothing against it", v.profile ? "It hasn't done anything wrong here, and nobody we ask has complained." : "Never seen here, and nobody we ask has complained."];
}
function drawIp() {
  const v = S.ip, p = v.profile, a = v.asn, i = v.intel || {}, o = i.owner || {}, [tn, icon, title, text] = verdictOf(v), cc = p?.cc || a?.cc || o.country;
  const src = (x, fmt) => x?.error ? `<span class="faint">didn't answer</span>` : x ? h(fmt(x.result)) : null, sigs = Object.entries(p?.sigs || {}).sort((x, y) => y[1] - x[1]);
  const facts = [["On blocklists", v.lists.length ? v.lists.map((l) => tag(h(l.name), l.strength === "strong" ? "bad" : l.strength === "weak" ? "warn" : "")).join("") : "None"],
    ["GreyNoise", src(i.sources?.greynoise, (g) => !g?.seen ? "Never seen scanning" : [g.classification, g.scanner && "scans the whole internet", g.benign && "a known service", g.name].filter(Boolean).join(", "))],
    ["Spam lists", src(i.sources?.dnsbl, (d) => { if (d?.skipped) return "Not asked"; const on = Object.entries(d || {}).filter(([, x]) => x.listed); return on.length ? on.map(([k, x]) => `${k} (${x.why.join(", ")})`).join(", ") : "None"; })], ["StopForumSpam", src(i.sources?.sfs, (x) => x?.reports ? many(x.reports, "report") : "No reports")],
    ["Open ports", src(i.sources?.shodan, (x) => !x?.seen ? "None found" : `${x.ports.join(", ") || "–"}${x.vulns ? `, ${many(x.vulns, "known hole")}` : ""}${x.tags.length ? `, ${x.tags.join(", ")}` : ""}`)], ["Tor", src(i.sources?.tor, (x) => x?.skipped ? "Not asked" : x?.exit ? "An exit" : "No")], ["Name", h(o.hostname)], ["Neighbours", `<span class="mono">${h(v.net24)}</span>`]];
  paint(DI, `${dhead(`${flag(cc)} ${h(v.ip)}`, { mono: true, extra: `<button class="ib sm" data-act="copy" data-v="${h(v.ip)}" aria-label="Copy">${ICONS.copy}</button>` })}
    <p class="d-sub">${h([a ? netName(a.name) : o.org, o.city, country(cc)].filter(Boolean).join(", ") || "Unknown network")}${a?.hosting ? ` ${tag("hosting")}` : ""}</p>
    <div class="say" style="margin-top:16px"><span class="tile ${tn}">${ICONS[icon]}</span><div class="grow"><b>${title}</b><p>${h(text)}</p></div></div>
    <div class="d-acts">${v.ban ? `<button class="btn main" data-act="unban" data-ip="${h(v.ip)}">Unban</button>` : `<button class="btn danger" data-act="ban" data-ip="${h(v.ip)}">Ban</button>`}<a class="btn" href="#/inspect/${encodeURIComponent(v.ip)}">Look it up in full</a><button class="btn" data-act="m-ip" data-ip="${h(v.ip)}" aria-haspopup="menu">More${ic("down")}</button></div>
    ${p ? strip([stat("Requests", fmtN(p.n), fmtB(p.bytes)), stat("Stopped", fmtN(stopped(p.dec)), "", stopped(p.dec) ? "bad" : ""), stat("First seen", ago(p.first).replace(" ago", ""), "ago")]) : ""}
    ${v.devices?.length ? card("Your devices on it", `<div class="rows">${v.devices.map((d) => `<a class="row" href="#/devices"><span class="tile">${ICONS.device}</span><span class="row-t"><b>${h(d.name)}</b><span>${ago(d.last)}</span></span></a>`).join("")}</div>`) : ""}
    ${v.shared ? card("A shared address", `<div class="cb muted">${v.shared.marked ? "In a network you marked as shared" : `About ${fmtN(v.shared.n || 2)} people use it`}, so each of them is judged on their own.</div>${v.clientBans?.length ? `<div class="rows" style="border-top:1px solid var(--line)">${v.clientBans.map((b) => `<div class="row"><div class="row-t"><b title="${h(b.ua || "")}">${h(b.ua || b.key)}</b><span title="${h(b.reason)}">${h(b.reason)}</span></div><div class="row-e">until ${clock(b.until)}</div></div>`).join("")}</div>` : ""}`) : ""}
    ${sigs.length ? card("What it tried", `<div class="rows">${sigs.slice(0, 8).map(([s, n]) => `<div class="row" style="min-height:52px"><div class="row-t"><b>${h(sigName(s))}</b><span>${h(catName(sigOf(s)?.cat))}</span></div><div class="row-e">${many(n, "time")}</div></div>`).join("")}</div>${p.cves?.length ? `<div class="cf">${p.cves.map(cveLink).join("")}</div>` : ""}`) : ""}
    ${v.alerts.length ? card("Part of a wave", `<div class="rows">${crowds(v.alerts).slice(0, 5).map((x) => `<a class="row" href="#/waves"><span class="tile ${SEV[x.sev]?.[0] || ""}">${ICONS.wave}</span><span class="row-t"><b>${h(words(x)[0])}</b><span>${ago(x.last)}</span></span></a>`).join("")}</div>`) : ""}
    ${v.logs.length ? card("Its requests", `<div class="rows tall" style="max-height:360px">${v.logs.slice(0, 120).map((e) => `<div class="row press" style="min-height:52px" data-act="req" data-id="${e.id}" role="button" tabindex="0"><div style="width:112px;flex:none">${decPill(e.dec)}</div><div class="row-t"><span class="mono" style="color:var(--t1)" title="${h(e.path)}">${h(e.path || "/")}</span></div><div class="row-e">${ago(e.t)}</div></div>`).join("")}</div>`, { sub: many(v.logs.length, "request") }) : ""}
    ${v.ban?.lines?.length ? card("Kept as proof", `<div class="cb"><div class="code">${v.ban.lines.map(h).join("\n")}</div></div>`) : ""}
    ${card("What others say", `<div class="cb">${kv(facts)}</div>`)}
    ${card("Who has it on a list", `<div class="cb" style="display:flex;flex-wrap:wrap;gap:7px">${[...v.coverage].sort((x, y) => y.knows - x.knows).map((c) => `<span class="tag ${c.knows ? "bad" : ""}" title="${h(c.how)}">${c.knows ? ICONS.check : ICONS.minus} ${h(c.vendor)}</span>`).join("")}</div>`, { sub: `${v.coverage.filter((c) => c.knows).length} of ${v.coverage.length}` })}
    ${p ? card("Seen here", `<div class="cb">${kv([["First", when(p.first)], ["Last", when(p.last)], ["Hosts", Object.entries(p.hosts).map(([x, n]) => `${h(x)} <span class="faint">${fmtN(n)}</span>`).join("<br>")], ["Browsers", p.uas.map(h).join("<br>")]])}</div>`) : ""}`);
}

// ------------------------------------------------------------------ your devices
export async function loadDevices() {
  const r = await api("devices"); S.devices = r.devices; S.devHost = r.host;
  if (underHost) { try { const g = await (await fetch("/__gate/api/devices")).json(); S.devThis = g.devices?.find((d) => d.this)?.id || null; } catch { /* not signed in here */ } }
  const c = $("#devCount"); if (c) c.textContent = S.devices.length || "";
}
const isPhone = (d) => /iPhone|iPad|Android/.test(d.auto || d.name);
function renderDevices() {
  const list = [...(S.devices || [])].sort((a, b) => (b.id === S.devThis) - (a.id === S.devThis) || b.last - a.last);
  const one = (d) => `<section class="card" data-key="${h(d.id)}" style="margin-top:0"><div class="row" style="min-height:78px"><span class="tile" style="width:44px;height:44px;font-size:21px">${ICONS[isPhone(d) ? "phone" : "laptop"]}</span><div class="row-t"><b style="font-size:15.5px">${h(d.name)}</b><span>${d.id === S.devThis ? '<span class="tone-ok">This device</span>' : Date.now() - d.last < 3e5 ? '<span class="tone-ok">Here now</span>' : `Last here ${ago(d.last)}`}${d.named ? `, ${h(d.auto)}` : ""}</span></div>${underHost ? `<button class="ib" data-act="m-dev" data-id="${h(d.id)}" aria-label="More about ${h(d.name)}" aria-haspopup="menu">${ICONS.dots}</button>` : ""}</div>
    <div class="rows" style="border-top:1px solid var(--line)">${(d.ips || []).slice(0, 4).map((a) => `<div class="row press" data-act="ip" data-ip="${h(a.ip)}" role="button" tabindex="0" style="min-height:54px"><div class="row-t"><b>${ipLink(a.ip, a.cc)}</b><span>${h(a.org ? netName(a.org) : country(a.cc) || "")}</span></div><div class="row-e">${ago(a.last)}</div></div>`).join("")}</div>
    <div class="cf"><span class="grow">${d.hosts?.length ? `Opened ${h(d.hosts.slice(0, 3).map((x) => shortHost(x.host)).join(", "))}${d.hosts.length > 3 ? ` and ${d.hosts.length - 3} more` : ""}` : "No tunnels opened yet"}</span><span class="faint">since ${date(d.first)}</span></div></section>`;
  paint(app, `
    ${head("Your devices", "Every browser that signed in to your host. Bulwark never drops or bans a request from one of them, whatever address it comes from.")}
    ${S.devHost ? "" : `<div class="note warn">${ic("alert")}<span><b>No host is connected right now.</b> This is the last list it sent.</span></div>`}
    ${list.length ? `<div class="cols two">${list.map(one).join("")}</div>` : `<section class="card">${empty("device", "No devices yet", "Sign in to your host once on each device and it shows up here.")}</section>`}
    <details class="card fold" data-key="how" data-open="dev-how" ${S.folds?.has("dev-how") ? "open" : ""} style="margin-top:20px"><summary><h3>How it knows a device is yours</h3><span></span>${ic("down")}</summary><div class="cb muted" style="max-width:80ch"><p>Signing in leaves a key in that browser, sealed by your host. It can't be guessed or copied into another one, and it goes along to your tunnels.</p><p style="margin-top:10px">A device that never signed in, such as a phone that only opened a public tunnel, has nothing to be recognised by. Bulwark doesn't guess: it trusts the addresses your devices used lately, so nobody on them is banned by itself.</p></div></details>`);
}
async function hostDevice(method, id, body) {
  const r = await fetch(`/__gate/api/devices/${encodeURIComponent(id)}`, { method, headers: { "Content-Type": "application/json", "X-Gate": "1" }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || "Your host didn't take that.");
  await post("devices/refresh").catch(() => {}); await new Promise((ok) => setTimeout(ok, 600)); await loadDevices(); if (S.view === "devices") renderDevices();
}
export const devices = {
  title: "Your devices", group: "Addresses", load: loadDevices, render: renderDevices, ready: () => !!S.devices, every: 15e3,
  acts: { "m-dev"(el) { const d = S.devices.find((x) => x.id === el.dataset.id); if (!d) return; menu(el, [{ k: "name", label: "Rename", icon: "pen" }, { k: "forget", label: "Forget it", icon: "trash", tone: "bad" }], async (x) => {
    try {
      if (x.k === "name") { const v = await dialog({ title: "Rename this device", fields: [{ name: "name", label: "Name", value: d.named ? d.name : "", placeholder: d.auto, note: "Leave it empty to go back to its browser and system." }] }); if (v) { await hostDevice("PATCH", d.id, { name: v.name.trim() }); toast("Renamed"); } }
      else if (await dialog({ title: `Forget ${d.name}?`, text: "Its key stops working. It's recognised again once it signs in.", ok: "Forget", danger: true })) { await hostDevice("DELETE", d.id); toast("Forgotten"); }
    } catch (e) { toast(e.message, "bad"); } }, { width: 200 }); } },
};

// ------------------------------------------------------------------ looking one up
async function loadInspect() { S.insMeta = await api("inspect").catch(() => S.insMeta || null); }
function renderInspect() {
  const ip = S.insIp, M = S.insMeta;
  paint(app, `
    ${head("Look up", "One address, everything there is to know: who holds it, who has complained about it, and what it did here.")}
    <form class="lookup" id="insForm" role="search" data-key="form"><label class="q">${ic("search")}<input class="input" id="insIp" name="ip" placeholder="203.0.113.7" value="${h(ip || "")}" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Address"></label><button class="btn main" type="submit">Look up</button></form>
    ${M?.recent?.length ? `<div class="recent" data-key="recent"><span>Lately</span>${M.recent.slice(0, 7).map((r) => `<a href="#/inspect/${encodeURIComponent(r.ip)}" data-key="${h(r.ip)}"><i class="dot ${LEVEL[r.level]?.[0] || ""}"></i>${h(r.ip)}</a>`).join("")}</div>` : ""}
    <div id="insBody" data-key="b-${h(ip || "")}" ${ip ? "data-keep" : ""}>${ip ? `<div class="empty">${spin}</div>` : card("Who gets asked", `<div class="tiles">${(M?.sources || []).map((s) => `<div class="tl"><b>${h(s.name)}${s.needsKey && !M.abuseipdb ? tag("needs a key") : ""}</b><span style="white-space:normal">${h(ASKED[s.id] || s.about)}</span></div>`).join("")}<div class="tl"><b>Bulwark</b><span style="white-space:normal">Its own log, bans, lists, waves and your devices</span></div></div>`, { sub: "only when you look something up, and all they get is the address" })}</div>`);
  const i = $("#insIp"); if (i && document.activeElement !== i) i.value = ip || "";
  if (ip) runInspect(ip, S.insFresh); else if (innerWidth > 860) i?.focus({ preventScroll: true });
  S.insFresh = false;
}
async function runInspect(ip, fresh) {
  const tok = (S.insTok = {}), still = () => S.insTok === tok && S.view === "inspect"; let v, miss = 0;
  if (!isIp(ip)) { paint($("#insBody"), `<section class="card">${empty("alert", "That isn't an address", "One looks like 203.0.113.7 or 2001:db8::7.")}</section>`); return; }
  try { v = await api(`inspect/${encodeURIComponent(ip)}?wait=1200${fresh ? "&fresh=1" : ""}`); }
  catch (e) { if (still()) paint($("#insBody"), `<section class="card">${empty("alert", h(e.message), "An address looks like 203.0.113.7 or 2001:db8::7.")}</section>`); return; }
  while (still()) {
    S.ins = v; drawInspect(v);
    if (!v.running) { loadInspect(); return; }
    await new Promise((r) => setTimeout(r, 900));
    try { v = await api(`inspect/${encodeURIComponent(ip)}`); miss = 0; } catch { if (++miss > 5) return; }
  }
}
function gauge(score, level) {
  const [, word, color] = LEVEL[level] || ["", level, "--t3"], r = 64, c = 2 * Math.PI * r;
  return `<div class="gauge" role="img" aria-label="Risk ${score} of 100"><svg viewBox="0 0 148 148"><circle class="g0" cx="74" cy="74" r="${r}"/><circle class="g1" cx="74" cy="74" r="${r}" transform="rotate(-90 74 74)" style="stroke:var(${color})" stroke-dasharray="${(c * Math.max(0.012, score / 100)).toFixed(1)} ${c.toFixed(1)}"/></svg><div><b>${score}</b><span class="${LEVEL[level]?.[0] ? `tone-${LEVEL[level][0]}` : ""}">${h(word)}</span></div></div>`;
}
function timeline(t) {
  const W = 800, H = 74, n = t.buckets.length, bw = W / n, max = Math.max(1, ...t.buckets.map((b) => b.pass + b.stopped));
  const bar = (x, y, hh, color) => hh ? `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1.5, bw - 2).toFixed(1)}" height="${hh.toFixed(1)}" rx="1.5" style="fill:var(${color})"/>` : "";
  return `<div class="tline"><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Its requests over time">${t.buckets.map((b, i) => { const a = b.pass ? Math.max(3, (b.pass / max) * H) : 0, s = b.stopped ? Math.max(3, (b.stopped / max) * (H - 2)) : 0; return bar(i * bw + 1, H - a, a, "--c-pass") + bar(i * bw + 1, H - a - s, s, "--c-block"); }).join("")}</svg><div><span>${when(t.from)}</span><span>${when(t.to)}</span></div></div>`;
}
function drawInspect(v) {
  const body = $("#insBody"); if (!body) return;
  const Sm = v.summary, H = v.here, P = H?.profile, srcs = Object.values(v.sources), done = srcs.filter((x) => x.state !== "pending").length, nb = v.neighbours, open = (k) => S.folds?.has(k) ? "open" : "";
  const top = [];                                          // the two heaviest reasons, said once
  for (const w of [...Sm.why].filter((x) => x.w > 0).sort((a, b) => b.w - a.w)) { if (top.length >= 2) break; if (!top.some((t) => t.toLowerCase().includes(w.text.toLowerCase().replace(/^[^:]*:\s*/, "")))) top.push(w.text); }
  const line = H?.trusted || H?.devices?.length ? "One of your own addresses." : top.length ? `${top.map((t) => t[0].toUpperCase() + t.slice(1)).join(". ")}.` : v.running ? "Asking around…" : "Nobody has anything against it.";
  const own = H?.ban ? ["bad", "banned here"] : P && Object.keys(P.sigs || {}).length ? ["warn", `${many(Object.keys(P.sigs).length, "attack pattern")} here`] : P ? ["ok", `${many(P.n, "request")}, nothing wrong`] : ["info", "never seen here"], onLists = (H?.lists || []).filter((l) => l.id !== "tor");
  const rank = { bad: 0, warn: 1, info: 2, ok: 3, off: 4, wait: 5 };
  const tiles = [["Bulwark", own], ["Blocklists", onLists.length ? ["bad", onLists.map((l) => l.name).join(", ")] : ["ok", "on none"]], ...srcs.map((x) => [x.name, srcVerdict(x)]).sort((a, b) => rank[a[1][0]] - rank[b[1][0]])];
  const tally = (k) => tiles.filter((t) => t[1][0] === k).length;
  const facts = [["Network", Sm.asn ? `${h(netName(Sm.asName))} <span class="faint mono">AS${Sm.asn}</span>` : null], ["Owner", h(Sm.owner)], ["Range", Sm.prefix ? `<span class="mono">${h(Sm.prefix)}</span>` : null], ["Where", [Sm.city, Sm.country].some(Boolean) ? `${h([Sm.city, country(Sm.country)].filter(Boolean).join(", "))}${mapLink(Sm.lat, Sm.lon)}` : null],
    ["Name", Sm.ptr.length ? Sm.ptr.map((n) => `<span class="mono">${h(n.name)}</span>${n.confirmed ? "" : ' <span class="faint">(not confirmed)</span>'}`).join("<br>") : null], ["Used for", h([Sm.usage, Sm.isp].filter(Boolean).join(", "))], ["Open ports", Sm.ports.length ? Sm.ports.map((p) => tag(p)).join("") : null], ["Complain to", Sm.abuse.length ? Sm.abuse.map((m) => `<a class="lnk" href="mailto:${h(m)}">${h(m)}</a>`).join("<br>") : null], ["Registered", h([Sm.registry, Sm.allocated && String(Sm.allocated).slice(0, 10)].filter(Boolean).join(", "))]];
  const near = (rows) => rows.length ? `<div class="rows tall" style="max-height:276px">${rows.slice(0, 40).map((x) => `<div class="row press" data-key="${h(x.ip)}" data-act="ip" data-ip="${h(x.ip)}" role="button" tabindex="0" style="min-height:50px"><div class="row-t"><b>${ipLink(x.ip, x.cc)}</b></div><div class="row-e">${x.banned ? tag("banned", "vio") : ""}${ago(x.last)}</div></div>`).join("")}</div>` : '<div class="cb faint" style="padding-block:14px">Nobody else from there was seen here.</div>';
  const st = stopped(P?.dec);
  paint(body, `
    <section class="card" data-key="v"><div class="vd"><div><h2>${flag(Sm.country)} ${h(v.ip)}</h2><p class="vd-l">${h(line)}</p><p class="vd-s">${h([Sm.asName && netName(Sm.asName), Sm.city, country(Sm.country)].filter(Boolean).join(", "))}${v.private ? "A private address: it only exists inside your own network." : ""}</p>
      <div class="d-tags">${H?.ban ? tag("Banned here", "vio") : ""}${H?.trusted || H?.devices?.length ? tag("Yours", "ok") : ""}${H?.allowed ? tag("Always allowed", "ok") : ""}${Sm.tor ? tag("Tor exit", "warn") : ""}${Sm.vulns ? tag(many(Sm.vulns, "known hole"), "warn") : ""}${Sm.anycast ? tag("Anycast") : ""}</div>
      <div class="d-acts">${v.private ? "" : H?.ban ? `<button class="btn" data-act="unban" data-ip="${h(v.ip)}">Unban</button>` : `<button class="btn danger" data-act="ban" data-ip="${h(v.ip)}">Ban</button>`}<button class="btn" data-act="insfresh" ${v.running ? "disabled" : ""}>${v.running ? `${spin} Asking ${srcs.length - done} more` : `${ic("refresh")}Ask again`}</button><button class="btn" data-act="m-ip" data-ip="${h(v.ip)}" aria-haspopup="menu">More${ic("down")}</button></div></div>${gauge(Sm.score, Sm.level)}</div></section>
    <section class="card" data-key="s" style="margin-top:20px"><header class="ch"><div class="ch-t"><h3>Who says what</h3><span>${tally("bad") ? `<span class="tone-bad">${fmtN(tally("bad"))} against it</span>, ` : ""}${tally("warn") ? `<span class="tone-warn">${fmtN(tally("warn"))} unsure</span>, ` : ""}${fmtN(tally("ok"))} fine with it</span></div></header>${v.running ? `<div class="scan"><i style="width:${(100 * done) / srcs.length}%"></i></div>` : ""}<div class="tiles">${tiles.map(([n, [t, w]]) => `<div class="tl ${t}" data-key="${h(n)}" title="${h(w)}"><b>${t === "wait" ? spin : `<i class="dot ${t === "bad" || t === "warn" || t === "ok" ? t : ""}"></i>`}${h(n)}</b><span>${h(w)}</span></div>`).join("")}</div></section>
    <div class="cols wide fold1" data-key="g" style="margin-top:20px"><div>
      ${card("What it did here", P ? `${strip([stat("Requests", fmtN(P.n), fmtB(P.bytes)), stat("Stopped", fmtN(st), P.n ? `${Math.round((100 * st) / P.n)}%` : "", st ? "bad" : ""), stat("Patterns", fmtN(Object.keys(P.sigs || {}).length), `first seen ${ago(P.first)}`)]).replace('class="strip', 'style="border-width:0 0 1px;border-radius:0" class="strip')}${H.timeline && P.n >= 8 && H.timeline.to - H.timeline.from > 18e5 ? timeline(H.timeline) : ""}
        <div class="rows tall">${H.logs.slice(0, 100).map((e) => `<div class="row" data-key="${e.id}" style="min-height:56px"><div style="width:116px;flex:none">${decPill(e.dec)}</div><div class="row-t"><span class="mono" style="color:var(--t1)" title="${h(e.path)}">${h(e.m)} ${h(e.path)}</span><span>${h(shortHost(e.host))}${e.sig ? ` · ${h(sigName(e.sig))}` : ""}</span></div><div class="row-e">${ago(e.t)}</div></div>`).join("")}</div>` : empty("eye", "Never seen here", "It hasn't sent a single request to your hosts."))}
      ${card("How the risk adds up", Sm.why.length ? `<ul class="why">${Sm.why.map((w) => `<li><span class="w ${w.w > 0 ? "up" : w.w < 0 ? "dn" : "faint"}">${w.w > 0 ? "+" : ""}${w.w}</span><p>${h(w.text[0].toUpperCase() + w.text.slice(1))}</p><span class="s">${h(w.source)}</span></li>`).join("")}</ul>` : empty("check", v.running ? "Asking around" : "Nothing to add up"))}</div>
      <div>${card("Who holds it", facts.some((f) => f[1]) ? `<div class="cb">${kv(facts)}</div>` : `<div class="empty">${v.running ? spin : "Nobody knows."}</div>`)}
      ${H?.alerts?.length ? card("Part of a wave", `<div class="rows">${crowds(H.alerts).slice(0, 5).map((a) => `<a class="row" href="#/waves"><span class="tile ${SEV[a.sev]?.[0] || ""}">${ICONS.wave}</span><span class="row-t"><b class="wrap">${h(words(a)[0])}</b><span>${many(a.members.length, "address", "addresses")}, ${ago(a.last)}</span></span></a>`).join("")}</div>`) : ""}
      ${nb ? card("Its neighbours", near(nb.same), { sub: `${h(nb.net || "")}: ${fmtN(nb.sameCount)} seen, ${fmtN(nb.sameBanned)} banned` }) + (nb.asn ? card("Same network", near(nb.network), { sub: `${fmtN(nb.networkCount)} seen, ${fmtN(nb.networkBanned)} banned` }) : "") : ""}</div></div>
    <details class="card fold" data-key="src" data-open="ins-src" ${open("ins-src")} style="margin-top:20px"><summary><h3>Every answer in full</h3><span>${many(srcs.length, "source")}</span>${ic("down")}</summary><div class="srcs">${srcs.map((x) => `<article class="src" data-key="${h(x.id)}"><header><b>${h(x.name)}</b><span class="faint small">${x.state === "ok" ? (x.cached ? "from before" : `${fmtN(x.took)} ms`) : x.state === "pending" ? spin : x.state === "error" ? '<span class="tone-bad">no answer</span>' : "not asked"}</span></header>${x.state === "ok" ? srcSummary(x.id, x.data) : `<p class="faint small">${h(x.error || x.why || "Asking…")}</p>`}${x.raw ? `<details data-open="raw-${h(x.id)}" ${open(`raw-${x.id}`)}><summary>As it was sent</summary><div class="code">${h(JSON.stringify(x.raw, null, 2))}</div></details>` : ""}</article>`).join("")}</div></details>
    ${card("Look further", `<div class="links">${[...new Set(v.links.map((l) => l.group))].map((g) => `<div><span>${h(g)}</span>${v.links.filter((l) => l.group === g).map((l) => `<a class="btn sm" href="${h(l.url)}" target="_blank" rel="noopener noreferrer">${h(l.name)}${ic("ext")}</a>`).join("")}</div>`).join("")}</div>`, { key: "more", sub: "in a new tab; they don't learn where you came from" })}
    <details class="card fold" data-key="sent" data-open="ins-sent" ${open("ins-sent")} style="margin-top:20px"><summary><h3>What left this machine</h3><span>${many(v.sent.length, "request")} and a few DNS look-ups, with only the address in them</span>${ic("down")}</summary><div class="cb"><div class="code">${v.sent.length ? v.sent.map((c) => `${h(clock(c.at))}  ${h(c.host)}${h(c.path)}`).join("\n") : "Nothing: every answer was still here from before."}</div></div></details>`);
}
export const inspect = {
  title: "Look up", group: "Addresses", load: loadInspect, render: renderInspect, ready: () => !!S.insMeta, leave() { S.insTok = null; },
  acts: { insfresh() { if (S.insIp) runInspect(S.insIp, true); } },
};
document.addEventListener("submit", (e) => {
  if (e.target.id !== "insForm") return;
  e.preventDefault();
  const ip = $("#insIp").value.trim().replace(/^\[|\]$/g, ""); if (!ip) return;
  if (S.insIp === ip) runInspect(ip, true); else location.hash = `#/inspect/${encodeURIComponent(ip)}`;
});
