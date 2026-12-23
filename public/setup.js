// Blocklists, reporting and settings.
import { $, $$, h, cap, ago, clock, fmtN, many, ic, ICONS, tag, stat, strip, sw, empty, card, head, meter, spin, paint, dialog, toast } from "./ui.js?v=3.1.0";
import { S, api, post, put, ipLink } from "./state.js?v=3.1.0";

const app = $("#app");

// ------------------------------------------------------------------ blocklists
const COUNTS = { strong: ["bad", "Bans on sight", "An address on this list is banned the moment it shows up"], weak: ["warn", "Counts against it", "An address on this list is banned at its first probe"], info: ["", "Shown only", "Shown with the address, never a reason to ban"] };
const every = (ms) => ms >= 3600e3 ? many(Math.round(ms / 3600e3), "hour") : ms >= 60e3 ? many(Math.round(ms / 60e3), "minute") : `${Math.round(ms / 1e3)} seconds`;
export function learnLists(l) { S.lists = l; S.sigs = l.signatures.map((x) => ({ ...x, name: cap(x.name) })); S.cats = l.categories || []; S.catMap = new Map(S.cats.map((c) => [c.id, c])); S.sigMap = new Map(S.sigs.map((x) => [x.id, x])); }
function renderLists() {
  const L = S.lists, on = L.lists.filter((x) => x.loadedNow).length;
  const row = (f) => { const [t, w, why] = COUNTS[f.strength] || COUNTS.info; return `<div class="row lrow" data-key="${h(f.id)}" style="min-height:74px"><span class="tile hide-s">${ICONS.layers}</span><div class="row-t"><b>${h(f.name)}</b><span class="wrap cap">${h(f.about)}</span></div>
    <div class="row-e"><div class="hide-s">${tag(w, t, why)}</div><div style="min-width:122px"><b style="color:var(--t1);font-weight:500" class="mono">${f.loadedNow ? fmtN(f.count) : "–"}</b>${f.added ? ` <span class="tone-ok">+${fmtN(f.added)}</span>` : ""}<div class="${f.error ? "tone-bad" : ""}" title="${h(f.error ? f.error : f.poll ? `Asked every ${every(f.poll)}` : "")}">${f.error ? "couldn't update" : f.checked || f.at ? `checked ${ago(f.checked || f.at)}` : f.loadedNow ? "saved copy" : "downloading"}</div></div></div></div>`; };
  paint(app, `
    ${head("Blocklists", "Addresses other people caught attacking. Bulwark keeps the lists here and looks each visitor up in microseconds, so nobody is asked and nothing waits.", `<button class="btn" data-act="refreshlists">${ic("refresh")}Update now</button>`)}
    ${strip([stat("Addresses on lists", fmtN(L.total), `from ${on} of ${L.lists.length} lists`), stat("Added since the start", fmtN((L.adds || []).reduce((a, x) => a + x.n, 0)), L.adds?.length ? `the last ${ago(L.adds[0].t)}` : "nothing new yet"), stat("Networks known", fmtN(L.asn.ranges), L.asn.ranges ? "who holds which address" : "still loading"), stat("Patterns recognised", fmtN(L.signatures.length), `${fmtN(L.signatures.filter((x) => x.cve).length)} with a CVE number`)])}
    ${card("The lists", `<div class="rows">${L.lists.map(row).join("")}</div>`, { key: "lists", sub: `${on} loaded` })}
    ${L.adds?.length ? card("Just added", `<div class="rows tall" style="max-height:330px">${L.adds.slice(0, 20).map((a) => `<div class="row" data-key="${a.t}${h(a.id)}"><div class="row-t"><b>${many(a.n, "address", "addresses")} on ${h(L.lists.find((f) => f.id === a.id)?.name || a.id)}</b><span class="mono">${a.sample.map(h).join(", ")}${a.n > a.sample.length ? "…" : ""}</span></div><div class="row-e">${ago(a.t)}</div></div>`).join("")}</div>`, { key: "adds", sub: "only what wasn't there before" }) : ""}
    ${card("What Bulwark recognises", L.categories.map((c) => { const sg = L.signatures.filter((x) => x.cat === c.id); return `<details class="fold" data-key="${h(c.id)}" data-open="cat-${h(c.id)}" ${S.folds?.has(`cat-${c.id}`) ? "open" : ""} style="border-top:1px solid var(--line);margin-top:-1px"><summary><h3 style="font-size:14.5px">${h(c.name)}</h3><span class="cut">${many(sg.length, "pattern")}</span>${ic("down")}</summary><div class="cb"><p class="muted">${h(c.about)}</p><div class="d-tags">${sg.map((x) => `<button class="tag" data-act="logonly" data-k="sig" data-v="${h(x.id)}" title="${h([x.sev, x.cve, "See it in the log"].filter(Boolean).join(" · "))}">${h(x.name)}</button>`).join("")}</div>
      <dl class="kv" style="margin-top:18px">${c.mitre.length ? `<dt>MITRE ATT&CK</dt><dd>${c.mitre.map((t) => `<a class="tag" href="https://attack.mitre.org/techniques/${h(t.replace(".", "/"))}/" target="_blank" rel="noopener noreferrer">${h(t)}</a>`).join("")}</dd>` : ""}${c.owasp ? `<dt>OWASP</dt><dd>${h(c.owasp)}</dd>` : ""}${c.crs && c.crs !== "—" ? `<dt>Core Rule Set</dt><dd>${h(c.crs)}</dd>` : ""}</dl></div></details>`; }).join(""), { key: "tax", sub: "each request is read the way the app would read it, then matched in one pass" })}`);
}
export const lists = {
  title: "Blocklists", group: "Set up", load: async () => learnLists(await api("lists")), render: renderLists, ready: () => !!S.lists, every: 10e3,
  acts: { async refreshlists(el) { el.disabled = true; el.innerHTML = `${spin} Updating`; try { await post("lists/refresh"); learnLists(await api("lists")); toast("Up to date"); } finally { el.disabled = false; if (S.view === "lists") renderLists(); } } },
};

// ------------------------------------------------------------------ saving: fields say what changed, the card's foot saves or undoes it
const field = (k, label, value, { note = "", placeholder = "", mono = true, type = "text", area = false } = {}) => `<div class="setf" data-key="${k}"><div><b><label for="f-${k}">${label}</label></b>${note ? `<p>${note}</p>` : ""}</div>${area ? `<textarea class="input ${mono ? "mono" : ""}" id="f-${k}" data-set="${k}" rows="2" placeholder="${h(placeholder)}" spellcheck="false">${h(value)}</textarea>` : `<input class="input ${mono ? "mono" : ""}" id="f-${k}" data-set="${k}" type="${type}" value="${h(value)}" placeholder="${h(placeholder)}" autocomplete="off" spellcheck="false">`}</div>`;
const SAVE = `<span class="grow" data-n></span><button class="btn sm quiet" data-act="setundo">Undo</button><button class="btn sm main" data-act="setsave">Save</button>`;
const foot = `<footer class="cf save" data-save hidden>${SAVE}</footer>`;
const dirty = (c) => $$("[data-set]", c).filter((x) => x.value !== x.defaultValue);
function recount(c) { const n = dirty(c).length, f = $("[data-save]", c); for (const x of $$("[data-set]", c)) x.toggleAttribute("data-dirty", x.value !== x.defaultValue); if (f) { f.hidden = !n; $("[data-n]", f).textContent = `${many(n, "change")} not saved yet`; } }
const recountAll = () => $$(".card", app).forEach((c) => { if ($("[data-save]", c)) recount(c); });
document.addEventListener("input", (e) => { if (e.target.dataset?.set) recount(e.target.closest(".card")); });
document.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.dataset?.set && e.target.nodeName === "INPUT") { e.preventDefault(); $('[data-act="setsave"]', e.target.closest(".card"))?.click(); } });
const saveActs = {
  setundo(el) { const c = el.closest(".card"); for (const x of dirty(c)) x.value = x.defaultValue; recount(c); },
  async setsave(el) {
    const c = el.closest(".card"), D = dirty(c), b = Object.fromEntries(D.map((x) => [x.dataset.set, x.type === "number" ? Number(x.value) : x.value.trim()]));
    if (!D.length) return;
    for (const k of ["blocklistdeEmail", "mailTo"]) if (b[k] && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(b[k])) throw new Error("That isn't an email address.");
    for (const k of ["ntfy", "webhook"]) if (b[k] && !/^https?:\/\/\S+$/.test(b[k])) throw new Error("That needs to be a full address, starting with https://");
    el.disabled = true;
    try { S.settings = await put(b); for (const x of D) { delete x.dataset.dirty; if (/Key$/.test(x.dataset.set)) x.value = ""; else x.defaultValue = x.value; } toast("Saved"); await S.repaint(); recountAll(); } finally { el.disabled = false; }
  },
  setstep(el) { const x = el.parentElement.querySelector("input"); x.value = Math.max(Number(x.min), Math.min(Number(x.max), (Number(x.value) || 0) + Number(el.dataset.v))); recount(x.closest(".card")); },
};

// ------------------------------------------------------------------ reporting
async function loadVendors() { [S.vendors, S.settings] = await Promise.all([api("vendors"), api("settings")]); }
function renderVendors() {
  const v = S.vendors, s = S.settings, V = Object.fromEntries((v.vendors || []).map((x) => [x.id, x])), ready = (v.vendors || []).filter((x) => x.ready), held = Math.max(v.waiting || 0, v.unreported || 0);
  const state = (x) => !x?.ready ? tag("Not set up") : x.error && (!x.ok || x.failed > x.ok) ? tag("Failing", "bad", x.error) : tag(x.ok ? "Working" : "Ready", "ok");
  const used = (x) => x?.ready ? `<div class="setf" data-key="used"><div><b>Reports today</b></div><div style="display:flex;align-items:center;gap:16px;margin-top:10px"><div class="grow">${meter((100 * x.used) / 900)}</div><span class="faint small">${fmtN(x.used)} of 900</span></div></div>` : "";
  const oops = (x) => x?.error ? `<div class="setf tone-bad small" data-key="err" style="overflow-wrap:anywhere">${h(x.error)}</div>` : "";
  paint(app, `
    ${head("Reporting", "When someone attacks you and gets banned, Bulwark can tell the public blocklists, with the requests as proof and never the names of your hosts. Thousands of other firewalls read those lists.")}
    ${strip([stat("Reported", fmtN(v.reported), "in the last 30 days"), stat("Waiting", fmtN(v.waiting || 0), ready.length ? "going out one by one" : "kept a week, until a list is set up", v.waiting && !ready.length ? "warn" : ""), stat("Going to", ready.length || "–", ready.length ? ready.map((x) => h(x.name)).join(" and ") : "no list set up yet")])}
    <section class="card" data-key="auto"><div class="set"><div><b>Report by itself</b><p>${ready.length ? "Each new ban for an attack goes out within a minute." : "Set up one of the two below first. What Bulwark would report waits here for a week and goes out then."}</p></div>${ready.length && held ? `<button class="btn sm" data-act="vresume">Send ${fmtN(held)} now</button>` : ""}${sw("report", s.report, "Report by itself")}</div></section>
    <div class="cols two" data-key="v">
      ${card("AbuseIPDB", `<div class="cb"><p class="muted">The largest shared record of abusive addresses. Bulwark checks it first and only reports what isn't there yet. The key is free.</p></div>${field("abuseipdbKey", "API key", "", { placeholder: s.abuseipdbKey ? `${s.abuseipdbKey} is saved` : "Paste your key", note: '<a class="lnk" href="https://www.abuseipdb.com/account/api" target="_blank" rel="noopener noreferrer">Get one from abuseipdb.com</a>' })}${used(V.abuseipdb)}${oops(V.abuseipdb)}${foot}`, { right: `${state(V.abuseipdb)}${s.abuseipdbKey ? '<button class="btn sm" data-act="testkey">Test</button><button class="btn sm quiet" data-act="clearkey">Remove</button>' : ""}` })}
      ${card("blocklist.de", `<div class="cb"><p class="muted">A German project whose lists feed FireHOL, fail2ban and many firewalls. Register this server there, then paste what it gives you.</p></div>${field("blocklistdeEmail", "Email you registered", s.blocklistdeEmail || "", { placeholder: "you@example.com", note: '<a class="lnk" href="https://www.blocklist.de/en/register.html" target="_blank" rel="noopener noreferrer">Register at blocklist.de</a>' })}${field("blocklistdeKey", "API key", "", { placeholder: s.blocklistdeKey ? `${s.blocklistdeKey} is saved` : "Paste the key" })}${used(V.blocklistde)}${oops(V.blocklistde)}${foot}`, { right: `${state(V.blocklistde)}${s.blocklistdeKey ? '<button class="btn sm quiet" data-act="clearblde">Remove</button>' : ""}` })}
    </div>
    ${card("Reports", v.log?.length ? `<div class="rows tall">${v.log.map((x, i) => `<div class="row ${x.ip ? "press" : ""}" data-key="${x.at}-${i}" ${x.ip ? `data-act="ip" data-ip="${h(x.ip)}" role="button" tabindex="0"` : ""}><span class="tile ${x.ok ? (x.skipped ? "" : "ok") : "bad"}">${ICONS[x.ok ? (x.skipped ? "minus" : "check") : "close"]}</span><div class="row-t"><b>${x.ip ? ipLink(x.ip) : h(x.vendor)}</b><span title="${h(x.why)}">${h(x.vendor)}: ${h(x.why)}</span></div><div class="row-e">${ago(x.at)}</div></div>`).join("")}</div>` : empty("send", "Nothing reported yet", ready.length ? "The next ban for an attack goes out by itself." : "Nothing goes out until a list is set up."), { key: "log", sub: "newest first" })}`);
}
export const vendors = {
  title: "Reporting", group: "Set up", load: loadVendors, render: renderVendors, ready: () => !!(S.vendors && S.settings),
  acts: {
    ...saveActs,
    async vresume(el) { el.disabled = true; try { const r = await post("vendors/resume"); toast(`${many(r.sent, "report")} on the way`); } finally { el.disabled = false; } await loadVendors(); renderVendors(); },
    async testkey(el) { el.disabled = true; try { const r = await post("vendors/test"); toast(`The key works${r.remaining ? `, ${fmtN(r.remaining)} checks left today` : ""}`); } finally { el.disabled = false; } },
    async clearkey() { if (!await dialog({ title: "Remove the AbuseIPDB key?", text: "Reports to it stop. The key itself keeps working; you can paste it again any time.", ok: "Remove", danger: true })) return; await put({ abuseipdbKey: null }); toast("Removed"); await loadVendors(); renderVendors(); },
    async clearblde() { if (!await dialog({ title: "Remove blocklist.de?", text: "Reports to it stop. Your account there stays as it is.", ok: "Remove", danger: true })) return; await put({ blocklistdeEmail: "", blocklistdeKey: null }); toast("Removed"); await loadVendors(); renderVendors(); recountAll(); },
  },
};

// ------------------------------------------------------------------ settings
async function loadSettings() { [S.settings, S.hist] = await Promise.all([api("settings"), api("history").catch(() => null)]); }
const set = (k, title, text, s = S.settings) => `<div class="set" data-key="${k}"><div><b>${title}</b><p>${text}</p></div>${sw(k, s[k], title)}</div>`;
function renderSettings() {
  const s = S.settings, hl = S.hist?.last;
  paint(app, `
    ${head("Settings", "Bulwark works without touching any of this.")}
    ${card("Protection", `
      ${set("auto", "Ban by itself", "Anyone on a strong blocklist, known attackers, two attacks, or a probe from an address with something against it.")}
      ${set("drop", "Drop attacks", "A request for <span class=\"mono\">/.env</span>, <span class=\"mono\">/.git</span> or an exploit gets a plain \"not found\" and never reaches your app.")}
      ${set("lookups", "Look up new addresses", "Asks Spamhaus, DroneBL, StopForumSpam and GreyNoise, behind the request and never in its way. Search engines and other known services are left alone.")}
      ${set("scanFirst", "Check strangers before they get in", "On public tunnels, someone new sees \"Checking your connection\" for about a second while their address is looked up. You and your devices never do.")}
      ${set("strict", "Be stricter during an attack", "While a critical wave is on, the first attack from an address bans it.")}`, { key: "prot" })}
    ${card("Exceptions", `
      ${field("sharedNets", "Shared networks", s.sharedNets || "", { area: true, placeholder: "203.0.113.0/26 198.51.100.7", note: "A school, an office, a phone network: many people behind one address. Each person there is judged on their own, so one attack never bans the rest. Bulwark finds most of these by itself." })}
      ${field("apiHosts", "Names programs use", s.apiHosts || "", { area: true, placeholder: "api.example.com hooks.example.com", note: "An API, a webhook, a chatbot's connector. Python, Go and Java clients are normally turned away as scanners where visitors aren't checked; on these names they're let in. Attacks and floods still count." })}${foot}`, { key: "exc", sub: "addresses and names, with a space between them" })}
    ${card("Tell me", `
      ${field("ntfy", "Phone, through ntfy", s.ntfy, { placeholder: "https://ntfy.sh/your-secret-topic", note: "Install the ntfy app, pick a topic nobody could guess, and paste its address." })}
      ${field("webhook", "Webhook", s.webhook, { placeholder: "https://", note: "Each wave is sent there as JSON." })}
      ${set("hostNotices", "On the Aegis dashboard", "Waves and bans under the bell, and a banner for a critical wave.")}${foot}`, { key: "tell", sub: "when a wave starts, gets worse, or ends" })}
    ${s.email ? mailCard(s) : ""}
    ${card("Records", `
      <div class="set" data-key="keep"><div><b>Keep every request for</b><p>Older days are deleted. Bans and statistics stay.</p></div><div class="stepper"><button class="ib sm" data-act="setstep" data-v="-1" aria-label="Fewer days">${ICONS.minus}</button><input id="f-keepDays" data-set="keepDays" type="number" min="1" max="365" value="${h(s.keepDays)}" aria-label="Days to keep the log"><button class="ib sm" data-act="setstep" data-v="1" aria-label="More days">${ICONS.plus}</button></div><span class="faint" style="margin-left:-12px">days</span></div>
      <div class="set" data-key="hist"><div><b>What the host remembers</b><p>Visitors from before Bulwark was here: every tunnel's clients, their recent requests, and the sign-in log. Attackers among them are banned by the same rules. ${hl ? `Last read ${ago(hl.at)}: ${many(hl.rows, "new line")} from ${many(hl.ips, "address", "addresses")}${hl.banned?.length ? `, ${fmtN(hl.banned.length)} banned` : ""}.` : "Not read yet."}</p></div><button class="btn sm" data-act="pullhistory">Read it now</button></div>${foot}`, { key: "rec" })}`);
}
function mailCard(s) {
  const e = s.email, sm = e.selfmail, L = e.limits || {}, last = e.lastSent, err = e.lastError;
  if (!s.mailOn) return card("Email", `<div class="set stack"><span class="tile hide-s">${ICONS.mail}</span><div style="flex:1"><b>Email me when something happens</b><p>selfmail is running here, so Bulwark can write to <span class="mono">${h(e.to || "its address")}</span>: a wave, the networks behind it, what they try and how many are banned. At most one every ${L.waveMinutes || 15} minutes.</p></div><button class="btn sm" data-act="mailtest">Send a test</button><button class="btn sm main" data-act="mailon">Turn on</button></div>`, { key: "mail" });
  return card("Email", `
    ${field("mailTo", "Send to", s.mailTo, { type: "email", placeholder: e.defaultTo || "you@example.com", note: e.defaultTo ? `Empty means <span class="mono">${h(e.defaultTo)}</span>, selfmail's own address.` : "" })}
    ${set("mailWaves", "Waves and surges", "Far more traffic than usual, one network probing, a name of yours suddenly found.")}${set("mailCampaigns", "Campaigns and strict mode", "Several addresses running the same attack, or strict mode turning on.")}${set("mailCritical", "When Bulwark itself is in trouble", "The guard is gone for 5 minutes, or the app keeps failing.")}${set("mailDigest", "A daily summary", `The last 24 hours, every day at ${new Date(2026, 0, 1, L.digestHour ?? 8).toLocaleTimeString([], { hour: "numeric" })}.`)}
    <div class="set" data-key="st"><div><b>${err && (!last || err.at > last.at) ? '<span class="tone-bad">The last email didn\'t go out</span>' : last ? `Last sent ${ago(last.at)}` : "Nothing sent yet"}</b><p>${err && (!last || err.at > last.at) ? `${h(err.error)}, ${ago(err.at)}. ` : last ? `${h(last.subject || last.kind)}. ` : ""}${e.pending ? `${many(e.pending, "event")} waiting for the next one. ` : ""}${e.pausedUntil ? `Paused until ${clock(e.pausedUntil)}. ` : ""}${fmtN(e.sentThisHour || 0)} of ${L.perHour || 12} this hour.</p></div><button class="btn sm" data-act="mailtest">Send a test</button></div>${foot}`,
  { key: "mail", sub: `through selfmail${sm.version ? ` ${h(sm.version)}` : ""}`, right: sw("mailOn", true, "Email", "mailsw") });
}
const again = async () => { await loadSettings(); if (S.view === "settings") { renderSettings(); recountAll(); } };
export const settings = {
  title: "Settings", group: "Set up", load: loadSettings, render: renderSettings, ready: () => !!(S.settings && S.hist !== undefined),
  acts: {
    ...saveActs,
    async mailon() { await put({ mailOn: true }); toast("Email is on"); await again(); },
    async mailtest(el) { el.disabled = true; const was = el.innerHTML; el.innerHTML = `${spin} Sending`; try { const r = await post("email/test"); toast(`Sent${r.to ? ` to ${r.to}` : ""}`); } finally { el.disabled = false; el.innerHTML = was; await again().catch(() => {}); } },
    async pullhistory(el) { el.disabled = true; el.innerHTML = `${spin} Reading`; try { await post("history/pull"); await new Promise((r) => setTimeout(r, 2500)); toast("Read"); } finally { el.disabled = false; el.textContent = "Read it now"; await again().catch(() => {}); } },
  },
};
// a switch saves at once, and goes back if it couldn't
document.addEventListener("change", async (e) => {
  const el = e.target, a = el.dataset?.act;
  if (a !== "setting" && a !== "mailsw") return;
  try { S.settings = await put({ [a === "mailsw" ? "mailOn" : el.dataset.k]: el.checked }); toast(a === "mailsw" ? `Email is ${el.checked ? "on" : "off"}` : "Saved"); if (a === "mailsw") await again(); else if (S.view === "vendors") renderVendors(); }
  catch (x) { el.checked = !el.checked; toast(x.message, "bad"); }
});
