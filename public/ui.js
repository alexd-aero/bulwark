// The parts every page is made of: words and numbers, icons, small pieces of
// markup, and the things that float (menus, dialogs, toasts). No libraries, no
// inline handlers (strict CSP): clicks go through data-act and one listener in app.js.

export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];
export const h = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ------------------------------------------------------------------ words and numbers
export const isIp = (s) => (/^(\d{1,3}\.){3}\d{1,3}$/.test(s) ? s.split(".").every((x) => Number(x) < 256) : /^[0-9a-f:.]{3,45}$/i.test(s) && s.split(":").length > 2);
export const cap = (s) => (s && !/^[./]/.test(s) ? s[0].toUpperCase() + s.slice(1) : s || "");
export const ago = (t) => { if (!t) return "never"; const s = Math.max(0, (Date.now() - t) / 1000); return s < 5 ? "now" : s < 60 ? `${Math.floor(s)}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86400)}d ago`; };
export const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" });
export const when = (t) => new Date(t).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
export const date = (t) => new Date(t).toLocaleDateString([], { month: "short", day: "numeric", ...(new Date(t).getFullYear() !== new Date().getFullYear() ? { year: "numeric" } : {}) });
export const fmtN = (n) => (n == null ? "–" : n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${(n / 1e3).toFixed(1)}k` : Math.round(n).toLocaleString());
export const fmtB = (b) => { if (!b) return "0 B"; const u = ["B", "KB", "MB", "GB", "TB"], i = Math.min(4, Math.floor(Math.log(b) / Math.log(1024))); return `${(b / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`; };
export const many = (n, one, more = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : more}`;
// "TECHTIES-AS - TechTies Inc." -> "TechTies Inc."; "GOOGLE-CLOUD-PLATFORM" stays
export const netName = (org) => { const m = /^[A-Z0-9_.-]+ - (.+)$/.exec(String(org || "")); return (m ? m[1] : String(org || "")).trim() || "Unknown network"; };
let regions; try { regions = new Intl.DisplayNames(undefined, { type: "region" }); } catch { /* codes then */ }
export const country = (cc) => { try { return regions?.of(cc) || cc; } catch { return cc; } };
export const flag = (cc) => (/^[A-Z]{2}$/.test(cc || "") ? `<span class="flag" title="${h(country(cc))}">${String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)))}</span>` : "");
export const SPAN_WORDS = { "15m": "the last 15 minutes", "1h": "the last hour", "6h": "the last 6 hours", "24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days", "90d": "the last 90 days" };

// ------------------------------------------------------------------ icons
const I = (d, w = 1.7) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
export const ICONS = {
  mark: '<svg viewBox="0 0 64 64" aria-hidden="true"><path fill="currentColor" d="M10 8a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v6h6V8a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v6h6V8a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v22c0 14-9 23.7-21 27.8a3 3 0 0 1-2 0C19 53.7 10 44 10 30V8Z"/></svg>',
  back: I('<path d="M19 12H5M11 6l-6 6 6 6"/>'), menu: I('<path d="M4 7h16M4 12h16M4 17h10"/>'), close: I('<path d="M6 6l12 12M18 6 6 18"/>'), dots: I('<path d="M5 12h.01M12 12h.01M19 12h.01"/>', 2.6),
  grid: I('<rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/><rect x="3.5" y="13.5" width="7" height="7" rx="2"/><rect x="13.5" y="13.5" width="7" height="7" rx="2"/>'),
  list: I('<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>'), wave: I('<path d="M2.5 12h3.5l2.5-7 5 14 2.5-7h5.5"/>'),
  flow: I('<rect x="3" y="4" width="6" height="5" rx="1.5"/><rect x="3" y="15" width="6" height="5" rx="1.5"/><rect x="15" y="9.5" width="6" height="5" rx="1.5"/><path d="M9 6.5h1.5A2.5 2.5 0 0 1 13 9v0a3 3 0 0 0 2 3M9 17.5h1.5A2.5 2.5 0 0 0 13 15v0a3 3 0 0 1 2-3"/>'),
  search: I('<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.3-4.3"/>'), ban: I('<circle cx="12" cy="12" r="8.5"/><path d="m6 6 12 12"/>'),
  device: I('<rect x="2.5" y="5" width="13" height="9.5" rx="1.8"/><path d="M6 18.5h6M9 14.5v4"/><rect x="17" y="9" width="4.5" height="10" rx="1.3"/>'), phone: I('<rect x="6.5" y="2.5" width="11" height="19" rx="2.6"/><path d="M11 18.5h2"/>'), laptop: I('<rect x="4" y="5" width="16" height="11" rx="2"/><path d="M2 19.5h20"/>'),
  layers: I('<path d="m12 3.5 8.5 4.5-8.5 4.5L3.5 8 12 3.5Z"/><path d="m3.5 12.5 8.5 4.5 8.5-4.5M3.5 16.5 12 21l8.5-4.5" opacity=".55"/>'), send: I('<path d="M20.5 3.5 10.5 13.5M20.5 3.5 14 20.5l-3.5-7-7-3.5 17-6.5Z"/>'),
  sliders: I('<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>'), moon: I('<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z"/>'), sun: I('<circle cx="12" cy="12" r="3.8"/><path d="M12 3v1.8M12 19.2V21M3 12h1.8M19.2 12H21M5.6 5.6l1.3 1.3M17.1 17.1l1.3 1.3M18.4 5.6l-1.3 1.3M6.9 17.1l-1.3 1.3"/>'), screen: I('<rect x="3" y="4.5" width="18" height="12" rx="2"/><path d="M9 20h6"/>'),
  ext: I('<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>'), copy: I('<rect x="8.5" y="8.5" width="12" height="12" rx="2.5"/><path d="M15.5 5.5v-.5A2 2 0 0 0 13.5 3H5.5a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2H6"/>'),
  down: I('<path d="m6 9 6 6 6-6"/>', 2), up: I('<path d="M12 19V5M6 11l6-6 6 6"/>'), right: I('<path d="m9 6 6 6-6 6"/>', 2), check: I('<path d="m5 12.5 4.5 4.5L19 7.5"/>', 2), plus: I('<path d="M12 5v14M5 12h14"/>'), minus: I('<path d="M5 12h14"/>'), pause: I('<path d="M9 5v14M15 5v14"/>', 2.2), play: I('<path d="M8 5.5v13l10.5-6.5L8 5.5Z"/>'), refresh: I('<path d="M20 11a8 8 0 0 0-14.3-4L3.5 9.5M3.5 4.5v5h5M4 13a8 8 0 0 0 14.3 4l2.2-2.5M20.5 19.5v-5h-5"/>'), download: I('<path d="M12 4v11M7.5 11l4.5 4.5L16.5 11M5 20h14"/>'),
  shield: I('<path d="M12 3.5 5 6v5.5c0 4.7 3 7.7 7 9 4-1.3 7-4.3 7-9V6l-7-2.5Z"/><path d="m9 12 2.2 2.2L15.2 10"/>'), alert: I('<path d="M12 4 2.8 19.5h18.4L12 4Z"/><path d="M12 10v4M12 16.8h.01"/>'), eye: I('<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="2.8"/>'), drop: I('<path d="M12 4v10M8 10.5l4 4 4-4M5 19.5h14"/>'), clockI: I('<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>'),
  mail: I('<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="m4 7.5 8 5.5 8-5.5"/>'), bell: I('<path d="M6 10a6 6 0 1 1 12 0c0 5 2 6 2 6H4s2-1 2-6Z"/><path d="M10 19.5a2.2 2.2 0 0 0 4 0"/>'), users: I('<circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 19.5c.8-3.3 3.3-5 6.5-5s5.7 1.7 6.5 5M16 5.3a3.5 3.5 0 0 1 0 6.4M18 15c1.8.7 3 2.2 3.5 4.5"/>'), code: I('<path d="m8 7-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14"/>'), globe: I('<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3 3 3 14 0 17M12 3.5c-3 3-3 14 0 17"/>'), server: I('<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/>'), key: I('<circle cx="8" cy="15.5" r="4"/><path d="m11 12.5 9-9M16.5 7l3 3"/>'), pen: I('<path d="M4 20h4L19.5 8.5a2.1 2.1 0 0 0-3-3L5 17v3Z"/>'), trash: I('<path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13"/>'), undo: I('<path d="M4 9h10a5.5 5.5 0 0 1 0 11H9M4 9l4-4M4 9l4 4"/>'),
};
export const ic = (k) => `<i class="ic">${ICONS[k] || ""}</i>`;

// ------------------------------------------------------------------ small pieces
// what Bulwark did with a request: [tone, word, in the log's menu]
export const DEC = { pass: ["pass", "Let through"], drop: ["drop", "Dropped"], block: ["block", "Blocked"], ban: ["ban", "Banned"], seen: ["pass", "From history"], check: ["check", "Checked first"] };
export const decPill = (d) => `<span class="dec d-${DEC[d]?.[0] || "pass"}"><i></i>${h(DEC[d]?.[1] || d)}</span>`;
export const tag = (text, tone = "", title = "") => `<span class="tag ${tone}"${title ? ` title="${h(title)}"` : ""}>${text}</span>`;
export const seg = (act, cur, keys) => `<div class="seg" role="tablist">${keys.map((k) => { const [v, l] = Array.isArray(k) ? k : [k, k]; return `<button role="tab" aria-selected="${v === cur}" data-act="${act}" data-v="${h(v)}">${h(l)}</button>`; }).join("")}</div>`;
export const pick = (act, label, { icon = "", on = false } = {}) => `<button class="btn pick${on ? " on" : ""}" data-act="${act}">${icon ? ic(icon) : ""}<span>${h(label)}</span>${ic("down")}</button>`;
export const sw = (k, on, label, act = "setting") => `<span class="switch"><input type="checkbox" data-act="${act}" data-k="${h(k)}" ${on ? "checked" : ""} aria-label="${h(label)}"><i></i></span>`;
export const empty = (icon, title, text = "") => `<div class="empty">${ic(icon)}<b>${title}</b>${text ? `<span>${text}</span>` : ""}</div>`;
export const card = (title, body, { sub = "", right = "", cls = "", key = "", foot = "" } = {}) => `<section class="card ${cls}"${key ? ` data-key="${h(key)}"` : ""}>${title ? `<header class="ch"><div class="ch-t"><h3>${title}</h3>${sub ? `<span>${sub}</span>` : ""}</div>${right ? `<div class="ch-r">${right}</div>` : ""}</header>` : ""}${body}${foot ? `<footer class="cf">${foot}</footer>` : ""}</section>`;
export const head = (title, sub, right = "") => `<div class="head"><div class="head-t"><h1>${title}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${right ? `<div class="head-r">${right}</div>` : ""}</div>`;
export const stat = (label, value, sub = "", tone = "") => `<div class="st ${tone}"><span>${label}</span><b>${value}</b>${sub ? `<em>${sub}</em>` : ""}</div>`;
export const strip = (cells) => `<div class="strip n${cells.length}">${cells.join("")}</div>`;
export const meter = (pct, tone = "") => `<span class="meter ${tone}"><i style="width:${Math.max(0, Math.min(100, pct)).toFixed(1)}%"></i></span>`;
export const skeleton = (rows = 3) => `<div class="sk"><i class="sk-h"></i><i class="sk-p"></i>${'<i class="sk-c"></i>'.repeat(rows)}</div>`;
export const spin = '<i class="spin"></i>';

// ------------------------------------------------------------------ painting
// Puts new markup in place by changing only what differs, so a refresh never
// moves the scroll, drops the focus, or restarts an animation. Children with a
// data-key keep their element when the order changes; data-keep is left alone.
export function paint(el, html) { const t = document.createElement("template"); t.innerHTML = html; kids(el, t.content); }
const keyOf = (n) => n.nodeType === 1 ? n.getAttribute("data-key") : null;
function kids(a, b) {
  const keyed = new Map();
  for (const n of a.children) { const k = keyOf(n); if (k !== null) keyed.set(k, n); }
  let cur = a.firstChild;
  for (const w of [...b.childNodes]) {
    const k = keyOf(w);
    if (k !== null) {
      const m = keyed.get(k);
      if (m && m.nodeName === w.nodeName) { keyed.delete(k); if (m === cur) cur = cur.nextSibling; else a.insertBefore(m, cur); sync(m, w); }
      else a.insertBefore(w, cur);
    } else if (cur && keyOf(cur) === null && cur.nodeName === w.nodeName) { const m = cur; cur = cur.nextSibling; sync(m, w); }
    else a.insertBefore(w, cur);
  }
  while (cur) { const n = cur.nextSibling; cur.remove(); cur = n; }
}
function sync(a, b) {
  if (a.nodeType !== 1) { if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue; return; }
  if (a.hasAttribute("data-keep") && b.hasAttribute("data-keep")) return;
  for (const { name, value } of [...b.attributes]) if (a.getAttribute(name) !== value) { a.setAttribute(name, value); if (name === "value" && a !== document.activeElement && !a.dataset.dirty) a.value = value; }
  for (const { name } of [...a.attributes]) if (!b.hasAttribute(name) && name !== "data-dirty") a.removeAttribute(name);
  if (a.nodeName === "INPUT") { if (a.type === "checkbox") a.checked = b.hasAttribute("checked"); return; }
  if (a.nodeName === "TEXTAREA") { if (a !== document.activeElement && !a.dataset.dirty) a.value = b.value; return; }
  kids(a, b);
}

// ------------------------------------------------------------------ toasts
export function toast(msg, tone = "") {
  const t = document.createElement("div");
  t.className = `toast ${tone}`; t.textContent = msg;
  $("#toasts").append(t);
  while ($("#toasts").children.length > 3) $("#toasts").firstChild.remove();
  setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), 250); }, tone === "bad" ? 6000 : 3000);
}

// ------------------------------------------------------------------ menus
// items: [{label, note, icon, on, tone, href}] or {head}; returns through onPick(item)
let menuOpen = null;
export function closeMenu() { if (!menuOpen) return; const { el, anchor } = menuOpen; menuOpen = null; el.remove(); anchor.setAttribute("aria-expanded", "false"); }
export function menu(anchor, items, onPick, { search = "", width = 240 } = {}) {
  const same = menuOpen?.anchor === anchor;
  closeMenu();
  if (same) return;
  const el = document.createElement("div");
  el.className = "menu"; el.style.width = `${width}px`; el.setAttribute("role", "menu");
  el.innerHTML = `${search ? `<label class="menu-q">${ic("search")}<input placeholder="${h(search)}" spellcheck="false" autocomplete="off"></label>` : ""}<div class="menu-l"></div>`;
  const L = $(".menu-l", el), q = $("input", el);
  const draw = () => {
    const s = (q?.value || "").trim().toLowerCase(), list = s ? items.filter((x) => !x.head && `${x.label} ${x.note || ""}`.toLowerCase().includes(s)) : items;
    L.innerHTML = list.map((x) => x.head ? `<h6>${h(x.head)}</h6>` : `<button role="menuitem" data-n="${items.indexOf(x)}" class="${x.tone || ""}">${x.icon ? ic(x.icon) : ""}<span><b>${h(x.label)}</b>${x.note ? `<em>${h(x.note)}</em>` : ""}</span>${x.on ? ic("check") : ""}</button>`).join("") || '<p class="menu-0">Nothing like that.</p>';
  };
  draw();
  $("#layer").append(el);
  const r = anchor.getBoundingClientRect(), W = innerWidth, H = innerHeight, w = Math.min(width, W - 24);
  el.style.width = `${w}px`;
  el.style.left = `${Math.max(12, Math.min(W - w - 12, r.right - w > 12 && r.left + w > W - 12 ? r.right - w : r.left))}px`;
  const below = H - r.bottom - 20, above = r.top - 20, up = below < 260 && above > below;
  L.style.maxHeight = `${Math.max(120, Math.min(380, (up ? above : below) - (search ? 60 : 16)))}px`;
  if (up) { el.style.bottom = `${H - r.top + 8}px`; el.classList.add("up"); } else el.style.top = `${r.bottom + 8}px`;
  menuOpen = { el, anchor };
  anchor.setAttribute("aria-expanded", "true");
  q?.addEventListener("input", draw);
  el.addEventListener("click", (e) => { e.stopPropagation(); const b = e.target.closest("[data-n]"); if (!b) return; const it = items[b.dataset.n]; closeMenu(); onPick(it); });
  el.addEventListener("keydown", (e) => {
    const bs = $$("[data-n]", el), i = bs.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); (bs[i + 1] || bs[0])?.focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); (bs[i - 1] || bs[bs.length - 1])?.focus(); }
    else if (e.key === "Enter" && document.activeElement === q) { e.preventDefault(); bs[0]?.click(); }
    else if (e.key === "Escape") { e.stopPropagation(); closeMenu(); anchor.focus(); }
  });
  (q || $("[data-n]", el))?.focus({ preventScroll: true });
}
addEventListener("resize", closeMenu);
document.addEventListener("scroll", (e) => { if (menuOpen && !menuOpen.el.contains(e.target)) closeMenu(); }, true);

// ------------------------------------------------------------------ dialogs
// resolves with the form's values ({} without fields), or null when it's closed
export function dialog({ title, text = "", fields = [], ok = "Save", danger = false, body = "", wide = false, foot = "", check = null }) {
  closeMenu();
  return new Promise((resolve) => {
    const back = document.activeElement, el = document.createElement("div");
    el.className = "dlg-w";
    el.innerHTML = `<form class="dlg${wide ? " wide" : ""}" role="dialog" aria-modal="true" aria-label="${h(title)}">
      <header><div><h2>${h(title)}</h2>${text ? `<p>${h(text)}</p>` : ""}</div><button type="button" class="ib" data-x aria-label="Close">${ICONS.close}</button></header>
      ${body}${fields.map((f) => `<label class="field"><span>${h(f.label)}</span><input class="input ${f.mono ? "mono" : ""}" name="${h(f.name)}" value="${h(f.value || "")}" placeholder="${h(f.placeholder || "")}" ${f.required ? "required" : ""} autocomplete="off" spellcheck="false">${f.note ? `<em>${h(f.note)}</em>` : ""}</label>`).join("")}
      ${ok || foot ? `<footer>${foot}<span class="grow"></span>${ok ? `<button type="button" class="btn" data-x>Cancel</button><button class="btn ${danger ? "danger" : "main"}" type="submit">${h(ok)}</button>` : '<button type="button" class="btn" data-x>Close</button>'}</footer>` : ""}</form>`;
    $("#layer").append(el);
    requestAnimationFrame(() => el.classList.add("in"));
    const done = (v) => { if (el._done) return; el._done = true; document.removeEventListener("keydown", key, true); el.classList.remove("in"); setTimeout(() => el.remove(), 200); back?.focus?.({ preventScroll: true }); resolve(v); };
    const key = (e) => { if (menuOpen) return; if (e.key === "Escape") { e.stopPropagation(); e.preventDefault(); done(null); } else if (e.key === "Tab") { const f = $$("button, input, a[href]", el).filter((x) => !x.disabled && x.offsetParent); const i = f.indexOf(document.activeElement); if (e.shiftKey ? i <= 0 : i === f.length - 1) { e.preventDefault(); f[e.shiftKey ? f.length - 1 : 0]?.focus(); } } };
    document.addEventListener("keydown", key, true);
    el.addEventListener("mousedown", (e) => { if (e.target === el) done(null); });
    el.addEventListener("click", (e) => { if (e.target.closest("[data-x]")) done(null); });
    $("form", el).addEventListener("submit", (e) => { e.preventDefault();
      const v = Object.fromEntries(new FormData(e.target)), wrong = check?.(v), old = $(".field em.no", el);       // wrong: { field, why }, said under the field
      if (!wrong) return done(v);
      const i = $(`[name="${wrong.field}"]`, el);
      if (old) old.textContent = wrong.why; else i.closest(".field").insertAdjacentHTML("beforeend", `<em class="no tone-bad" role="alert">${h(wrong.why)}</em>`);
      i.focus(); });
    el.close = () => done(null);
    ($("input", el) || $("[type=submit]", el) || $("[data-x]", el))?.focus({ preventScroll: true });
    dialog.last = el;
  });
}
export async function copy(text) {
  try { await navigator.clipboard.writeText(text); }
  catch { const t = document.createElement("textarea"); t.value = text; t.style.cssText = "position:fixed;opacity:0"; document.body.append(t); t.select(); try { document.execCommand("copy"); } catch { /* nothing else to try */ } t.remove(); }
  toast("Copied");
}
