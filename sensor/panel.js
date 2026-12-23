// Bulwark's panel on the Burrow page. The host calls card(ctx) on every paint
// (synchronous, from what was last fetched) and wire(el, ctx) after it.
// ctx.api talks to /__gate/api/x/bulwark/…, which the extension proxies to the app.

const S = { ov: null, sensor: null, at: 0, loading: false, error: null };
const LOGO = '<svg viewBox="12 10 38 45" aria-hidden="true"><path fill="currentColor" d="M14 13.5a1.5 1.5 0 0 1 1.5-1.5h6a1.5 1.5 0 0 1 1.5 1.5V18h5v-4.5a1.5 1.5 0 0 1 1.5-1.5h5a1.5 1.5 0 0 1 1.5 1.5V18h5v-4.5a1.5 1.5 0 0 1 1.5-1.5h6a1.5 1.5 0 0 1 1.5 1.5V30c0 11.5-7.4 19.4-17.3 22.7a2.2 2.2 0 0 1-1.4 0C21.4 49.4 14 41.5 14 30V13.5Z"/></svg>';

const style = document.createElement("style");
style.textContent = `
.bw { padding:0; overflow:hidden; margin-bottom:14px; }
.bw-head { display:flex; align-items:center; gap:14px; padding:16px 18px; flex-wrap:wrap; }
.bw-logo { width:26px; height:26px; flex:none; }
.bw-head .grow { flex:1; min-width:180px; }
.bw-name { font-weight:600; letter-spacing:-.01em; display:flex; gap:8px; align-items:center; }
.bw-sub { color:var(--muted); font-size:12.5px; margin-top:2px; }
.bw-stats { display:grid; grid-template-columns:repeat(4,1fr); border-top:1px solid var(--line); }
.bw-stat { padding:12px 18px; } .bw-stat + .bw-stat { border-left:1px solid var(--line); }
.bw-stat b { font-size:19px; font-weight:600; display:block; letter-spacing:-.02em; font-variant-numeric:tabular-nums; }
.bw-stat span { font-size:12px; color:var(--muted); }
.bw-alert { display:flex; gap:11px; padding:12px 18px; border-top:1px solid var(--line); font-size:13px; line-height:1.45; } .bw-alert > div { display:flex; gap:2px 12px; flex-wrap:wrap; min-width:0; } .bw-alert i { width:7px; height:7px; flex:none; border-radius:50%; background:#f27a6a; margin-top:6px; } .bw-alert.warn i { background:#e0a64a; }
@media (max-width:700px){ .bw-stats{grid-template-columns:repeat(2,1fr);} .bw-stat:nth-child(3){border-left:0;} .bw-stat:nth-child(n+3){border-top:1px solid var(--line);} }`;
document.head.appendChild(style);

const fmt = (n) => (n == null ? "–" : n >= 1e4 ? (n / 1e3).toFixed(1) + "k" : Math.round(n).toLocaleString());

function load(ctx) {
  if (S.loading || Date.now() - S.at < 15000) return;
  S.loading = true;
  Promise.all([ctx.api("/overview").catch((e) => ({ error: e.message })), ctx.api("/sensor").catch(() => null)])
    .then(([ov, sensor]) => { S.ov = ov.error ? null : ov; S.error = ov.error || null; S.sensor = sensor; S.at = Date.now(); })
    .finally(() => { S.loading = false; ctx.render(); });
}

export function card(ctx) {
  load(ctx);
  const o = S.ov, s = S.sensor, h = ctx.h;
  const t = o?.totals || {}, stopped = (t.drop || 0) + (t.block || 0) + (t.ban || 0) + (t.check || 0);
  const open = (o?.alerts || []).filter((a) => a.sev !== "info"), alert = open.find((a) => a.sev === "critical") || open[0];
  const waves = new Set(open.map((a) => (a.members?.length ? [...a.members].sort().join() : a.id))).size;      // one crowd can raise an alert for its /24 and its network
  const sub = S.error ? `The app isn't answering (${h(S.error)}). The guard inside Burrow keeps enforcing bans and blocklists.`
    : !o ? "Starting…"
    : `Every request checked in ${s?.stats?.requests ? (s.stats.us / s.stats.requests).toFixed(1) : "–"} µs · ${fmt(o.lists.total)} addresses on ${o.lists.loaded} lists${s && !s.connected ? " · guard reconnecting" : ""}`;
  return `<section class="card bw">
    <div class="bw-head"><div class="bw-logo">${LOGO}</div>
      <div class="grow"><div class="bw-name">Bulwark ${o ? `<span class="pill">v${h(o.version)}</span>` : ""}${o?.strictUntil > Date.now() ? '<span class="pill err">strict</span>' : ""}</div><div class="bw-sub">${sub}</div></div>
      <a class="btn sm primary" href="/__gate/bulwark/" target="_blank" rel="noopener">Open Bulwark</a></div>
    ${alert ? `<div class="bw-alert ${alert.sev === "critical" ? "" : "warn"}"><i></i><div><b>${h(alert.title.replace(/^Campaign: /, ""))}</b><span class="faint">${h(alert.detail)}</span></div></div>` : ""}
    ${o ? `<div class="bw-stats">
      <div class="bw-stat"><b>${fmt(t.req || 0)}</b><span>Requests in 24 hours</span></div>
      <div class="bw-stat"><b>${fmt(stopped)}</b><span>Stopped</span></div>
      <div class="bw-stat"><b>${fmt(o.bans)}</b><span>Banned now</span></div>
      <div class="bw-stat"><b>${waves}</b><span>Waves going on</span></div>
    </div>` : ""}
  </section>`;
}
export function wire() { /* links only */ }
