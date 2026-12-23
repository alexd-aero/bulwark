// The charts, on canvas, no libraries. Colours come from the theme's tokens (read when
// drawing), and a chart keeps its scale from one refresh to the next: nothing jumps.
import { fmtN, h } from "./ui.js?v=3.1.0";

const DPR = () => Math.min(2, window.devicePixelRatio || 1);
export const token = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const MONO = '11px "JetBrains Mono", ui-monospace, Menlo, Consolas, monospace';
const niceMax = (v) => { if (v <= 4) return 4; const p = 10 ** Math.floor(Math.log10(v)); for (const m of [1, 1.2, 1.6, 2, 2.4, 3.2, 4, 6, 8, 10]) if (m * p >= v && Number.isInteger((m * p) / 4)) return m * p; return Math.ceil(v / 4) * 4; };
function fit(canvas, height) {
  const w = canvas.parentElement.clientWidth, d = DPR();
  if (canvas.width !== Math.round(w * d) || canvas.height !== Math.round(height * d)) { canvas.width = Math.round(w * d); canvas.height = Math.round(height * d); canvas.style.height = `${height}px`; }
  const ctx = canvas.getContext("2d"); ctx.setTransform(d, 0, 0, d, 0, 0); ctx.clearRect(0, 0, w, height);
  return { ctx, w };
}
const label = (t, step, span) => { const d = new Date(t);
  return span > 3 * 86400e3 ? d.toLocaleDateString([], { month: "short", day: "numeric" }) : span > 86400e3 * 1.5 ? d.toLocaleString([], { weekday: "short", hour: "numeric" }) : d.toLocaleTimeString([], { hour: "numeric", minute: step < 3600e3 && span < 12 * 3600e3 ? "2-digit" : undefined }); };
const range = (t, step) => { const a = new Date(t), b = new Date(t + step), o = { hour: "numeric", minute: "2-digit" }, day = a.toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" });
  return step >= 86400e3 ? day : `${day}, ${a.toLocaleTimeString([], o)} – ${b.toLocaleTimeString([], o)}`; };
function axis(ctx, data, x, w, y) {
  const n = data.points.length, span = data.step * n, every = Math.max(1, Math.ceil(n / Math.max(2, Math.floor((w - x(0)) / 104))));
  ctx.font = MONO; ctx.fillStyle = token("--t3"); ctx.textBaseline = "alphabetic"; ctx.textAlign = "center";
  for (let i = Math.floor(every / 2); i < n; i += every) { const s = label(data.points[i].t, data.step, span), hw = ctx.measureText(s).width / 2; ctx.fillText(s, Math.min(w - hw - 2, Math.max(hw + 2, x(i))), y); }
}
class Base {
  constructor(el, height) {
    this.el = el; this.height = height;
    el.classList.add("chart"); el.innerHTML = '<canvas></canvas><div class="tip"></div>';
    this.canvas = el.querySelector("canvas"); this.tip = el.querySelector(".tip");
    const move = (e) => { const r = this.canvas.getBoundingClientRect(); this.pick(e.clientX - r.left, e.clientY - r.top); };
    this.canvas.addEventListener("pointermove", move); this.canvas.addEventListener("pointerdown", move);
    this.canvas.addEventListener("pointerleave", () => { this.hover = null; this.tip.style.display = "none"; this.draw(); });
    this.ro = new ResizeObserver(() => this.draw()); this.ro.observe(el);
    this.theme = () => this.draw(); addEventListener("bulwark-theme", this.theme);
  }
  destroy() { this.ro.disconnect(); removeEventListener("bulwark-theme", this.theme); }
  place(x, y) { const t = this.tip, W = this.el.clientWidth; t.style.display = "block"; const w = t.offsetWidth; t.style.left = `${Math.max(4, x + 16 + w > W ? x - 16 - w : x + 16)}px`; t.style.top = `${Math.max(0, y)}px`; }
}

// Stacked bars over time. series: [{key, label, color: a token's name}], the first at the bottom.
export class TimeChart extends Base {
  constructor(el, { height = 250 } = {}) { super(el, height); this.hover = null; this.max = 0; this.L = 46; this.R = 10; this.T = 12; this.B = 28; }
  set(data, series) {
    if (series !== this.series) { this.max = 0; this.series = series; }
    this.data = data;
    const peak = Math.max(1, ...data.points.map((p) => series.reduce((a, s) => a + (p[s.key] || 0), 0)));
    this.max = niceMax(peak > this.max || peak < this.max * 0.4 ? peak : this.max);          // grows at once, shrinks only when it's far too tall
    this.draw();
  }
  pick(x) {
    if (!this.data) return;
    const n = this.data.points.length, bw = (this.el.clientWidth - this.L - this.R) / n, i = Math.floor((x - this.L) / bw);
    this.hover = i >= 0 && i < n ? i : null; this.draw();
    if (this.hover === null) { this.tip.style.display = "none"; return; }
    const p = this.data.points[i], rows = [...this.series].reverse(), all = rows.reduce((a, s) => a + (p[s.key] || 0), 0);
    this.tip.innerHTML = `<div class="t">${h(range(p.t, this.data.step))}</div>${rows.map((s) => `<div class="r"><span><i style="background:var(${s.color})"></i>${h(s.label)}</span><b>${fmtN(p[s.key] || 0)}</b></div>`).join("")}${rows.length > 1 ? `<div class="r"><span>In all</span><b>${fmtN(all)}</b></div>` : ""}`;
    this.place(this.L + (i + 0.5) * bw, 6);
  }
  draw() {
    if (!this.data || !this.el.clientWidth) return;
    const { ctx, w } = fit(this.canvas, this.height), { L, R, T, B } = this, pts = this.data.points, n = pts.length, ih = this.height - T - B, bw = (w - L - R) / n;
    ctx.font = MONO; ctx.textBaseline = "middle"; ctx.textAlign = "right";
    for (const g of [0, 0.5, 1]) { const y = Math.round(T + ih - ih * g) + 0.5; ctx.strokeStyle = token("--line"); ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(w - R, y); ctx.stroke(); ctx.fillStyle = token("--t3"); ctx.fillText(fmtN(this.max * g), L - 12, y); }
    const gap = bw > 9 ? 3 : bw > 5 ? 2 : bw > 3 ? 1 : 0, bar = Math.max(1, Math.min(26, bw - gap)), cols = this.series.map((s) => token(s.color));
    if (this.hover !== null) { ctx.fillStyle = token("--hover"); ctx.fillRect(L + this.hover * bw, T, bw, ih); }
    for (let i = 0; i < n; i++) {
      let y = T + ih; const x = L + i * bw + (bw - bar) / 2, live = this.series.map((s, k) => [pts[i][s.key] || 0, cols[k]]).filter(([v]) => v);
      ctx.globalAlpha = this.hover === null || this.hover === i ? 1 : 0.55;
      live.forEach(([v, c], k) => {
        const top = k === live.length - 1, hh = Math.max(2, (v / this.max) * ih), r = top ? Math.min(3, bar / 2, hh) : 0;
        ctx.fillStyle = c; ctx.beginPath(); ctx.roundRect(x, y - hh, bar, Math.max(1, hh - (k ? 1 : 0)), [r, r, 0, 0]); ctx.fill(); y -= hh;
      });
    }
    ctx.globalAlpha = 1;
    axis(ctx, this.data, (i) => L + (i + 0.5) * bw, w, this.height - 8);
  }
}

// Patterns over time: a row each, the stronger the busier. Attacks on red, probes on amber.
export class Heatmap extends Base {
  constructor(el, { onPick } = {}) { super(el, 200); this.onPick = onPick; this.canvas.addEventListener("click", () => { if (this.hover?.row) this.onPick?.(this.hover.row); }); }
  set(data, rows) { this.data = data; this.rows = rows; this.draw(); }
  geom() { const w = this.el.clientWidth; return { L: Math.min(236, Math.round(w * (w < 560 ? 0.38 : 0.26))), rh: 28, w, cw: (w - Math.min(236, Math.round(w * (w < 560 ? 0.38 : 0.26))) - 4) / this.data.points.length }; }
  draw() {
    if (!this.data || !this.rows || !this.el.clientWidth) return;
    const g = this.geom(), height = g.rh * this.rows.length + 34, { ctx, w } = fit(this.canvas, height), pts = this.data.points, n = pts.length;
    let max = 1; for (const p of pts) for (const r of this.rows) max = Math.max(max, p.sig[r.id] || 0);
    const none = token("--hover"), hot = token("--c-block"), warm = token("--c-drop");
    this.rows.forEach((r, j) => {
      const y = j * g.rh, on = this.hover?.j === j;
      ctx.font = `500 13px Inter, system-ui, sans-serif`; ctx.textBaseline = "middle"; ctx.textAlign = "left"; ctx.fillStyle = token(on ? "--t1" : "--t2");
      let s = r.name; while (s.length > 4 && ctx.measureText(s).width > g.L - 34) s = `${s.slice(0, -2).trimEnd()}…`;
      ctx.fillText(s, 26, y + g.rh / 2);
      ctx.fillStyle = r.score === 3 ? hot : warm; ctx.beginPath(); ctx.roundRect(10, y + g.rh / 2 - 4, 8, 8, 3); ctx.fill();
      for (let i = 0; i < n; i++) {
        const v = pts[i].sig[r.id] || 0, gap = g.cw > 6 ? 2 : g.cw > 3 ? 1 : 0;
        ctx.globalAlpha = v ? 0.28 + 0.72 * Math.sqrt(v / max) : 1; ctx.fillStyle = v ? (r.score === 3 ? hot : warm) : none;
        ctx.beginPath(); ctx.roundRect(g.L + i * g.cw, y + 3, Math.max(1, g.cw - gap), g.rh - 6, Math.min(4, g.cw / 3)); ctx.fill();
        if (v && on && this.hover.i === i) { ctx.globalAlpha = 1; ctx.strokeStyle = token("--t1"); ctx.stroke(); }
      }
      ctx.globalAlpha = 1;
    });
    axis(ctx, this.data, (i) => g.L + (i + 0.5) * g.cw, w, height - 10);
  }
  pick(x, y) {
    if (!this.data || !this.rows) return;
    const g = this.geom(), j = Math.floor(y / g.rh), i = Math.floor((x - g.L) / g.cw), row = this.rows[j], p = this.data.points[i];
    this.hover = row ? { i, j, row } : null; this.canvas.style.cursor = row && this.onPick ? "pointer" : ""; this.draw();
    if (!row || !p) { this.tip.style.display = "none"; return; }
    this.tip.innerHTML = `<div class="t">${h(range(p.t, this.data.step))}</div><div class="r"><span>${h(row.name)}</span><b>${fmtN(p.sig[row.id] || 0)}</b></div>`;
    this.place(x, y + 20);
  }
}
