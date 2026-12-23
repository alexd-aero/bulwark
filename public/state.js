// What every page shares: the data in hand, how to ask for more, and the names of things.
import { h, flag, ICONS } from "./ui.js?v=3.1.0";

const store = (k, v) => { try { if (v === undefined) return localStorage.getItem(`bulwark-${k}`); localStorage.setItem(`bulwark-${k}`, v); } catch { /* no storage */ } return null; };
export const S = {
  view: "", span: store("span") || "24h", metric: store("metric") || "bad", gspan: "24h", where: "nets",
  ov: null, series: null, recent: null, logs: null, logF: { dec: "", sig: "", cat: "", q: "", ip: "", host: "" }, paused: false,
  alerts: null, pat: null, bl: null, blTab: "bans", blQ: "", blSrc: "", blMax: 120, lists: null, vendors: null, settings: null, devices: null,
  sigs: [], cats: [], sigMap: new Map(), catMap: new Map(), ip: null, ipOpen: null, live: false,
};
export const keep = (k, v) => { S[k] = v; store(k, v); };
export const underHost = location.pathname.startsWith("/__gate/");

export async function api(path, opts = {}) {
  let r;
  try { r = await fetch(`api/${path}`, { headers: { "Content-Type": "application/json" }, ...opts }); }
  catch { throw new Error("Bulwark isn't answering. It may be restarting; this page tries again by itself."); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || (r.status === 401 ? "You were signed out. Reload the page to sign in again." : `Bulwark answered ${r.status}.`));
  return j;
}
export const post = (path, body = {}) => api(path, { method: "POST", body: JSON.stringify(body) });
export const put = (body) => api("settings", { method: "PUT", body: JSON.stringify(body) });

// the taxonomy (from api/lists): what a pattern is called and its category
export const sigOf = (id) => S.sigMap.get(id) || null;
export const catOf = (id) => S.catMap.get(id) || null;
export const sigName = (id) => sigOf(id)?.name || id || "";
export const catName = (id) => catOf(id)?.name || id || "";
export const devName = (id) => S.devices?.find((d) => d.id === id)?.name || "One of your devices";
export const stopped = (t) => (t?.drop || 0) + (t?.block || 0) + (t?.ban || 0) + (t?.check || 0);
export const shortHost = (x) => String(x || "").split(".")[0];

export const ipLink = (ip, cc) => `<a href="#/ip/${encodeURIComponent(ip)}" class="ip" data-act="ip" data-ip="${h(ip)}">${flag(cc)}<span>${h(ip)}</span></a>`;
export const cveLink = (cve) => (cve ? `<a class="tag" href="https://nvd.nist.gov/vuln/detail/${h(cve)}" target="_blank" rel="noopener noreferrer">${h(cve)} ${ICONS.ext}</a>` : "");
// how sure or how bad, in a word people use
export const SEV = { critical: ["bad", "Critical"], high: ["warn", "High"], medium: ["", "Medium"], low: ["", "Low"], warn: ["warn", "Warning"], info: ["", "Worth knowing"] };
